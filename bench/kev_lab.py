"""CISA list test server: every entry on the 'Known Exploited Vulnerabilities' list is shown to AEGIS as a machine, twice.

A small web server on 127.0.0.1 plays one machine per entry. `/CVE-.../vulnerable` hands out what AEGIS would get from a real one: the report of the Windows PC audit,
or a line of an equipment inventory (maker, product, version, date of the last security update). `/CVE-.../fixed` is the same machine after the repair.
AEGIS must name the CVE on the first, give advice for it, and must NOT report it on the second.

What this proves: AEGIS recognises the affected version of all these products, stays quiet on the repaired one, and says what to do.
What it does not prove: no exploit runs and no vulnerable program is installed, so it says nothing about finding a product whose version nobody knows.
Real vulnerable programs are tested in bench/kev_real.py (those that exist as public containers).

Usage: python -m bench.kev_lab [CVE,CVE...]      prints one line per entry that fails and writes bench-out/kev-lab.json + docs/KEV_ONE_BY_ONE.md"""
from __future__ import annotations

import collections
import csv
import datetime as dt
import http.server
import io
import json
import re
import sys
import threading
import urllib.request
from pathlib import Path

from aegis import kev
from bench import provenance

HEAD = ["vendor", "product", "version", "update", "platform", "last_update"]


def _shift(v: str, by: int) -> str:
    """Next or previous version: the last number goes up or down by one ('' when that is impossible)."""
    ms = list(re.finditer(r"\d+", v))
    for m in reversed(ms):
        n = int(m.group()) + by
        if n >= 0:
            return v[:m.start()] + str(n) + (v[m.end():] if by > 0 else re.sub(r"\d+", "999", v[m.end():]))
    return ""


def _day(day: str, n: int) -> str:
    return (dt.date.fromisoformat(day) + dt.timedelta(days=n)).isoformat()


def _pc(build, ubr, server, hotfix) -> str:
    return json.dumps({"meta": {"hostname": "lab-pc", "collector": "aegis-windows"}, "os": {"caption": "Microsoft Windows Server" if server else "Microsoft Windows", "build": str(build), "ubr": ubr},
                       "updates": {"last_hotfix": hotfix}, "software": [], "defender": {}})


WORDS = {("microsoft", "edge"): "Edge Legacy"}                          # the name a person would write, where it differs from the list's own


def _inv(r, version, update="", last="") -> str:
    f = io.StringIO()
    w = csv.writer(f)
    w.writerow(HEAD)
    w.writerow([r[1].replace("\\", ""), WORDS.get((r[1], r[2]), r[2].replace("\\", "")), version, update, r[8] if r[8] in kev.OSES else "", last])
    return f.getvalue()


def cases(cve: str):
    """(how, vulnerable document, fixed document or None), best kind of evidence first."""
    e = kev.pack()["cves"][cve]
    day = e["published"]
    names = {n: (b, s) for table, s in ((kev.WIN_CLIENT, False), (kev.WIN_SERVER, True)) for b, n in table.items()}
    win = {r[2] for r in e["rules"] if r[1] == "microsoft" and r[2] in names}
    for n in sorted(win):
        b, srv = names[n]
        if str(b) in e.get("win", {}):
            u = e["win"][str(b)]
            yield "Windows build number", _pc(b, u - 1, srv, None), _pc(b, u, srv, None)
    for v in e.get("exchange", []):
        yield "version", _inv(["a", "microsoft", "exchange_server", *[""] * 6], _shift(v, -1)), _inv(["a", "microsoft", "exchange_server", *[""] * 6], v)
    rows = [r for r in e["rules"] if not (r[1] == "microsoft" and r[2].startswith("windows_"))]
    for r in rows:
        if any(r[3:7]):
            low = r[3] or (_shift(r[4], 1) if r[4] else "")
            for bad in (_shift(r[6], -1) if r[6] else r[5], low, "2000" if kev._year(r[6] or r[5]) else "0.0.1"):
                good = r[6] or (_shift(r[5], 1) if r[5] else "")
                if bad:
                    yield "version", _inv(r, bad), _inv(r, good) if good else None
        elif r[7]:
            v, _, u = r[7].partition(" ")
            top = "2099" if kev._year(v) else "99999.0"
            yield "version", _inv(r, v, "" if u == "-" else u), _inv(r, top)
    for n in sorted(win):
        b, srv = names[n]
        yield "date of the last Windows update", _pc(b, None, srv, _day(day, -60)), _pc(b, None, srv, _day(day, 60))
    for r in rows:
        if kev._dated(r[1], r[2]):
            yield "date of the last security update", _inv(r, "", last=_day(day, -60)), _inv(r, "", last=_day(day, 60))
    for r in rows:
        if not any(r[3:8]):
            yield "product name only", _inv(r, "1.0"), None


class Lab(http.server.BaseHTTPRequestHandler):
    docs: dict = {}

    def do_GET(self):
        body = self.docs.get(self.path)
        self.send_response(200 if body else 404)
        self.end_headers()
        self.wfile.write((body or "").encode())

    def log_message(self, *a):
        pass


def look(base: str, path: str, cve: str):
    """Fetch what the machine says about itself and run the normal AEGIS check. -> the finding that names the CVE, or None"""
    text = urllib.request.urlopen(base + path, timeout=10).read().decode()                  # nosec B310 - our own server on 127.0.0.1
    fs = kev.host_findings(json.loads(text))[0] if text.startswith("{") else kev.inventory_findings(text)[0]
    return next((f for f in fs if cve in f.cve and not f.rule_id.startswith("kev-undecided")), None)


def one(base: str, cve: str) -> dict:
    tried, best = 0, None
    for how, bad, good in cases(cve):
        tried += 1
        if tried > 60 and best:
            break
        Lab.docs[f"/{cve}/vulnerable"], Lab.docs[f"/{cve}/fixed"] = bad, good
        f = look(base, f"/{cve}/vulnerable", cve)
        if not f:
            continue
        line = next((x for x in f.remediation.splitlines() if x.startswith(cve)), "")
        row = {"found": True, "how": how, "advice": line, "fixed_quiet": None if good is None else look(base, f"/{cve}/fixed", cve) is None, "machine": bad[:300]}
        if row["fixed_quiet"]:
            return row
        best = best if best and best["fixed_quiet"] is None and good is not None else row
    return best or {"found": False, "how": "", "advice": "", "fixed_quiet": None}


def main(only: str = "") -> int:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    p = kev.pack()
    todo = [c for c in (only.split(",") if only else p["cves"])]
    stamp = provenance.Stamp("kev-lab", todo)
    stamp.d["target_version"] = f"CISA list and version data of {p['generated']}"
    rows = {c: one(base, c) for c in todo}
    srv.shutdown()
    found = [c for c, r in rows.items() if r["found"]]
    quiet = [c for c, r in rows.items() if r["fixed_quiet"]]
    noisy = [c for c, r in rows.items() if r["fixed_quiet"] is False]
    nofix = [c for c, r in rows.items() if r["found"] and r["fixed_quiet"] is None]
    advised = [c for c, r in rows.items() if r["advice"]]
    exactfix = [c for c in advised if re.search(r"or newer|newer than|from after", rows[c]["advice"])]
    for c, r in rows.items():
        if not r["found"] or r["fixed_quiet"] is False:
            print(f"  {'NOT FOUND' if not r['found'] else 'FIXED COPY STILL REPORTED'}  {c}  {p['cves'][c]['name'][:70]}  {r.get('machine', '')[-120:]!r}")
    how = collections.Counter(r["how"] for r in rows.values() if r["found"])
    print(f"\n  SCORE: {len(found)} of {len(rows)} entries recognised on the vulnerable machine; {len(quiet)} of them also correctly silent on the repaired machine, {len(nofix)} have no known safe version to compare with, "
          f"{len(noisy)} false alarms. Advice given for {len(advised)}, {len(exactfix)} with the exact version or date that fixes it.")
    print("  How: " + ", ".join(f"{k} {n}" for k, n in how.most_common()))
    prov = stamp.finish()
    print("  " + provenance.line(prov))
    out = {"target": "kev-lab", "provenance": prov, "total": len(rows), "found": len(found), "fixed_quiet": len(quiet), "no_safe_version_known": len(nofix), "false_alarms": noisy, "with_advice": len(advised), "with_exact_fix": len(exactfix), "how": dict(how)}
    Path("bench-out").mkdir(exist_ok=True)
    Path("bench-out/kev-lab.json").write_text(json.dumps({**out, "rows": rows}, indent=0), encoding="utf-8")
    if not only:
        cell = lambda s: s.replace("|", "/")                    # noqa: E731
        md = [f"# Every CISA entry, tested one by one ({dt.date.today().isoformat()})", "", f"`{provenance.line(prov)}`", "",
              f"**{len(found)} of {len(rows)}** entries were recognised on a simulated machine with an affected version. {len(quiet)} were also silent on the repaired machine; for {len(nofix)} no safe version is published. "
              "This tests recognition by version, build number or update date. No exploit was run and no vulnerable program was installed.", "", "| Entry | Flaw | Recognised by | Silent after repair | What to do |", "|---|---|---|---|---|"]
        for c, r in rows.items():
            md.append(f"| {c} | {cell(p['cves'][c]['name'])} | {r['how'] or 'NOT FOUND'} | {'yes' if r['fixed_quiet'] else 'no safe version known' if r['fixed_quiet'] is None else 'NO'} | {cell(r['advice'].split(': ', 1)[-1].split('. CISA says')[0])} |")
        Path("docs/KEV_ONE_BY_ONE.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return 0 if len(found) == len(rows) and not noisy else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))
