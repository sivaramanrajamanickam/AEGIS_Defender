"""How does AEGIS look for each entry on CISA's 'Known Exploited Vulnerabilities' list? Every entry gets every way that applies:

  test      a ready-made remote test (nuclei template) exists; AEGIS runs these first in every website assessment
  careful   such a test exists but changes something on the target, so it runs only in the advanced profile; tests that can stop a service never run
  version   the affected versions are known: found from a visible version, the Windows PC audit or an equipment inventory
  date      no usable version numbers, but the date of the last update decides (old Windows, Android, phone chips)
  name      only the product name is listed: AEGIS warns and asks for a person

None of this can see a product that nobody told AEGIS about and that shows nothing on the network.
Usage: python -m bench.kev_coverage <path to nuclei-templates> -> writes data/kev_coverage.json and docs/KEV_COVERAGE.md"""
from __future__ import annotations

import collections
import datetime as dt
import json
import os
import re
import sys

from aegis import kev


def template_cves(root: str) -> dict[str, tuple[str, set]]:
    """CVE -> (path, tags)"""
    out = {}
    for d, _, files in os.walk(root):
        for f in files:
            m = re.match(r"(?i)(CVE-\d{4}-\d{4,7})\.ya?ml$", f)
            if m:
                p = os.path.join(d, f)
                t = re.search(r"(?m)^\s*tags:\s*(.+)$", open(p, encoding="utf-8", errors="replace").read())
                out.setdefault(m.group(1).upper(), (os.path.relpath(p, root), set(t.group(1).replace(" ", "").split(",")) if t else set()))
    return out


def by_data(cve: str) -> str:
    e = kev.pack()["cves"].get(cve)
    if not e:
        return ""
    other = [r for r in e["rules"] if not (r[1] == "microsoft" and r[2].startswith("windows_"))]
    if e.get("win") or e.get("exchange") or any(any(r[3:8]) for r in other):
        return "version"
    return "date" if any(kev._dated(r[1], r[2]) for r in e["rules"]) else "name" if e["rules"] else ""


def main(templates: str) -> int:
    listed = json.load(open("data/kev_snapshot.json"))["vulnerabilities"]
    tpl = template_cves(templates)
    rows, vendors = [], collections.defaultdict(lambda: [0, 0])
    for k in listed:
        cve = k["cveID"].upper()
        path, tags = tpl.get(cve, ("", set()))
        remote = "" if not path or path.startswith(("code/", "headless/")) or tags & {"dos", "fuzz", "bruteforce"} else "careful" if "intrusive" in tags else "test"
        rows.append({"cve": cve, "vendor": k.get("vendorProject", ""), "product": k.get("product", ""), "remote": remote, "data": by_data(cve), "template": path, "ransomware": k.get("knownRansomwareCampaignUse", ""), "added": k.get("dateAdded", "")})
        v = vendors[k.get("vendorProject", "?")]
        v[0] += 1
        v[1] += bool(remote)
    n = lambda key, val: sum(1 for r in rows if r[key] == val)          # noqa: E731
    none = [r["cve"] for r in rows if not r["remote"] and not r["data"]]
    os.makedirs("data", exist_ok=True)
    json.dump({"generated": dt.datetime.now(dt.timezone.utc).isoformat(), "kev_total": len(rows), "test": n("remote", "test"), "careful": n("remote", "careful"), "version": n("data", "version"), "date": n("data", "date"), "name": n("data", "name"),
               "not_covered": none, "rows": rows}, open("data/kev_coverage.json", "w"))
    md = [f"# How AEGIS looks for the flaws criminals are using now (auto-generated {dt.date.today().isoformat()})", "", f"CISA lists **{len(rows)}** known exploited vulnerabilities.", "",
          "| Way of finding it | Entries | Needs |", "|---|---|---|",
          f"| Remote test, always run | {n('remote', 'test')} | only the address |",
          f"| Remote test that changes something on the target | {n('remote', 'careful')} | the advanced profile (own or disposable systems) |",
          f"| Version comparison | {n('data', 'version')} | the version: shown by the site, read by the PC audit, or in an inventory file |",
          f"| Date of the last update | {n('data', 'date')} | the PC audit or an inventory file |",
          f"| Product name only, a person must check | {n('data', 'name')} | the product name |",
          f"| No way yet | {len(none)} | {', '.join(none[:10]) or '-'} |", "",
          "An entry can have both a remote test and a version comparison. A product that shows nothing on the network and is in no inventory cannot be found by any of these. A clean result therefore never means 'free of these flaws'.", "",
          "Proof: `docs/KEV_ONE_BY_ONE.md` (every entry on a simulated machine) and `docs/KEV_REAL_SOFTWARE.md` (real vulnerable programs).", "",
          "## Makers with the most entries that have no remote test", "", "| Maker | Entries | with remote test |", "|---|---|---|"]
    for v, (a, c) in sorted(vendors.items(), key=lambda x: -(x[1][0] - x[1][1]))[:25]:
        md.append(f"| {v} | {a} | {c} |")
    open("docs/KEV_COVERAGE.md", "w").write("\n".join(md) + "\n")
    print("\n".join(md[2:14]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
