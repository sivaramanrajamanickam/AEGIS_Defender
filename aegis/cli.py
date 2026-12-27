from __future__ import annotations

import argparse
import re
import asyncio
import json
import sys
import time

from . import report
from .db import Store
from .pipeline import register_target, resume_scan, run_scan
from .registry import check_all
from .scope import Authorisation, Scope, ScopeError


def cmd_exploits(a):
    from . import exploits
    rows = exploits.search(" ".join(a.words))
    if a.json:
        print(json.dumps(rows, indent=1)); return 0
    for x in rows:
        print(f"\n{x['cve']} - attacker gets: {x['gain']}" + (" (needs an account on the computer first)" if x["local"] else "") + f"\n  {x['how']}")
        for m in x["msf"][:3]:
            print(f"  Metasploit  {m['module']}  ({m['title']}; reliability: {m['rank']})")
        for e in x["edb"][:3]:
            print(f"  Exploit-DB  {e['url']}  ({e['title']})")
    print(f"\n{len(rows)} flaws with public attack code. List from {exploits.index()['made']}. " + ("" if rows else "Nothing found does not mean safe: only flaws with a CVE number and public code are in this list."))
    return 0


def cmd_tools(a):
    rows = check_all(deep=True)
    if a.json:
        print(json.dumps([r.to_dict() for r in rows], indent=2)); return 0
    print(f"{'TOOL':26}{'STATE':14}{'COST':10}DETAIL")
    for r in rows:
        state = "OPERATIONAL" if r.operational else ("BROKEN" if r.installed else "missing")
        cost = "free" if r.free else "SEE NOTE"
        extra = f"{r.detail}" + (f" | alt: {r.alternative}" if r.alternative else "") + ("" if r.adapter else " | no adapter yet")
        print(f"{r.name[:25]:26}{state:14}{cost:10}{extra[:90]}")
        if not r.free:
            print(f"{'':50}cost: {r.cost}")
    return 0


def cmd_lab(a):
    from .lab.app import serve
    serve(a.mode, a.port); return 0


def cmd_selftest(a):
    from .lab.selftest import run_selftest
    return run_selftest(browser=not a.no_browser)


def cmd_scan(a):
    store = Store()
    scope = Scope(include_hosts=a.include or [__import__("urllib.parse", fromlist=["x"]).urlparse(a.url).hostname],
                  exclude_hosts=a.exclude_host or [], exclude_paths=a.exclude_path or [], max_rps=a.max_rps,
                  allow_private_ips=a.allow_private)
    auth = Authorisation(authorised_by=a.authorised_by, statement=a.statement, expires_at=time.time() + a.days * 86400,
                         profile=a.profile, advanced_approved=a.approve_advanced)
    if a.zap_active and not (a.profile == "advanced" and a.approve_advanced):
        print("REFUSED: --zap-active needs --profile advanced --approve-advanced.", file=sys.stderr); return 2
    auth_cfg = None
    if a.account:
        import getpass, os
        from .modules.auth import Account, AuthConfig
        if not a.accounts_authorised:
            print("REFUSED: --accounts-authorised is required: confirm the client supplied these test accounts for this assessment.", file=sys.stderr); return 2
        if a.profile == "passive":
            print("REFUSED: signed-in testing needs --profile active_safe or advanced.", file=sys.stderr); return 2
        accts = []
        for spec in a.account:
            label, _, user = spec.partition(":")
            key = re.sub(r"\W", "_", label.upper())
            pw = os.environ.get(f"AEGIS_PASS_{key}", "")
            ck = os.environ.get(f"AEGIS_COOKIE_{key}", "")
            if not (pw or ck) and a.login_mode != "manual":          # manual login: the person logs in in a visible browser, no password here
                if not sys.stdin.isatty():
                    print(f"REFUSED: set env AEGIS_PASS_{key} (or AEGIS_COOKIE_{key}) for account '{label}'. Passwords are never taken from the command line.", file=sys.stderr); return 2
                pw = getpass.getpass(f"Password for test account '{label}' ({user}): ")
            accts.append(Account(label, user, pw, ck))
        auth_cfg = AuthConfig(accts, a.login_url or "", a.login_mode, user_selector=a.user_selector or "", pass_selector=a.pass_selector or "", submit_selector=a.submit_selector or "")
        auth_cfg.allow_invalid_tls, auth_cfg.verify_url, auth_cfg.verify_text = a.allow_invalid_tls, a.verify_url or "", a.verify_text or ""
        auth_cfg.token_secret, auth_cfg.foreign_tokens = os.environ.get("AEGIS_TOKEN_SECRET", ""), os.environ.get("AEGIS_FOREIGN_TOKENS", "").split()      # optional extra token tests; environment only, like the passwords
        if bool(auth_cfg.user_selector) != bool(auth_cfg.pass_selector):
            print("REFUSED: give BOTH --user-selector and --pass-selector, or neither.", file=sys.stderr); return 2
        if a.manifest:
            from .modules import identity_matrix
            try:
                auth_cfg.manifest = json.load(open(a.manifest, encoding="utf-8"))
                identity_matrix.parse(auth_cfg.manifest, [x.label for x in accts])
            except (OSError, ValueError) as e:
                print(f"REFUSED: test manifest: {e}", file=sys.stderr); return 2
            if a.approve_write_tests:
                if not (a.profile == "advanced" and a.approve_advanced and auth_cfg.manifest.get("disposable") is True):
                    print('REFUSED: --approve-write-tests needs --profile advanced --approve-advanced and a manifest with "disposable": true.', file=sys.stderr); return 2
                auth_cfg.write_approved = True
    if a.approve_write_tests and not (a.manifest and a.account):
        print("REFUSED: --approve-write-tests needs --account (two or more) and --manifest.", file=sys.stderr); return 2
    try:
        tid = register_target(store, a.url, scope, auth, a.project)
    except ScopeError as e:
        print(f"REFUSED: {e}", file=sys.stderr); return 2
    sid = asyncio.run(run_scan(store, tid, repo=a.repo, tools=a.tools.split(",") if a.tools else None, with_tools=[x.strip() for x in (a.with_tools or "").split(",") if x.strip()],
                               max_parallel=a.parallel, enrich=not a.offline,
                               progress=lambda t, m: print(f"[{t}] {m}", flush=True),
                               crawl={"enabled": not a.no_crawl, "max_pages": a.crawl_pages, "max_depth": a.crawl_depth, "js": a.js_crawl, "visitor": a.visitor_view, **({"repo": a.repo} if a.repo and a.profile != "passive" else {})}, auth_cfg=auth_cfg, zap_active=a.zap_active))
    out = a.out or f"aegis_{sid}.html"
    open(out, "w", encoding="utf-8").write(report.html_report(store, sid))
    open(beside(out, ".json"), "w").write(report.json_report(store, sid))
    open(beside(out, ".csv"), "w").write(report.csv_report(store, sid))
    fs = [f for f in store.findings(sid) if f["verification"] != "false_positive"]
    print(f"\nScan {sid} done: {len(fs)} findings. Report: {out} (+ .json .csv)")
    return unanswered(fs)


def unanswered(findings) -> int:
    """0 when the site was tested. A site that never answered must not look like a site without faults."""
    if not any(f["rule_id"] == "coverage:unreachable" for f in findings):
        return 0
    print("\nNOT ASSESSED: the address did not answer, so this is not a clean result. Check the address and that the site is running, then scan again.", file=sys.stderr)
    return 3


def beside(out: str, ext: str) -> str:
    """report.html -> report.json; a name without .html gets the ending added, so that one report never overwrites the other."""
    return (out[:-5] if out.lower().endswith(".html") else out) + ext


def cmd_pentest(a):
    """All phases of a penetration test, in order, on a throw-away copy."""
    from . import pentest
    from .modules.auth import AuthConfig
    try:
        host = pentest.local_target(a.url)
    except pentest.Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr); return 2
    if not a.throwaway:
        print("REFUSED: --throwaway is required. It confirms that this is a disposable test copy: the test saves, changes and deletes test records.", file=sys.stderr); return 2
    try:
        accts = _accounts(a.account or [])
    except ValueError as e:
        print(f"REFUSED: {e}", file=sys.stderr); return 2
    cfg = AuthConfig(accts, a.login_url or "", a.login_mode, manifest={"disposable": True}, write_approved=True)
    store = Store()
    scope = Scope(include_hosts=[host], max_rps=a.max_rps, allow_private_ips=True)
    auth = Authorisation(authorised_by=a.authorised_by, statement=a.statement, expires_at=time.time() + 86400, profile="advanced", advanced_approved=True)
    permission = f"Authorised by {a.authorised_by}: {a.statement}"
    print("Plan:\n" + "\n".join(f"  {t}: {w}" for _, t, w, _ in pentest.PHASES) + "\n", flush=True)
    try:
        tid = register_target(store, a.url, scope, auth, "pentest")
    except ScopeError as e:
        print(f"REFUSED: {e}", file=sys.stderr); return 2
    sid = asyncio.run(run_scan(store, tid, repo=a.repo, tools=a.tools.split(",") if a.tools else [], with_tools=[x.strip() for x in (a.with_tools or "").split(",") if x.strip()], enrich=not a.offline, progress=lambda t, m: print(f"[{t}] {m}", flush=True),
                               crawl={"enabled": True, "max_pages": 80, "js": a.js_crawl}, auth_cfg=cfg))
    data = json.loads(report.json_report(store, sid))
    raw = next((json.loads(t.raw_output or "{}") for t in store.tool_execs(sid) if t.tool == "aegis-web"), {})
    rows = pentest.stages(raw.get("checks", []), data["findings"], data.get("attack_paths") or [], permission)
    print(pentest.text(rows))
    out = a.out or f"aegis_pentest_{sid}.html"
    open(out, "w", encoding="utf-8").write(report.html_report(store, sid))
    open(beside(out, ".json"), "w", encoding="utf-8").write(json.dumps({"stages": rows, **data}, indent=1))
    print(f"\nReport: {out} (+ .json with the stages)")
    return unanswered(data["findings"])


def _accounts(specs):
    """--account LABEL:USERNAME, the password from AEGIS_PASS_<LABEL> or a hidden prompt."""
    import getpass
    import os
    from .modules.auth import Account
    out = []
    for spec in specs:
        label, _, user = spec.partition(":")
        key = re.sub(r"\W", "_", label.upper())
        pw, ck = os.environ.get(f"AEGIS_PASS_{key}", ""), os.environ.get(f"AEGIS_COOKIE_{key}", "")
        if not (pw or ck):
            if not sys.stdin.isatty():
                raise ValueError(f"set env AEGIS_PASS_{key} (or AEGIS_COOKIE_{key}) for account '{label}'. Passwords are never taken from the command line.")
            pw = getpass.getpass(f"Password for test account '{label}' ({user}): ")
        out.append(Account(label, user, pw, ck))
    return out


def cmd_password_check(a):
    """Are these passwords stolen or easy to guess? They are never printed, stored or sent."""
    import getpass
    from . import passwords
    if a.file:
        try:
            items = passwords.read_list(open(a.file, encoding="utf-8-sig").read())
        except (OSError, UnicodeDecodeError) as e:
            print(f"ERROR: {e.__class__.__name__}: the file could not be read", file=sys.stderr); return 2
    else:
        items = [("this password", getpass.getpass("Password to check (nothing is shown or saved): ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n"))]
    items = [i for i in items if i[1]]
    if not items:
        print("Nothing to check.", file=sys.stderr); return 2
    got, note = passwords.check(items, None if a.offline else passwords.LeakCheck(), tuple(a.name or ()))
    for v in got:
        print(v.line())
    for g in passwords.reused(items):
        print("SAME PASSWORD used for: " + ", ".join(g) + ". One leak opens all of them.")
    if note:
        print(note)
    print(f"\n{sum(v.bad for v in got)} of {len(got)} should be changed. Passwords were not printed, stored or sent"
          + ("." if a.offline else "; the leak service only saw the first 5 characters of each fingerprint."))
    return 1 if any(v.bad for v in got) else 0


def cmd_visitor_check(a):
    """aegis visitor-check URL [--remember FILE]"""
    import asyncio
    import httpx
    from . import visitor
    if not a.i_am_authorised:
        print("REFUSED: add --i-am-authorised to confirm that this site is yours or that its owner agreed.", file=sys.stderr); return 2
    old = json.load(open(a.remember, encoding="utf-8")) if a.remember and os.path.exists(a.remember) else None

    async def go():
        async with httpx.AsyncClient(timeout=20) as c:
            async def fetch(u):
                try:
                    r = await c.get(u)
                    return r.content if r.status_code == 200 else None
                except httpx.HTTPError:
                    return None
            return await visitor.check(a.url, a.page or [], online=not a.offline, old=old, fetch=fetch)
    try:
        r = asyncio.run(go())
    except RuntimeError as e:
        print(f"NOT TESTED: {e}", file=sys.stderr); return 2
    print(f"{a.url}: {r['verdict']}")
    for f in r["findings"]:
        print(f"\n[{f.severity.upper()}] {f.title}  ({f.verification})\n  Seen: {f.evidence}\n  Do:   {f.remediation}")
    print(f"\nOutside addresses this site loads from ({len(r['parties'])}). Being on this list is not a fault:")
    for p in r["parties"]:
        print(f"  {p['host']:40} {', '.join(p['kinds'])}" + (f"; {len(p['unlocked'])} script(s) without an integrity lock" if p["unlocked"] else "") + ("; hidden frame" if p["hidden_frame"] else ""))
    for n in r["notes"]:
        print("Note:", n)
    print("Note: bad adverts are shown to some visitors only, so repeat this from time to time.")
    if a.remember and r["worked"]:
        json.dump(r["snapshot"], open(a.remember, "w", encoding="utf-8"), indent=1)
        print(f"{'Compared with and updated' if old else 'First look saved in'} {a.remember}")
    if a.out:
        json.dump({**{k: v for k, v in r.items() if k != "findings"}, "findings": [f.__dict__ for f in r["findings"]]}, open(a.out, "w", encoding="utf-8"), indent=1, default=str)
    return 2 if not r["worked"] else 1 if r["findings"] else 0


def cmd_lint(a):
    """aegis lint FILE... : API descriptions and proxy settings, read from disk"""
    from . import lint
    bad = 0
    for p in a.files:
        kind, probs = lint.check(p)
        print(f"{p}: {kind or 'NOT TESTED: this kind of file is not known'}" + (f", {len(probs)} weak point(s)" if kind else ""))
        bad += len(probs)
        for rule, text, where in probs:
            print(f"  - {text} [{rule}] at {where}")
    return 1 if bad else 0


def cmd_phishing_check(a):
    """Is this message or link a trick? Which look-alike names of my domain exist? No link is opened."""
    from . import phishing
    own, out, bad = tuple(a.own or ()), [], False
    for f in a.email or []:
        try:
            r = phishing.analyse_email(open(f, "rb").read(), own)
        except OSError as e:
            print(f"ERROR: {e}", file=sys.stderr); return 2
        print(r.text() + "\n")
        out.append(r.to_dict()); bad |= r.verdict != "no signs found"
    for u in a.url or []:
        r = phishing.analyse_url(u, own)
        print(r.text() + "\n")
        out.append(r.to_dict()); bad |= r.verdict != "no signs found"
    if a.domain:
        hits, note = phishing.lookalikes(a.domain)
        for h in hits:
            print(f"[{h['risk'].upper()}] {h['shown_as']} ({h['trick']})" + (" can receive e-mail" if h["mail"] else "") + (", same server as yours: probably your own" if h["probably_yours"] else ""))
        print(note + "\nA name that exists is not a crime. Look at the high ones first, buy the closest free ones, and report real fakes to the registrar and to Cyber999.")
        out.append({"domain": a.domain, "lookalikes": hits, "note": note})
    if not out:
        print("Give --email FILE.eml, --url ADDRESS or --domain NAME.", file=sys.stderr); return 2
    if a.out:
        open(a.out, "w", encoding="utf-8").write(json.dumps(out, indent=1, ensure_ascii=False))
    return 1 if bad else 0


def cmd_report(a):
    store = Store()
    fmt = {"html": report.html_report, "json": lambda s, i: report.json_report(s, i), "csv": report.csv_report}[a.format]
    data = fmt(store, a.scan_id, a.previous) if a.format == "html" else fmt(store, a.scan_id)
    open(a.out, "w", encoding="utf-8").write(data) if a.out else print(data)
    return 0


def cmd_resume(a):
    sid = asyncio.run(resume_scan(Store(), a.scan_id)); print("resumed ->", sid); return 0


def cmd_update(a):
    from pathlib import Path
    from . import intel
    res = asyncio.run(intel.update_all(Path(a.write_snapshot) if a.write_snapshot else None))
    for r in res:
        print(f"{r['source']:32}{r['status']:9}{r['detail']}")
    if a.markdown:
        kev, _ = asyncio.run(intel.load_kev())
        open(a.markdown, "w").write(intel.recent_kev_markdown(kev))
    return 0 if all(r["status"] != "failed" for r in res) else 1


def _host_finish(store, sid, out):
    open(out, "w", encoding="utf-8").write(report.html_report(store, sid))
    open(beside(out, ".json"), "w").write(report.json_report(store, sid))
    open(beside(out, ".csv"), "w").write(report.csv_report(store, sid))
    fs = [f for f in store.findings(sid) if f["verification"] != "false_positive"]
    print(f"\nAudit {sid} done: {len(fs)} findings. Report: {out} (+ .json .csv)")


def cmd_host(a):
    from .host import runner
    store = Store()
    try:
        if a.import_file:
            data = runner.load_report(a.import_file)
        else:
            print("Collecting settings from this computer (read-only)...", flush=True)
            data = runner.collect_local(check_updates=a.check_updates)
            if a.save_raw:
                open(a.save_raw, "w", encoding="utf-8").write(json.dumps(data))
        extra = []
        host = data["meta"]["hostname"]
        if a.malware_path:
            fs, tools, _ = runner.malware_scan(a.malware_path, host)
            for t in tools:
                extra.append((t["tool"], [f for f in fs if f.source == t["tool"]], t["detail"]))
        if a.lynis and not a.import_file:
            fs, t = runner.run_lynis(host)
            extra.append(("lynis", fs, t["detail"]))
        sid = runner.run_host_audit(store, data, a.authorised_by, a.statement, extra, check_cves=not a.offline)
    except runner.HostError as e:
        print(f"ERROR: {e}", file=sys.stderr); return 2
    _host_finish(store, sid, a.out or f"aegis_host_{sid}.html")
    return 0


def cmd_kev_check(a):
    """Compare a list of products and versions (phones, routers, firewalls, servers) with CISA's list of exploited flaws. Works offline."""
    from . import kev
    try:
        fs, t, unresolved = kev.inventory_findings(open(a.inventory, encoding="utf-8-sig").read(), a.owner)
    except (OSError, ValueError) as e:
        print(f"ERROR: {e}", file=sys.stderr); return 2
    for f in fs:
        print(f"[{f.severity.upper()}] {f.title}\n    {f.evidence}\n    Fix: {f.remediation}")
    print("\n" + kev.summary_line(t))
    if unresolved:
        print("NOT CHECKED (the name is not on the list, or is written differently there): " + ", ".join(unresolved))
    if a.out:
        open(a.out, "w", encoding="utf-8").write(json.dumps({"summary": t, "not_checked": unresolved, "findings": [f.to_dict() for f in fs]}, indent=1))
    return 0


def cmd_malware(a):
    from .host import runner
    store = Store()
    sid = runner.run_malware_scan(store, a.path, a.authorised_by, a.statement)
    _host_finish(store, sid, a.out or f"aegis_malware_{sid}.html")
    return 0


def cmd_own(a):
    """code-check, log-check, file-check, watch-files: what only the owner of a site can look at"""
    from . import owncheck
    try:
        r = owncheck.run(a.kind, a.paths, remember=getattr(a, "remember", None), accept=getattr(a, "accept", False), skip=tuple(getattr(a, "skip", None) or ()), online=not getattr(a, "offline", False))
    except (OSError, ValueError, KeyError) as e:
        print(f"ERROR: {e}", file=sys.stderr); return 2
    if r["lines"]:
        print("\n".join(r["lines"][:400]) + "\n")
    if a.kind != "file":
        for f in sorted(r["findings"], key=lambda f: ["critical", "high", "medium", "low", "info"].index(f.severity))[:60]:
            print(f"[{f.severity.upper()}] {f.title}  ({f.verification})\n  Seen: {f.evidence}\n  Do:   {f.remediation}\n")
    print(r["summary"])
    if a.out:
        store = Store()
        _host_finish(store, owncheck.store(store, a.kind, r), a.out)
    return 2 if not r["complete"] else 1 if any(f.severity in ("critical", "high", "medium") for f in r["findings"]) else 0


def cmd_serve(a):
    import uvicorn
    uvicorn.run("aegis.api:app", host=a.host, port=a.port)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser("aegis", description="AEGIS website security assessment suite")
    sp = p.add_subparsers(dest="cmd", required=True)
    x = sp.add_parser("exploits", help="Look up public attack code by CVE number or program and version (Exploit-DB and Metasploit titles; nothing is downloaded or run)")
    x.add_argument("words", nargs="+", metavar="CVE-or-program", help="e.g. CVE-2017-0144   or   openssh 7.2"); x.add_argument("--json", action="store_true"); x.set_defaults(f=cmd_exploits)
    t = sp.add_parser("tools", help="Show which tools are installed AND actually operational"); t.add_argument("--json", action="store_true"); t.set_defaults(f=cmd_tools)
    s = sp.add_parser("scan", help="Authorised scan of one target")
    s.add_argument("url"); s.add_argument("--authorised-by", required=True, help="Who authorised testing (client/contact)")
    s.add_argument("--statement", required=True, help="Authorisation reference, e.g. 'Written permission from X dated Y'")
    s.add_argument("--profile", choices=["passive", "active_safe", "advanced"], default="active_safe")
    s.add_argument("--approve-advanced", action="store_true"); s.add_argument("--days", type=float, default=7, help="Authorisation validity")
    s.add_argument("--include", action="append", help="Extra in-scope host pattern (default: target host only)")
    s.add_argument("--exclude-host", action="append"); s.add_argument("--exclude-path", action="append")
    s.add_argument("--max-rps", type=float, default=5); s.add_argument("--parallel", type=int, default=2)
    s.add_argument("--repo", help="Path to client source code for SAST/secrets/dependency scans")
    s.add_argument("--allow-private", action="store_true", help="Allow private/loopback IP targets (lab or internal client networks only)")
    s.add_argument("--with", dest="with_tools", metavar="NAMES", help="Also run optional tools, comma separated: gobuster (hidden pages), sqlmap and xsstrike (only on a test copy: advanced, approved write tests, manifest marked disposable)")
    s.add_argument("--tools"); s.add_argument("--project", default="default"); s.add_argument("--out")
    s.add_argument("--offline", action="store_true", help="Skip KEV/EPSS lookups")
    s.add_argument("--no-crawl", action="store_true", help="Do not follow links (home page + known paths only)")
    s.add_argument("--crawl-pages", type=int, default=150, help="Max pages per crawl (default 150)"); s.add_argument("--crawl-depth", type=int, default=4)
    s.add_argument("--account", action="append", metavar="LABEL:USERNAME", help="Client-supplied TEST account, e.g. user:alice or admin:bob. Password from env AEGIS_PASS_<LABEL> or a prompt. Repeat for several roles.")
    s.add_argument("--js-crawl", action="store_true", help="Also explore JavaScript-built pages with a headless browser (needs: pip install playwright)")
    s.add_argument("--zap-active", action="store_true", help="ZAP full ACTIVE scan (attacks forms/parameters; needs --profile advanced --approve-advanced; use on a test copy)")
    s.add_argument("--accounts-authorised", action="store_true", help="Confirm the client supplied these accounts for testing")
    s.add_argument("--login-url", help="Login page (or JSON login endpoint with --login-mode json)"); s.add_argument("--login-mode", choices=["form", "json", "oauth", "browser", "manual"], default="form")
    s.add_argument("--verify-url", help="After login, this path/URL (e.g. /api/me) must answer 200 while signed in, or the login is NOT accepted"); s.add_argument("--verify-text", help="Text that the --verify-url answer must contain (e.g. the username)")
    s.add_argument("--allow-invalid-tls", action="store_true", help="Allow signed-in testing on a site whose certificate does not verify (test copies only)")
    s.add_argument("--user-selector", help="Browser login: CSS selector of the username box, e.g. '#credential'"); s.add_argument("--pass-selector", help="Browser login: CSS selector of the password box, e.g. '#password'"); s.add_argument("--submit-selector", help="Browser login: CSS selector of the login button (optional)")
    s.add_argument("--visitor-view", action="store_true", help="Also open pages like an ordinary visitor and watch what outside scripts do. The browser then contacts every other site the page loads from")
    s.add_argument("--manifest", help="JSON file naming the identities, the seeded disposable test records and who owns them (see docs/LAB_AND_TESTING.md)")
    s.add_argument("--approve-write-tests", action="store_true", help="Allow POST/PUT/PATCH/DELETE test requests on the manifest's disposable records (needs advanced + approval)")
    s.set_defaults(f=cmd_scan)
    r = sp.add_parser("report"); r.add_argument("scan_id"); r.add_argument("--format", choices=["html", "json", "csv"], default="html")
    r.add_argument("--previous", help="Earlier scan id to compare against"); r.add_argument("--out"); r.set_defaults(f=cmd_report)
    rs = sp.add_parser("resume"); rs.add_argument("scan_id"); rs.set_defaults(f=cmd_resume)
    u = sp.add_parser("update", help="Refresh threat intel + scanner rule/template databases")
    u.add_argument("--write-snapshot", help="Write KEV snapshot JSON here (used by the scheduled workflow)"); u.add_argument("--markdown", help="Write 'newly exploited' digest here")
    u.set_defaults(f=cmd_update)
    h = sp.add_parser("host", help="Audit a computer (Windows 10/11 or Linux): settings, open ports, live connections. Read-only.")
    h.add_argument("--authorised-by", default="self", help="Owner who consented (default: self = your own computer)")
    h.add_argument("--statement", default="Audit of own computer by its owner", help="Consent reference for a client's machine")
    h.add_argument("--import", dest="import_file", help="Analyse a report made by collect_windows.ps1 / collect_linux.py on another computer")
    h.add_argument("--check-updates", action="store_true", help="Windows: ask Windows Update for pending updates (needs internet)")
    h.add_argument("--malware-path", help="Also scan this folder for malware (web shells, miners, ClamAV if installed)")
    h.add_argument("--lynis", action="store_true", help="Linux: also run Lynis if installed (run as root)")
    h.add_argument("--offline", action="store_true", help="Skip CVE lookups (NVD/OSV) and CISA lists")
    h.add_argument("--save-raw", help="Save the raw collector JSON here"); h.add_argument("--out"); h.set_defaults(f=cmd_host)
    m = sp.add_parser("malware-scan", help="Scan a folder (web root, uploads, downloads) for malware indicators")
    m.add_argument("path"); m.add_argument("--authorised-by", default="self"); m.add_argument("--statement", default="Malware scan of folder by its owner")
    m.add_argument("--out"); m.set_defaults(f=cmd_malware)
    for kind, name, what, hlp in (("code", "code-check", "Folder with the site's source code", "Read a site's source code and list the addresses that use data without asking for login and role"),
                                  ("log", "log-check", "Log files or folders of the web server", "Look for signs of a break-in in web server and SSH logs"),
                                  ("file", "file-check", "Files or folders", "Judge suspicious files without running them; asks VirusTotal and MalwareBazaar about the fingerprint when a key is set"),
                                  ("watch", "watch-files", "The site's folder", "Remember every file of a site and tell what changed since the last look")):
        o = sp.add_parser(name, help=hlp); o.add_argument("paths", nargs="+" if kind in ("log", "file") else 1, help=what); o.add_argument("--out", help="Also write a report (HTML, JSON and CSV) here")
        if kind == "file":
            o.add_argument("--offline", action="store_true", help="Ask nobody, look only on this computer")
        if kind == "watch":
            o.add_argument("--remember", help="Where the memory of the last look is kept (not inside the folder)"); o.add_argument("--accept", action="store_true", help="The changes are my own: remember the new state")
            o.add_argument("--skip", action="append", help="Leave these files out, e.g. 'uploads/*.jpg' (repeatable)")
        o.set_defaults(f=cmd_own, kind=kind)
    k = sp.add_parser("kev-check", help="Check a list of products and versions against every flaw on CISA's 'known exploited' list (offline)")
    k.add_argument("--inventory", required=True, help="CSV file with the header vendor,product,version (optional: name)"); k.add_argument("--owner", default="inventory", help="Name shown in the results")
    k.add_argument("--out", help="Also write the results as JSON here"); k.set_defaults(f=cmd_kev_check)
    pw = sp.add_parser("password-check", help="Check passwords against known leaks (only 5 characters of a fingerprint leave this computer) and for guessable habits")
    pw.add_argument("--file", help="Text file with one password per line, name,password lines, or a browser's CSV export. Without it: a hidden prompt"); pw.add_argument("--name", action="append", help="User, school or company name that must not be part of a password")
    pw.add_argument("--offline", action="store_true", help="Do not ask the leak service, only the built-in list and habits"); pw.set_defaults(f=cmd_password_check)
    vc = sp.add_parser("visitor-check", help="Open a site like an ordinary visitor and watch what it does: redirects, hidden layers, stolen typing, outside scripts")
    vc.add_argument("url"); vc.add_argument("--page", action="append", help="Another page of the site to visit (repeatable, up to 5)"); vc.add_argument("--remember", help="JSON file with the last look: created the first time, compared the next time")
    vc.add_argument("--offline", action="store_true", help="Do not ask about reputation, DNS or original files"); vc.add_argument("--i-am-authorised", action="store_true"); vc.add_argument("--out"); vc.set_defaults(f=cmd_visitor_check)
    li = sp.add_parser("lint", help="Read API descriptions (OpenAPI) and proxy settings (nginx, Traefik, Envoy, Caddy) and list weak points"); li.add_argument("files", nargs="+"); li.set_defaults(f=cmd_lint)
    ph = sp.add_parser("phishing-check", help="Judge a suspicious e-mail (.eml) or link without opening it, or find look-alike names of your domain")
    ph.add_argument("--email", action="append", help="Saved message (.eml)"); ph.add_argument("--url", action="append", help="Suspicious link, in quotes"); ph.add_argument("--domain", help="Your domain: which look-alike names exist?")
    ph.add_argument("--own", action="append", help="Your own domain, so imitations of it are recognised in --email and --url"); ph.add_argument("--out", help="Also write the results as JSON here"); ph.set_defaults(f=cmd_phishing_check)
    pt = sp.add_parser("pentest", help="Staged penetration test of a THROW-AWAY copy on this computer or a private test network, phase by phase")
    pt.add_argument("url"); pt.add_argument("--authorised-by", required=True); pt.add_argument("--statement", required=True); pt.add_argument("--throwaway", action="store_true", help="Confirm that this is a disposable copy")
    pt.add_argument("--account", action="append", metavar="LABEL:USERNAME", help="Test account; two ordinary ones allow user-against-user tests. Password from env AEGIS_PASS_<LABEL> or a prompt")
    pt.add_argument("--login-url"); pt.add_argument("--login-mode", choices=["form", "json", "oauth", "browser"], default="form"); pt.add_argument("--repo", help="Source code of the application: finds addresses that nothing links to")
    pt.add_argument("--js-crawl", action="store_true"); pt.add_argument("--tools", help="Extra scanners, comma separated"); pt.add_argument("--with", dest="with_tools", metavar="NAMES", help="Optional tools as well: gobuster,sqlmap,xsstrike"); pt.add_argument("--offline", action="store_true"); pt.add_argument("--max-rps", type=float, default=15); pt.add_argument("--out")
    pt.set_defaults(f=cmd_pentest)
    lb = sp.add_parser("lab", help="Run the sample vulnerable school app (SAMPLE data, local only) for practice and for checking AEGIS")
    lb.add_argument("--mode", choices=["vulnerable", "secure"], default="vulnerable"); lb.add_argument("--port", type=int, default=8099); lb.set_defaults(f=cmd_lab)
    st = sp.add_parser("selftest", help="Run AEGIS against the sample lab (vulnerable and fixed) and print what it found and missed"); st.add_argument("--no-browser", action="store_true"); st.set_defaults(f=cmd_selftest)
    sv = sp.add_parser("serve", help="Dashboard + API"); sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--port", type=int, default=8080); sv.set_defaults(f=cmd_serve)
    a = p.parse_args(argv)
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
