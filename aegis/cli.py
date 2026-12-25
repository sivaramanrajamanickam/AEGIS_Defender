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
    sid = asyncio.run(run_scan(store, tid, repo=a.repo, tools=a.tools.split(",") if a.tools else None,
                               max_parallel=a.parallel, enrich=not a.offline,
                               progress=lambda t, m: print(f"[{t}] {m}", flush=True),
                               crawl={"enabled": not a.no_crawl, "max_pages": a.crawl_pages, "max_depth": a.crawl_depth, "js": a.js_crawl}, auth_cfg=auth_cfg, zap_active=a.zap_active))
    out = a.out or f"aegis_{sid}.html"
    open(out, "w", encoding="utf-8").write(report.html_report(store, sid))
    open(out.replace(".html", ".json"), "w").write(report.json_report(store, sid))
    open(out.replace(".html", ".csv"), "w").write(report.csv_report(store, sid))
    fs = [f for f in store.findings(sid) if f["verification"] != "false_positive"]
    print(f"\nScan {sid} done: {len(fs)} findings. Report: {out} (+ .json .csv)")
    return 0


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
    open(out.replace(".html", ".json"), "w").write(report.json_report(store, sid))
    open(out.replace(".html", ".csv"), "w").write(report.csv_report(store, sid))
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


def cmd_serve(a):
    import uvicorn
    uvicorn.run("aegis.api:app", host=a.host, port=a.port)
    return 0


def main(argv=None):
    p = argparse.ArgumentParser("aegis", description="AEGIS website security assessment suite")
    sp = p.add_subparsers(dest="cmd", required=True)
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
    s.add_argument("--tools"); s.add_argument("--project", default="default"); s.add_argument("--out")
    s.add_argument("--offline", action="store_true", help="Skip KEV/EPSS lookups")
    s.add_argument("--no-crawl", action="store_true", help="Do not follow links (home page + known paths only)")
    s.add_argument("--crawl-pages", type=int, default=150, help="Max pages per crawl (default 150)"); s.add_argument("--crawl-depth", type=int, default=4)
    s.add_argument("--account", action="append", metavar="LABEL:USERNAME", help="Client-supplied TEST account, e.g. user:alice or admin:bob. Password from env AEGIS_PASS_<LABEL> or a prompt. Repeat for several roles.")
    s.add_argument("--js-crawl", action="store_true", help="Also explore JavaScript-built pages with a headless browser (needs: pip install playwright)")
    s.add_argument("--zap-active", action="store_true", help="ZAP full ACTIVE scan (attacks forms/parameters; needs --profile advanced --approve-advanced; use on a test copy)")
    s.add_argument("--accounts-authorised", action="store_true", help="Confirm the client supplied these accounts for testing")
    s.add_argument("--login-url", help="Login page (or JSON login endpoint with --login-mode json)"); s.add_argument("--login-mode", choices=["form", "json", "browser", "manual"], default="form")
    s.add_argument("--verify-url", help="After login, this path/URL (e.g. /api/me) must answer 200 while signed in, or the login is NOT accepted"); s.add_argument("--verify-text", help="Text that the --verify-url answer must contain (e.g. the username)")
    s.add_argument("--allow-invalid-tls", action="store_true", help="Allow signed-in testing on a site whose certificate does not verify (test copies only)")
    s.add_argument("--user-selector", help="Browser login: CSS selector of the username box, e.g. '#credential'"); s.add_argument("--pass-selector", help="Browser login: CSS selector of the password box, e.g. '#password'"); s.add_argument("--submit-selector", help="Browser login: CSS selector of the login button (optional)")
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
    k = sp.add_parser("kev-check", help="Check a list of products and versions against every flaw on CISA's 'known exploited' list (offline)")
    k.add_argument("--inventory", required=True, help="CSV file with the header vendor,product,version (optional: name)"); k.add_argument("--owner", default="inventory", help="Name shown in the results")
    k.add_argument("--out", help="Also write the results as JSON here"); k.set_defaults(f=cmd_kev_check)
    lb = sp.add_parser("lab", help="Run the sample vulnerable school app (SAMPLE data, local only) for practice and for checking AEGIS")
    lb.add_argument("--mode", choices=["vulnerable", "secure"], default="vulnerable"); lb.add_argument("--port", type=int, default=8099); lb.set_defaults(f=cmd_lab)
    st = sp.add_parser("selftest", help="Run AEGIS against the sample lab (vulnerable and fixed) and print what it found and missed"); st.add_argument("--no-browser", action="store_true"); st.set_defaults(f=cmd_selftest)
    sv = sp.add_parser("serve", help="Dashboard + API"); sv.add_argument("--host", default="127.0.0.1"); sv.add_argument("--port", type=int, default=8080); sv.set_defaults(f=cmd_serve)
    a = p.parse_args(argv)
    return a.f(a)


if __name__ == "__main__":
    sys.exit(main())
