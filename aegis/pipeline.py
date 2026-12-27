"""Assessment pipeline: scope -> built-in web audit -> external tools -> enrich ->
correlate -> risk -> coverage -> persist. Resumable; resource-aware; never silent on failure."""
from __future__ import annotations

import asyncio
import json
import re
import time
from urllib.parse import urlparse

import psutil

from . import coverage, correlation, intel, risk
from .adapters import ADAPTERS
from .db import Scan, Store, ToolExecution
from .models import Finding, new_id
from .modules.web import WebAuditor
from .scope import Authorisation, Scope, ScopeError, ScopeGuard

PROFILE_ORDER = {"passive": 0, "active_safe": 1, "advanced": 2}


def guard_for_target(store: Store, target_row) -> ScopeGuard:
    scope = Scope(**json.loads(target_row.scope_json))
    auth = Authorisation(**json.loads(target_row.auth_json))
    return ScopeGuard(scope, auth, audit=lambda k, m: store.audit(k, m))


def register_target(store: Store, url: str, scope: Scope, auth: Authorisation, project_name="default") -> str:
    from dataclasses import asdict
    from .db import Project, Target
    auth.validate()
    p = urlparse(url)
    if not p.hostname:
        raise ScopeError("Target needs a full URL, e.g. https://example.com")
    ScopeGuard(scope, auth).check_url(url, "register")          # target itself must be in scope
    with store.session() as s:
        proj = Project(name=project_name)
        s.add(proj)
        s.flush()
        t = Target(project_id=proj.id, url=url, scope_json=json.dumps(asdict(scope)), auth_json=json.dumps(asdict(auth)))
        s.add(t)
        s.commit()
        store.audit("target_registered", f"{url} by {auth.authorised_by} profile={auth.profile}")
        return t.id


class ResourceMonitor:
    """Adaptive concurrency for a ThinkPad-class machine."""
    def __init__(self, max_cpu=85, max_mem=85):
        self.max_cpu, self.max_mem = max_cpu, max_mem

    def busy(self) -> bool:
        return psutil.cpu_percent(interval=None) > self.max_cpu or psutil.virtual_memory().percent > self.max_mem

    async def wait_for_capacity(self, timeout=120):
        t0 = time.time()
        while self.busy() and time.time() - t0 < timeout:
            await asyncio.sleep(2)


async def run_scan(store: Store, target_id: str, profile: str | None = None, repo: str | None = None,
                   tools: list[str] | None = None, max_parallel: int = 2, suppressions: list[dict] | None = None,
                   scan_id: str | None = None, enrich: bool = True, progress=None,
                   crawl: dict | None = None, auth_cfg=None, zap_active: bool = False, with_tools: list[str] | None = None) -> str:
    tgt = store.get_target(target_id)
    guard = guard_for_target(store, tgt)
    auth_profile = guard.auth.profile
    profile = profile or auth_profile
    if PROFILE_ORDER[profile] > PROFILE_ORDER[auth_profile]:
        raise ScopeError(f"Requested profile {profile!r} exceeds authorised profile {auth_profile!r}")
    params = {"repo": repo, "tools": tools, "max_parallel": max_parallel, "suppressions": suppressions or [], "enrich": enrich,
              "crawl": crawl or {}, "auth": auth_cfg.public() if auth_cfg else None, "zap_active": zap_active, "with_tools": with_tools or []}   # credentials are NEVER stored: only account labels

    resumed = scan_id is not None
    with store.session() as s:
        if resumed:
            scan = s.get(Scan, scan_id)
            scan.status = "running"
        else:
            scan = Scan(target_id=target_id, profile=profile, status="running", params_json=json.dumps(params))
            s.add(scan)
        s.commit()
        scan_id = scan.id
    store.audit("scan_started" if not resumed else "scan_resumed", f"{tgt.url} profile={profile}" + (f" authenticated accounts={[a.label for a in auth_cfg.accounts]}" if auth_cfg else ""), scan_id)
    note = progress or (lambda *_: None)
    mon = ResourceMonitor()

    done_tools = {t.tool: t for t in store.tool_execs(scan_id) if t.status in ("ok", "executed", "done", "skipped")} if resumed else {}
    all_findings: list[Finding] = []
    tool_summary: list[dict] = []
    web_checks: list[dict] = []
    assets: list[dict] = []
    zap_headers: dict = {}
    zap_auth_note = ""

    try:
        # ---- built-in web audit ------------------------------------------------
        if "aegis-web" in done_tools:
            note("aegis-web", "resumed (already done)")
            prev = done_tools["aegis-web"]
            data = json.loads(prev.raw_output or "{}")
            web_checks, assets = data.get("checks", []), data.get("assets", [])
            all_findings += [Finding(**f) for f in data.get("findings", [])]
        else:
            note("aegis-web", "running")
            t0 = time.time()
            wa = await WebAuditor(guard, tgt.url, profile, crawl=crawl, auth_cfg=auth_cfg).run()
            web_checks = [c.__dict__ for c in wa.checks]
            assets += wa.assets
            all_findings += wa.findings
            err = [c for c in web_checks if c["status"] == "error"]
            blob = json.dumps({"checks": web_checks, "assets": wa.assets, "findings": [f.to_dict() for f in wa.findings]})
            with store.session() as s:
                s.add(ToolExecution(scan_id=scan_id, tool="aegis-web", status="ok" if not err else "ok",
                                    detail=f"{len(wa.findings)} findings; {len(err)} check errors", duration=time.time() - t0,
                                    findings=len(wa.findings), raw_output=blob, version="aegis"))
                s.commit()
            note("aegis-web", f"done: {len(wa.findings)} findings, {len(err)} check errors")
            want_zap = "zap" in (tools if tools is not None else ADAPTERS.keys()) and PROFILE_ORDER[profile] >= PROFILE_ORDER["active_safe"]
            if auth_cfg and want_zap:
                zap_headers, who = await wa.fresh_headers()
                zap_auth_note = f" - signed in as '{who}'" if zap_headers else f" - NOT signed in ({who}); only the public part was scanned by ZAP"
                note("zap", "signed-in session prepared" if zap_headers else f"running without login: {who}")

        # ---- external tools ----------------------------------------------------
        host = urlparse(tgt.url).hostname
        named = {*(tools or []), *(with_tools or [])}
        selected = [ADAPTERS[t] for t in dict.fromkeys([*(tools if tools is not None else ADAPTERS.keys()), *(with_tools or [])]) if t in ADAPTERS]
        test_copy = bool(profile == "advanced" and auth_cfg and auth_cfg.write_approved and (auth_cfg.manifest or {}).get("disposable") is True)
        sem = asyncio.Semaphore(max_parallel)

        async def run_tool(cls):
            ad = cls()
            tid = ad.id
            if tid in done_tools:
                d = done_tools[tid]
                all_findings.extend(Finding(**x) for x in json.loads(d.findings_json or "[]"))
                tool_summary.append({"tool": tid, "status": "ok", "detail": "resumed"})
                return
            why = ""
            if getattr(ad, "opt_in", False):
                if tid not in named:
                    why = f"optional tool, not asked for (add --with {tid})"
                elif ad.test_copy_only and not test_copy:
                    why = "sends attack texts: needs profile advanced, approved write tests and a target marked disposable"
                elif ad.needs_addresses:
                    from .modules import careful
                    seen = {}
                    for a in assets:
                        u = str(a.get("value", ""))
                        if a.get("type") in ("endpoint", "page", "url", "api") and "=" in urlparse(u).query and not careful.changes_data(urlparse(u).path):
                            seen.setdefault((urlparse(u).path, tuple(sorted(x.split("=")[0] for x in urlparse(u).query.split("&")))), u)
                    ad.addresses = []
                    for u in list(seen.values())[:15]:
                        try:
                            guard.check_url(u, tid)
                            ad.addresses.append(u)
                        except ScopeError:
                            continue
                    if not ad.addresses:
                        why = "the crawl found no address with a parameter to test"
            if why:
                tool_summary.append({"tool": tid, "status": "skipped", "detail": why})
                _save(store, scan_id, tid, "skipped", why)
                if tid in named:
                    note(tid, f"skipped: {why}")
                return
            if PROFILE_ORDER[profile] < PROFILE_ORDER[ad.min_profile]:
                tool_summary.append({"tool": tid, "status": "skipped", "detail": f"needs profile {ad.min_profile}"})
                _save(store, scan_id, tid, "skipped", f"needs profile {ad.min_profile}")
                return
            if ad.kind == "repo":
                if not repo:
                    tool_summary.append({"tool": tid, "status": "skipped", "detail": "no source repository supplied"})
                    _save(store, scan_id, tid, "skipped", "no source repository supplied")
                    return
                target = repo
            elif ad.kind == "domain":
                target = host
                try:
                    guard.check_host(host, f"{tid}")
                except ScopeError as e:
                    tool_summary.append({"tool": tid, "status": "skipped", "detail": str(e)})
                    return
            else:
                target = tgt.url
                guard.check_url(target, tid)
            if tid == "nuclei_kev":
                ad.writes = test_copy
            if tid == "zap":
                ad.auth_headers = zap_headers
                ad.active = bool(zap_active and profile == "advanced")
            async with sem:
                await mon.wait_for_capacity()
                note(tid, "running")
                res = await ad.run(target, rps=guard.scope.max_rps, profile=profile)
            if tid == "zap":
                from .modules.auth import scrub
                sec = [v for v in zap_headers.values()] + [p for v in zap_headers.values() for p in re.split(r"[;=]", v) if len(p) >= 8] + (auth_cfg.secrets() if auth_cfg else [])
                res.raw, res.detail = scrub(res.raw or "", sec), scrub(res.detail or "", sec)
                for f in res.findings:
                    for k in ("evidence", "description", "url", "title"):
                        setattr(f, k, scrub(getattr(f, k) or "", sec))
                res.detail = (res.detail or f"{len(res.findings)} findings") + ("; ACTIVE attack scan" if ad.active else "; passive baseline + spider") + zap_auth_note
            # scope filter on discovered assets: never keep/expand out-of-scope hosts
            kept = []
            for a in res.assets:
                if a["type"] in ("subdomain",) and not guard.host_allowed(a["value"]):
                    continue
                kept.append(a)
            assets.extend(kept)
            all_findings.extend(res.findings)
            _save(store, scan_id, tid, res.status, res.detail, res.raw, res.duration, len(res.findings), res.findings)
            tool_summary.append({"tool": tid, "status": res.status, "detail": res.detail or f"{len(res.findings)} findings"})
            note(tid, f"{res.status}: {len(res.findings)} findings {res.detail}")

        await asyncio.gather(*(run_tool(c) for c in selected if not getattr(c, "opt_in", False)))
        for c in selected:                                  # one after the other, and last: they use the addresses found before
            if getattr(c, "opt_in", False):
                await run_tool(c)

        # ---- hidden pages found by name (Gobuster): asked again and compared with the 'not found' page ---------------------------------
        hidden = [a["value"] for a in assets if a.get("source") == "gobuster" and a.get("status") == 200]
        if hidden and "aegis-hidden-pages" not in done_tools:
            from .modules import history
            try:
                hf, detail = await history.verify(guard, tgt.url, hidden, origin="Found by trying a list of common names", tool="aegis-hidden-pages")
                status, detail = "ok", detail.replace("archived URLs", "names answered")
                told = {urlparse(f.url).path for f in all_findings if f.source == "aegis-web" and f.url}
                hf = [f for f in hf if urlparse(f.url).path not in told]                  # the built-in check already reports this file
            except Exception as e:  # noqa: BLE001
                hf, detail, status = [], f"{type(e).__name__}: {str(e)[:160]}", "failed"
            all_findings.extend(hf)
            _save(store, scan_id, "aegis-hidden-pages", status, detail, "", 0.0, len(hf), hf)
            tool_summary.append({"tool": "aegis-hidden-pages", "status": status, "detail": detail})
            note("aegis-hidden-pages", f"{status}: {detail}")

        # ---- what strangers can already find out: certificate logs, Shodan's stored entry, web archive (nothing is sent to the site) ----
        if enrich and "aegis-leaks" not in done_tools:
            from . import leaks
            lf, la, llog = await leaks.look(host, want_archive=not any(a.get("type") == "historic_url" for a in assets))
            assets.extend(a for a in la if a["type"] != "subdomain" or guard.host_allowed(a["value"]))
            doc = leaks.documents([a["value"] for a in assets if a.get("type") == "historic_url"], host)
            lf += [doc] if doc else []
            all_findings.extend(lf)
            detail = "; ".join(f"{x['source']}: {x['detail']}" for x in llog)
            good = sum(x["status"] == "ok" for x in llog)
            status = "ok" if good == len(llog) else "skipped" if all(x["status"] == "skipped" for x in llog) else "partial" if good else "failed"
            _save(store, scan_id, "aegis-leaks", status, detail, "", 0.0, len(lf), lf)
            tool_summary.append({"tool": "aegis-leaks", "status": status, "detail": detail})
            note("aegis-leaks", f"{status}: {detail}")

        # ---- old archived URLs: which still answer today? (only with profile active_safe or higher: it sends GET requests) -------------
        hist = [a["value"] for a in assets if a.get("type") == "historic_url"]
        if hist and "aegis-history" not in done_tools:
            hist = list(dict.fromkeys(hist))
            if PROFILE_ORDER[profile] >= PROFILE_ORDER["active_safe"]:
                from .modules import history
                try:
                    hf, detail = await history.verify(guard, tgt.url, hist)
                    status = "ok"
                except Exception as e:
                    hf, detail, status = [], f"{type(e).__name__}: {str(e)[:160]}", "failed"
            else:
                hf, detail, status = [], f"{len(hist)} archived URLs found; live check skipped (needs profile active_safe)", "skipped"
            all_findings.extend(hf)
            assets[:] = [a for a in assets if a.get("type") != "historic_url"] + [{"type": "historic_url", "value": u, "source": "web archive"} for u in hist[:300]]
            _save(store, scan_id, "aegis-history", status, detail, "", 0.0, len(hf), hf)
            tool_summary.append({"tool": "aegis-history", "status": status, "detail": detail})
            note("aegis-history", f"{status}: {detail}")

        # ---- known CVEs for detected server software (NVD) ----------------------------------------------------------------
        if enrich and "aegis-vulns" not in done_tools:
            from . import exploits, vulns
            texts = [str(a.get("server", "")) for a in assets if a.get("type") == "http_service"] + [str(t) for a in assets if a.get("type") == "http_service" for t in a.get("tech", [])]
            texts += [f.evidence for f in all_findings if f.rule_id.startswith(("disc:", "lib:"))]
            port_items, hidden_ports = vulns.port_stack(assets)
            have = {i["cpe"] for i in port_items}
            items = port_items + [i for i in vulns.web_stack(texts) if i["cpe"] not in have]
            if items:
                try:
                    vf, st = await vulns.nvd_findings(items, host, tgt.url, limit=20)
                    detail = f"{st['queried']} detected products checked against NVD, {len(vf)} with known CVEs" + (f"; {st['failed']} lookups FAILED ({'; '.join(st['errors'][:2])})" if st["failed"] else "")
                    status = "ok" if st["failed"] < st["queried"] else "failed"
                    detail += f"; {st['skipped_over_limit']} more NOT looked up" if st["skipped_over_limit"] else ""
                except Exception as e:
                    vf, detail, status = [], f"{type(e).__name__}: {e}", "failed"
                vf += exploits.version_findings(items, {c for f in vf + all_findings for c in f.cve}, host, tgt.url)          # also when NVD does not answer
            else:
                vf, detail, status = [], "no server software versions visible to match", "ok"
            if hidden_ports:
                detail += f"; {len(hidden_ports)} open ports do not tell their version, so nothing could be compared: {', '.join(hidden_ports[:8])}"
            all_findings.extend(vf)
            _save(store, scan_id, "aegis-vulns", status, detail, "", 0.0, len(vf), vf)
            tool_summary.append({"tool": "aegis-vulns", "status": status, "detail": detail})
            note("aegis-vulns", f"{status}: {detail}")

        # ---- correlation / enrichment / risk -------------------------------------
        findings = correlation.deduplicate(all_findings)
        if enrich:
            kev, kev_src = await intel.load_kev()
            findings += correlation.deduplicate(intel.kev_stack_findings(assets, findings, kev, host)) if kev else []
            findings = correlation.deduplicate(findings)
            intel_status = await intel.enrich(findings, kev)
            intel_status["kev_source"] = kev_src
        else:
            intel_status = {"kev": "disabled", "epss": "disabled"}
        from . import exploits
        intel_status["public_attack_code"] = exploits.enrich(findings)                         # looked up on this computer, works offline too
        findings = correlation.apply_suppressions(findings, suppressions or [])
        paths = correlation.attack_paths(findings)
        ranked = risk.rank(findings)
        cov = coverage.compute(web_checks, tool_summary)
        store.clear_findings(scan_id)
        store.add_findings(scan_id, [f for f, _ in ranked])
        with store.session() as s:
            sc = s.get(Scan, scan_id)
            sc.status, sc.finished = "done", time.time()
            sc.coverage_json = json.dumps(cov)
            sc.summary_json = json.dumps({"attack_paths": paths, "intel": intel_status, "assets": assets,
                                          "tools": tool_summary, "raw_findings": len(all_findings),
                                          "priority": {f.id: p for f, p in ranked}, "profile": profile})
            s.commit()
        store.audit("scan_finished", f"{len(all_findings)} raw -> {len(findings)} findings", scan_id)
    except BaseException as e:           # includes cancellation -> resumable
        with store.session() as s:
            sc = s.get(Scan, scan_id)
            sc.status = "interrupted" if isinstance(e, (asyncio.CancelledError, KeyboardInterrupt)) else "failed"
            s.commit()
        store.audit("scan_error", f"{type(e).__name__}: {e}", scan_id)
        raise
    return scan_id


def _save(store, scan_id, tool, status, detail="", raw="", duration=0.0, n=0, findings=()):
    with store.session() as s:
        s.query(ToolExecution).filter(ToolExecution.scan_id == scan_id, ToolExecution.tool == tool).delete()
        s.add(ToolExecution(scan_id=scan_id, tool=tool, status=status, detail=detail, raw_output=raw,
                            duration=duration, findings=n,
                            findings_json=json.dumps([f.to_dict() for f in findings])))
        s.commit()


async def resume_scan(store: Store, scan_id: str) -> str:
    sc = store.get_scan(scan_id)
    if sc.status == "done":
        return scan_id
    params = json.loads(sc.params_json or "{}")
    return await run_scan(store, sc.target_id, profile=sc.profile, repo=params.get("repo"), tools=params.get("tools"),
                          max_parallel=params.get("max_parallel", 2), suppressions=params.get("suppressions"), scan_id=scan_id, enrich=params.get("enrich", True),
                          crawl=params.get("crawl"), zap_active=params.get("zap_active", False), with_tools=params.get("with_tools"))   # credentials are not stored, so a resumed scan cannot be authenticated
