"""Adapter base class + subprocess/docker runner with timeout and raw-output retention."""
from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import time
from urllib.parse import urlparse
from dataclasses import dataclass, field

from ..models import Finding
from ..registry import find_binary, load_registry, docker_available


@dataclass
class AdapterResult:
    tool: str
    status: str = "ok"               # ok | failed | skipped | unavailable | timeout
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)
    assets: list[dict] = field(default_factory=list)     # {"type": "subdomain|url|port", "value":..., ...}
    raw: str = ""
    duration: float = 0.0
    version: str = ""


class Adapter:
    id = ""
    kind = "url"                       # url | domain | repo
    min_profile = "passive"            # passive | active_safe | advanced
    timeout = 300
    ok_codes = (0,)
    out_name = "out.txt"
    streams = False                    # True: prints one result per line, so results from before a time limit can be kept
    categories: list[str] = []         # capability categories this tool covers (see coverage.py)

    def __init__(self):
        self.entry = next(e for e in load_registry() if e["id"] == self.id or e.get("adapter") == self.id)

    # subclasses implement:
    def command(self, target: str, outfile: str, rps: float, profile: str) -> list[str]: ...
    def parse(self, raw: str, target: str, outfile_text: str) -> tuple[list[Finding], list[dict]]: ...
    def docker_mounts(self) -> list[str]:
        return []

    async def run(self, target: str, rps: float = 5.0, profile: str = "passive", workdir: str | None = None) -> AdapterResult:
        res = AdapterResult(tool=self.id)
        binp = find_binary(self.entry)
        use_docker = False
        if not binp:
            if self.entry.get("image") and docker_available():
                use_docker = True
            else:
                res.status, res.detail = "unavailable", "tool not installed and docker image unavailable"
                return res
        tmp = tempfile.mkdtemp(prefix=f"aegis_{self.id}_")
        work = os.path.join(tmp, "w")                  # tmp is mkdtemp (mode 0700): other local users cannot reach `work`
        os.mkdir(work)
        outfile = os.path.join(work, self.out_name)
        try:
            mnt = getattr(self, "out_mount", "/out")
            cmd = self.command(target, outfile if not use_docker else f"{mnt}/{self.out_name}", rps, profile)
            if use_docker:
                mounts = ["-v", f"{work}:{mnt}"]
                if self.kind == "repo":
                    mounts += ["-v", f"{os.path.abspath(target)}:/src:ro"]
                    cmd = [c.replace(os.path.abspath(target), "/src") if isinstance(c, str) else c for c in cmd]
                os.chmod(work, 0o777)  # nosec B103 - container user (ZAP runs as 'zap') must write reports; parent dir is 0700
                net = []
                host = urlparse(target).hostname if "://" in target else target
                if host and (host in ("localhost",) or host.startswith(("127.", "10.", "192.168."))):
                    net = ["--network", "host"]   # lab/internal targets: container must share the host network (Linux)
                # most tool images use the tool as ENTRYPOINT (drop cmd[0]); images without one (ZAP) keep it
                args = cmd if getattr(self, "keep_binary_in_docker", False) else cmd[1:]
                cmd = ["docker", "run", "--rm", "--cpus", "1", "--memory", "1g", *net, *mounts, self.entry["image"], *args]
            else:
                cmd[0] = binp
            t0 = time.time()
            with open(os.path.join(tmp, "stdout"), "w+b") as so, open(os.path.join(tmp, "stderr"), "w+b") as se:
                proc = await asyncio.create_subprocess_exec(*cmd, stdout=so, stderr=se, cwd=workdir)
                late = False
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.timeout)
                except asyncio.TimeoutError:
                    late = True
                    proc.kill()
                    await proc.wait()
                so.seek(0)
                se.seek(0)
                out, err = so.read(), se.read()
            if late:                                              # stopped half-way: keep what was already found, and say that the rest was not checked
                res.status, res.detail = "timeout", f"exceeded {self.timeout}s"
                res.duration = time.time() - t0
                if self.streams:
                    try:
                        res.findings, res.assets = self.parse(out.decode(errors="replace"), target, "")
                        res.detail += f"; {len(res.findings)} findings from before the stop are kept, the remaining checks did NOT run"
                    except Exception:  # noqa: BLE001 - half a line at the end
                        res.findings, res.assets = [], []
                return res
            res.duration = time.time() - t0
            raw = out.decode(errors="replace")
            errs = err.decode(errors="replace")
            file_text = open(outfile, errors="replace").read() if os.path.exists(outfile) else ""
            res.raw = (raw + ("\n--- stderr ---\n" + errs if errs.strip() else "") + (("\n--- file ---\n" + file_text) if file_text else ""))[:2_000_000]
            if proc.returncode not in self.ok_codes:
                res.status = "failed"
                told = [ln for ln in errs.strip().splitlines() if ln.strip() and "WARNING: sonic" not in ln]
                res.detail = f"exit code {proc.returncode}: {' | '.join(told[-3:])[-300:]}"
                return res
            try:
                res.findings, res.assets = self.parse(raw, target, file_text)
            except Exception as e:
                res.status, res.detail = "failed", f"parse error: {type(e).__name__}: {e}"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return res
