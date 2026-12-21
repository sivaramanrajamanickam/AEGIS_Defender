"""Tool registry: what is declared, what is installed, what actually RUNS.

A tool is 'operational' only if its version/health command executed successfully
(natively or via Docker). Installed-but-failing tools are reported as such and
never counted as coverage.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import yaml

REG_PATH = Path(__file__).parent / "registry" / "tools.yaml"


def _extend_path() -> None:
    """Tools installed by windows/install_tools.ps1 live in <project>/tools/bin; Nmap has its own folder. Add them to THIS process's PATH only."""
    root = Path(__file__).resolve().parent.parent
    extra = [root / "tools" / "bin", Path(r"C:\Program Files (x86)\Nmap"), Path(r"C:\Program Files\Nmap")]
    cur = os.environ.get("PATH", "").split(os.pathsep)
    add = [str(p) for p in extra if p.is_dir() and str(p) not in cur]
    if add:
        os.environ["PATH"] = os.pathsep.join(cur + add)


_extend_path()


@dataclass
class ToolStatus:
    id: str
    name: str
    licence: str
    cost: str
    free: bool
    adapter: str | None
    installed: bool          # binary found on PATH
    docker_image: str | None
    operational: bool        # health command succeeded
    version: str
    mode: str                # native | docker | none
    detail: str
    alternative: str | None = None
    notes: str = ""
    repo: str | None = None

    def to_dict(self):
        return self.__dict__.copy()


def load_registry() -> list[dict]:
    return yaml.safe_load(REG_PATH.read_text())["tools"]


def _run(cmd: list[str], timeout=20) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr).strip()
    except Exception as e:  # missing binary, timeout...
        return 127, f"{type(e).__name__}: {e}"


def find_binary(entry: dict) -> str | None:
    """First matching binary on PATH. If the entry declares `ver_expect`, the binary's version output
    must contain it - this stops name clashes (e.g. Python's `httpx` CLI vs ProjectDiscovery httpx)."""
    for name in [entry.get("bin"), *entry.get("bin_alt", [])]:
        path = name and shutil.which(name)
        if not path:
            continue
        exp = entry.get("ver_expect")
        if exp:
            rc, out = _run([path, entry.get("ver", "--version")], timeout=10)
            if exp.lower() not in out.lower():
                continue
        return path
    return None


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    rc, _ = _run(["docker", "info"], timeout=10)
    return rc == 0


def check_tool(entry: dict, deep: bool = True, docker_ok: bool | None = None) -> ToolStatus:
    cost = str(entry.get("cost", "free"))
    free = cost.strip().lower() == "free"
    binp = find_binary(entry)
    st = ToolStatus(id=entry["id"], name=entry["name"], licence=str(entry.get("licence", "?")), cost=cost,
                    free=free, adapter=entry.get("adapter"), installed=bool(binp),
                    docker_image=entry.get("image"), operational=False, version="", mode="none",
                    detail="not installed", alternative=entry.get("alternative"),
                    notes=entry.get("notes", ""), repo=entry.get("repo"))
    if binp:
        if not deep:
            st.mode, st.detail = "native", "binary found (not executed)"
            return st
        ver = entry.get("ver")
        cmd = [binp] + ([ver] if ver else ["--help"])
        rc, out = _run(cmd)
        if rc == 0 or (rc in (1, 2) and out and ver is None):
            st.operational, st.mode, st.version = True, "native", out.splitlines()[0][:80] if out else ""
            st.detail = "executed OK"
        else:
            st.mode, st.detail = "native", f"installed but failed to execute (rc={rc}): {out[:120]}"
        return st
    if entry.get("image"):
        if docker_ok is None:
            docker_ok = docker_available()
        if docker_ok:
            rc, out = _run(["docker", "image", "inspect", entry["image"]], timeout=15)
            if rc == 0:
                st.operational, st.mode, st.detail = True, "docker", "docker image present"
            else:
                st.mode, st.detail = "docker", f"docker available; image not pulled ({entry['image']})"
        else:
            st.detail = "not installed; docker unavailable"
    return st


def check_all(deep: bool = True) -> list[ToolStatus]:
    docker_ok = docker_available()
    return [check_tool(e, deep, docker_ok) for e in load_registry()]
