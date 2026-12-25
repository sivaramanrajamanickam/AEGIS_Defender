"""Where a benchmark number comes from. Every result file and every printed score carries this stamp, so two different scores for the same target
can always be traced to two different runs. A score without a stamp must not be quoted."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import subprocess  # nosec B404 - fixed git command
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _git(*a) -> str:
    try:
        return subprocess.run(["git", "-C", str(ROOT), *a], capture_output=True, text=True, timeout=20).stdout.strip()  # nosec B603 B607
    except (OSError, subprocess.SubprocessError):
        return ""


def checklist_version(items) -> str:
    """Changes whenever an item or its matching rule changes."""
    return hashlib.sha256(json.dumps(items, sort_keys=True, default=str).encode()).hexdigest()[:12]


def target_version() -> str:
    """Which copy of the practice target was tested: the commit of its source (BENCH_TARGET_REPO) or the digests of the running container images."""
    if os.environ.get("BENCH_TARGET_VERSION"):
        return os.environ["BENCH_TARGET_VERSION"]
    run = lambda *a: subprocess.run(a, capture_output=True, text=True, timeout=30).stdout.strip()      # noqa: E731  # nosec B603
    try:
        repo = os.environ.get("BENCH_TARGET_REPO")
        out = [f"{Path(repo).name} source {run('git', '-C', repo, 'rev-parse', '--short', 'HEAD')}"] if repo else []
        for img in sorted(set(run("docker", "ps", "--format", "{{.Image}}").splitlines()))[:0 if repo and not out[0].endswith("source ") else 8]:
            dig = run("docker", "image", "inspect", "--format", "{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}", img)
            out.append(f"{img}@{dig.split('sha256:')[-1][:12]}")
        return ", ".join(out) or "NOT RECORDED"
    except (OSError, subprocess.SubprocessError):
        return "NOT RECORDED"


class Stamp:
    def __init__(self, target: str, checklist, note: str = ""):
        self.t0, self.cpu0 = time.time(), time.process_time()
        run = os.environ.get("GITHUB_RUN_ID", "")
        self.d = {
            "target": target,
            "aegis_commit": os.environ.get("GITHUB_SHA") or _git("rev-parse", "HEAD") or "unknown",
            "uncommitted_changes": bool(_git("status", "--porcelain", "--untracked-files=no")),
            "run_id": run or "local",
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
            "run_url": f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{run}" if run and os.environ.get("GITHUB_REPOSITORY") else "",
            "target_version": target_version(),
            "checklist_version": checklist_version(checklist), "checklist_items": len(checklist),
            "started": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "note": note}

    def finish(self) -> dict:
        self.d["runtime_seconds"] = round(time.time() - self.t0)
        self.d["cpu_seconds"] = round(time.process_time() - self.cpu0)
        try:
            import resource
            self.d["peak_memory_mb"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024
        except ImportError:                       # Windows
            self.d["peak_memory_mb"] = None
        return self.d


def line(d: dict) -> str:
    return (f"STAMP commit {d['aegis_commit'][:7]}{'+changes' if d['uncommitted_changes'] else ''} | run {d['run_id']} attempt {d['run_attempt']} | target {d['target_version']} | "
            f"checklist {d['checklist_version']} ({d['checklist_items']} items) | {d.get('runtime_seconds', '?')}s")


def save(name: str, result: dict) -> None:
    """bench-out/<name>.json (uploaded by the workflow) and one row on the run's summary page."""
    out = Path("bench-out")
    out.mkdir(exist_ok=True)
    (out / f"{name}.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
    p, c = result["provenance"], result["counts"]
    print("  " + line(p))
    page = os.environ.get("GITHUB_STEP_SUMMARY")
    if page:
        with open(page, "a", encoding="utf-8") as f:
            f.write(f"| Target | Found | Needs a person | Missed | Not tested | False alarms | Commit | Run | Target version | Checklist |\n|---|---|---|---|---|---|---|---|---|---|\n"
                    f"| {name} | **{c['found']} of {c['total']}** | {c['manual']} | {c['missed']} | {c['not_tested']} | {'not measurable' if c.get('false_alarms') is None else c['false_alarms']} | {p['aegis_commit'][:7]} | "
                    f"{p['run_id']}.{p['run_attempt']} | {p['target_version']} | {p['checklist_version']} |\n")
