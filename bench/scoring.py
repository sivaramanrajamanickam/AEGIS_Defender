"""Scoring for the AEGIS benchmark programme.

TP = a listed known weakness that AEGIS reported.   FN = a listed known weakness it did not report.
FP is only counted where the ground truth is complete (the sample lab's fixed 'secure' app): a finding there is a false alarm.
On public training apps the checklist is NOT the full list of flaws, so extra findings are shown as 'unclassified' (need a human look) and are never called false positives.
Untested items are never counted as true negatives."""
from __future__ import annotations

import json
import os
import re

CATS = [("injection", r"sql|xss|inject|redirect|traversal|inclusion|command|ssrf|nosql"), ("authorization", r"bola|idor|access|other user|mass assignment|basket|order|admin|without login"),
        ("authentication", r"token|jwt|login|session|cookie|csrf|lockout|credential"), ("exposure", r"exposed|\.env|listing|metrics|docs|folder|data|config|disclos"),
        ("configuration", r"header|cors|tls|https|csp")]


FOUND, MANUAL, MISSED, NOT_TESTED = "found", "manual_required", "missed", "not_tested"


def status(rx: str, findings) -> str:
    """found = AEGIS confirmed it or has strong evidence. manual_required = AEGIS points at the right place but says itself that a person must check: that is
    neither a detection nor an ordinary miss, so it is counted on its own."""
    hit = [f for f in findings if re.search(rx, f.rule_id + " " + f.title + " " + f.url + " " + (f.evidence or ""), re.I)]
    if any(str(getattr(f.verification, "value", f.verification)) != "needs_manual" for f in hit):
        return FOUND
    return MANUAL if hit else MISSED


def counts(states: dict[str, str], false_alarms: int | None = None) -> dict:
    v = list(states.values())
    return {"total": len(v), "found": v.count(FOUND), "manual": v.count(MANUAL), "missed": v.count(MISSED), "not_tested": v.count(NOT_TESTED), "false_alarms": false_alarms}


def category(name: str) -> str:
    for c, rx in CATS:
        if re.search(rx, name, re.I):
            return c
    return "other"


def metrics(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else (0.0 if p is not None and r is not None else None)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}


def score(expect_results: list[tuple[str, bool]], fp: int | None = None) -> dict:
    per: dict[str, list[int]] = {}
    for name, ok in expect_results:
        c = per.setdefault(category(name), [0, 0])
        c[0 if ok else 1] += 1
    tp = sum(1 for _, ok in expect_results if ok)
    fn = len(expect_results) - tp
    out = {"overall": metrics(tp, fp or 0, fn), "fp_measured": fp is not None,
           "by_category": {c: metrics(a, 0, b) for c, (a, b) in per.items()}}
    return out


def fmt(x):
    return "n/a" if x is None else f"{x * 100:.0f}%"


def show(sc: dict, label: str):
    o = sc["overall"]
    print(f"\n  METRICS [{label}]: TP {o['tp']}  FN {o['fn']}  FP {o['fp'] if sc['fp_measured'] else 'not measurable here (checklist is not complete ground truth)'}"
          f"   recall {fmt(o['recall'])}" + (f"  precision {fmt(o['precision'])}  F1 {fmt(o['f1'])}" if sc["fp_measured"] else ""))
    for c, m in sorted(sc["by_category"].items()):
        print(f"      {c:15} found {m['tp']}/{m['tp'] + m['fn']}  recall {fmt(m['recall'])}")


def regress(kind: str, found: dict[str, bool], out_dir="bench/baseline", manual=()) -> list[str]:
    """Compare with the stored baseline of the previous release. Returns the lines to print."""
    path = os.path.join(out_dir, f"{kind}.json")
    lines = []
    if not os.path.exists(path):
        return ["no baseline stored yet for this target: this run becomes the first one (commit bench/baseline/%s.json)" % kind]
    base = json.load(open(path)).get("found", {})
    lost = [k for k, v in base.items() if v and not found.get(k) and k not in manual]
    lines += [f"counted differently: still pointed at, but a person must confirm it, so no longer counted as found: {k}" for k, v in base.items() if v and not found.get(k) and k in manual]
    gained = [k for k, v in found.items() if v and not base.get(k)]
    lines += [f"REGRESSION: previously found, now MISSED: {k}" for k in lost]
    lines += [f"improved: newly found: {k}" for k in gained]
    if not lost:
        lines.append("no regression against the stored baseline")
    return lines
