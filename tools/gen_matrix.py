#!/usr/bin/env python3
"""Generate docs/CAPABILITY_MATRIX.md from the live registry + coverage catalogue."""
from pathlib import Path
from aegis.coverage import CAPABILITIES
from aegis.registry import load_registry
root = Path(__file__).resolve().parent.parent
reg = {t["id"]: t for t in load_registry()}
o = ["# Capability to tool coverage matrix (generated)", "", "## Capabilities", "",
     "| Capability | Covered by | Needs | Limitation |", "|---|---|---|---|"]
for cid, name, by, needs, note in CAPABILITIES:
    o.append(f"| {name} | {', '.join(by) or '**none (gap)**'} | {needs or '-'} | {note or '-'} |")
o += ["", "## Tool inventory: licence, cost, integration", "", "| Tool | Licence | Cost | Integrated | Alternative / note |", "|---|---|---|---|---|"]
for t in reg.values():
    o.append(f"| {t['name']} | {t.get('licence')} | {t.get('cost')} | {'yes' if t.get('adapter') else 'no'} | {t.get('alternative') or ''} {t.get('notes') or ''} |")
(root / "docs/CAPABILITY_MATRIX.md").write_text("\n".join(o) + "\n"); print("ok")
