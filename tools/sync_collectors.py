"""Copy the packaged collectors into /collectors (the folder you hand to clients)."""
import shutil
from pathlib import Path
root = Path(__file__).parent.parent
for n in ("collect_windows.ps1", "collect_linux.py"):
    shutil.copy(root / "aegis" / "host" / n, root / "collectors" / n)
print("collectors synced")
