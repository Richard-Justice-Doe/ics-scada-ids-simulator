"""Make the repo importable the same way the containers see it.

Containers put shared/ on PYTHONPATH and run monitor/, honeypot/ and sensor/
modules flat; the scanner is imported as the `scanner` package from the root.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for path in (ROOT / "sensor", ROOT / "honeypot", ROOT / "monitor", ROOT / "shared", ROOT):
    entry = str(path)
    if entry not in sys.path:
        sys.path.insert(0, entry)
