"""
Multi-site support: keep each customer site's data in its own folder.

One console process serves one site. run-console.ps1 -Site "Plant A" puts that
site's scans, AI memory, schedules, audit log and user accounts in
<data>\\sites\\plant-a, so Plant A and Plant B never share a folder.

As a guard against mix-ups, the first start writes a small site.json marker into
each data folder. A console started for another site (or without a site) refuses
to open a folder that is marked for a different site.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

MARKER = "site.json"


class SiteMismatch(Exception):
    pass


def slug(name: str) -> str:
    """'Plant A / Line 2' -> 'plant-a-line-2'. Only letters, digits and dashes."""
    text = re.sub(r"[^a-z0-9]+", "-", (name or "").strip().lower()).strip("-")
    return text[:60]


def claim(folder: str | Path, site_id: str, site_name: str = "") -> dict | None:
    """Mark folder as belonging to site_id, or check that it already does.

    Returns the marker (None when no site is set and the folder is unmarked).
    Raises SiteMismatch if the folder belongs to another site.
    """
    path = Path(folder) / MARKER
    marker = None
    if path.exists():
        try:
            marker = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise SiteMismatch(f"{path} is unreadable; check which site this folder belongs to.") from None
    owner = (marker or {}).get("id", "")
    if marker is not None and owner != site_id:
        label = (marker or {}).get("name") or owner
        if site_id:
            raise SiteMismatch(f"{folder} holds data for site '{label}', not '{site_name or site_id}'. "
                               "Start the console with that site, or choose another data folder.")
        raise SiteMismatch(f"{folder} holds data for site '{label}'. Start the console with -Site \"{label}\".")
    if marker is None and site_id:
        Path(folder).mkdir(parents=True, exist_ok=True)
        marker = {"id": site_id, "name": site_name or site_id}
        path.write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker


def list_sites(data_dir: str | Path) -> list[dict]:
    """The sites that have a folder under <data_dir>/sites, with their scan count."""
    root = Path(data_dir) / "sites"
    sites = []
    for folder in sorted(root.iterdir()) if root.is_dir() else []:
        marker_file = folder / "scans" / MARKER
        try:
            marker = json.loads(marker_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        scans = folder / "scans"
        count = sum(1 for p in scans.iterdir() if (p / "meta.json").exists()) if scans.is_dir() else 0
        sites.append({"id": marker.get("id", folder.name), "name": marker.get("name", folder.name),
                      "folder": str(folder), "scans": count})
    return sites


if __name__ == "__main__":  # python sites.py <data dir>: used by run-console.ps1 -ListSites
    import sys
    found = list_sites(sys.argv[1] if len(sys.argv) > 1 else ".")
    for s in found:
        print(f"{s['name']}  ({s['scans']} scans)  {s['folder']}")
    if not found:
        print("No sites yet. Start one with: .\\run-console.ps1 -Site \"Plant A\"")
