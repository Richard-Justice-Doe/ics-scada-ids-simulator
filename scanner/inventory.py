"""
Asset inventory for the scanner, read from the same site.toml the sensor uses.

[[assets]] entries give each known device a name and (optionally) a CPE
string for exact CVE matching. Discovered hosts that are NOT in the
inventory are reported as unknown assets - often the most valuable finding
of an OT assessment.
"""
from __future__ import annotations

import ipaddress
import tomllib


class InventoryError(ValueError):
    pass


def load_inventory(path: str) -> dict[str, dict]:
    with open(path, "rb") as handle:
        data = tomllib.load(handle)
    inventory: dict[str, dict] = {}
    for i, asset in enumerate(data.get("assets", [])):
        try:
            ip = str(ipaddress.ip_address(str(asset.get("ip", "")).strip()))
        except ValueError as exc:
            raise InventoryError(f"assets[{i}].ip is not an IP address") from exc
        inventory[ip] = {"name": asset.get("name", ip), "cpe": asset.get("cpe")}
    return inventory
