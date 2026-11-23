"""
Curated, local firmware/version -> advisory signatures.

This is intentionally a small, hand-maintained table rather than a live CVE
feed: the scanner reports ONLY what you curate here, so it never fabricates
CVE IDs. Extend it with advisories relevant to your own fleet, or wire
`match_cves` up to an offline NVD mirror if you want broader coverage.

Each signature matches case-insensitive substrings against the device
identification fields returned by Modbus Read Device Identification
(typically: VendorName, ProductCode, ProductName, MajorMinorRevision).
"""
from __future__ import annotations

# Example entries — replace/extend with advisories for the equipment you run.
SIGNATURES: list[dict] = [
    # {
    #     "id": "ICSA-XX-XXX-01",
    #     "match": {"VendorName": "ExampleCorp", "MajorMinorRevision": "1.2"},
    #     "severity": "HIGH",
    #     "detail": "Firmware 1.2 is affected by <summary>.",
    #     "recommendation": "Upgrade to 1.3+ per vendor advisory ICSA-XX-XXX-01.",
    # },
]


def _matches(sig_match: dict, identity: dict) -> bool:
    # Identity keys from pymodbus may be ints or names; normalize to str.
    flat = {str(k).lower(): str(v).lower() for k, v in identity.items()}
    joined = " ".join(flat.values())
    for key, want in sig_match.items():
        want_l = str(want).lower()
        key_l = str(key).lower()
        if key_l in flat:
            if want_l not in flat[key_l]:
                return False
        elif want_l not in joined:
            return False
    return True


def match_cves(identity: dict) -> list[dict]:
    """Return every curated signature whose match criteria fit this identity."""
    if not identity:
        return []
    return [sig for sig in SIGNATURES if _matches(sig.get("match", {}), identity)]
