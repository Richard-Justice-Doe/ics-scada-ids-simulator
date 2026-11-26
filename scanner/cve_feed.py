"""
CVE intelligence for the scanner: NVD (CVEs + CPE applicability) and the
CISA Known Exploited Vulnerabilities (KEV) catalog.

Two steps, so the scanner also works on air-gapped OT networks:

  1. On an internet-connected machine, build a cache:
       python -m scanner.cve_feed update --from-inventory config/site.toml \
           --keyword "schneider electric modicon" --out data/cve_cache.json
  2. Copy the cache to the scanning host and use it:
       python -m scanner.scan ... --cve-cache data/cve_cache.json

Only the keywords / CPE names you choose are sent to NVD; nothing about your
network leaves the machine. Set NVD_API_KEY for faster (higher rate) queries.

Matching confidence:
  exact   - inventory CPE (vendor+product) matched and version is in range
  version - vendor/product inferred from the device banner, version in range
  product - vendor/product matched but the version could not be compared
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger("scanner.cve_feed")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# Server software the scanner can recognise from banners (scanner/fingerprint.py).
# `update --common` downloads their CVEs so services on any device get matched.
COMMON_PRODUCTS = [
    "cpe:2.3:a:openbsd:openssh",
    "cpe:2.3:a:matt_johnston:dropbear_ssh_server",
    "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh",
    "cpe:2.3:a:apache:http_server",
    "cpe:2.3:a:f5:nginx",
    "cpe:2.3:a:nginx:nginx",
    "cpe:2.3:a:microsoft:internet_information_services",
    "cpe:2.3:a:lighttpd:lighttpd",
    "cpe:2.3:a:embedthis:goahead",
    "cpe:2.3:a:beasts:vsftpd",
    "cpe:2.3:a:vsftpd_project:vsftpd",
    "cpe:2.3:a:proftpd:proftpd",
    "cpe:2.3:a:filezilla-project:filezilla_server",
    "cpe:2.3:a:exim:exim",
    "cpe:2.3:a:oracle:mysql",
    "cpe:2.3:a:mariadb:mariadb",
]
USER_AGENT = "ics-assessment-scanner/1.0"
PAGE_SIZE = 2000
DELAY_NO_KEY = 6.5   # NVD public limit: 5 requests / 30 s
DELAY_WITH_KEY = 0.7  # NVD keyed limit: 50 requests / 30 s

CONFIDENCE_RANK = {"exact": 3, "version": 2, "product": 1}
GENERIC_TOKENS = {"firmware", "software", "system", "controller", "module", "series",
                  "plc", "cpu", "the", "and", "for", "device", "unit"}

_VERSION_RE = re.compile(r"\d+(?:[._]\d+)*")


# ---------------------------------------------------------------- fetching
RETRIES = 6            # attempts per request
RETRY_BASE_DELAY = 5.0  # seconds; doubles each attempt (5, 10, 20, 40, 60)
_RETRY_HTTP = {403, 408, 429, 500, 502, 503, 504}  # NVD answers 403/503 when busy or rate-limiting


def _retrying(fetch, url: str, *, sleep=time.sleep):
    """Run fetch(), retrying dropped connections, timeouts and "busy" answers with backoff.

    NVD and CISA regularly reset connections mid-handshake (SSL
    UNEXPECTED_EOF) or answer 403/503 under load; one retry usually fixes it.
    """
    for attempt in range(1, RETRIES + 1):
        try:
            return fetch()
        except urllib.error.HTTPError as exc:
            if exc.code not in _RETRY_HTTP or attempt == RETRIES:
                raise
            reason = f"HTTP {exc.code}"
        except (urllib.error.URLError, OSError, ValueError) as exc:  # ValueError: truncated JSON
            if attempt == RETRIES:
                raise
            reason = str(getattr(exc, "reason", exc))
        wait = min(60.0, RETRY_BASE_DELAY * 2 ** (attempt - 1))
        host = urllib.parse.urlsplit(url).netloc
        log.warning("%s: %s; retrying in %.0f s (attempt %d of %d)", host, reason, wait, attempt + 1, RETRIES)
        sleep(wait)
    raise RuntimeError("unreachable")


def _get_json(url: str, headers: dict | None = None, timeout: float = 120.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})

    def fetch():
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
            return json.load(resp)
    return _retrying(fetch, url)


def _get_text(url: str, timeout: float = 180.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    def fetch():
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URL
            return resp.read().decode("utf-8", "replace")
    return _retrying(fetch, url)


def parse_oui_csv(text: str) -> dict[str, str]:
    """IEEE OUI registry CSV -> {"00000C": "Cisco Systems, Inc", ...}."""
    import csv
    import io
    out = {}
    for row in csv.DictReader(io.StringIO(text)):
        prefix = (row.get("Assignment") or "").strip().upper()
        name = (row.get("Organization Name") or "").strip()
        if len(prefix) == 6 and name:
            out[prefix] = name
    return out


def fetch_oui(get_text=_get_text) -> dict[str, str]:
    return parse_oui_csv(get_text(OUI_URL))


def fetch_kev() -> dict[str, dict]:
    data = _get_json(KEV_URL)
    return {
        v["cveID"]: {
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "date_added": v.get("dateAdded"),
            "required_action": v.get("requiredAction"),
            "ransomware": v.get("knownRansomwareCampaignUse"),
        }
        for v in data.get("vulnerabilities", [])
        if v.get("cveID")
    }


def _cvss(metrics: dict) -> tuple[float | None, str | None]:
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            data = metrics[key][0].get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity")
    if metrics.get("cvssMetricV2"):
        metric = metrics["cvssMetricV2"][0]
        return metric.get("cvssData", {}).get("baseScore"), metric.get("baseSeverity")
    return None, None


def simplify(cve: dict) -> dict:
    description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, severity = _cvss(cve.get("metrics", {}))
    matches = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            if node.get("negate"):
                continue
            for match in node.get("cpeMatch", []):
                if match.get("vulnerable"):
                    matches.append({k: match[k] for k in (
                        "criteria", "versionStartIncluding", "versionStartExcluding",
                        "versionEndIncluding", "versionEndExcluding") if match.get(k) is not None})
    return {
        "id": cve["id"],
        "description": description[:500],
        "cvss": score,
        "severity": (severity or "").upper() or None,
        "published": cve.get("published"),
        "cpe_matches": matches,
    }


def fetch_nvd(*, keyword: str | None = None, cpe_prefix: str | None = None,
              api_key: str | None = None, sleep=time.sleep, get_json=_get_json) -> list[dict]:
    if not (keyword or cpe_prefix):
        raise ValueError("keyword or cpe_prefix required")
    params = {"keywordSearch": keyword} if keyword else {"virtualMatchString": cpe_prefix}
    headers = {"apiKey": api_key} if api_key else None
    delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
    out: list[dict] = []
    start = 0
    while True:
        query = urllib.parse.urlencode({**params, "resultsPerPage": PAGE_SIZE, "startIndex": start})
        data = get_json(f"{NVD_URL}?{query}", headers)
        out.extend(simplify(item["cve"]) for item in data.get("vulnerabilities", []) if "cve" in item)
        page = int(data.get("resultsPerPage") or 0)
        start += page
        if page == 0 or start >= int(data.get("totalResults") or 0):
            return out
        sleep(delay)


def build_cache(keywords: list[str], cpes: list[str], *, api_key: str | None = None,
                fetch_nvd_fn=fetch_nvd, fetch_kev_fn=fetch_kev, sleep=time.sleep,
                fetch_oui_fn=None) -> dict:
    delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
    cves: dict[str, dict] = {}
    prefixes = []
    for cpe in cpes:
        parsed = parse_cpe(cpe)
        if parsed:
            prefixes.append(f"cpe:2.3:{parsed['part']}:{parsed['vendor']}:{parsed['product']}")
    queries = [("keyword", k) for k in keywords] + [("cpe", p) for p in dict.fromkeys(prefixes)]
    failed = []
    for i, (kind, value) in enumerate(queries):
        log.info("NVD query %d/%d: %s=%s", i + 1, len(queries), kind, value)
        try:
            results = (fetch_nvd_fn(keyword=value, api_key=api_key) if kind == "keyword"
                       else fetch_nvd_fn(cpe_prefix=value, api_key=api_key))
        except OSError as exc:  # one product failing must not throw away all the others
            log.warning("Skipping %s=%s after repeated failures: %s", kind, value, exc)
            failed.append(value)
            results = []
        for cve in results:
            cves[cve["id"]] = cve
        if i + 1 < len(queries):
            sleep(delay)
    if queries and len(failed) == len(queries):
        raise OSError("NVD did not answer any query")
    if failed:
        log.warning("%d of %d NVD queries failed; run the update again later to fill them in",
                    len(failed), len(queries))
    log.info("Downloading CISA Known Exploited Vulnerabilities list")
    cache = {
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": {"nvd": NVD_URL, "kev": KEV_URL},
        "queries": {"keywords": keywords, "cpes": list(dict.fromkeys(prefixes))},
        "kev": fetch_kev_fn(),
        "cves": sorted(cves.values(), key=lambda c: c["id"]),
    }
    if fetch_oui_fn is not None:
        log.info("Downloading IEEE network-card maker list (OUI)")
        try:
            cache["oui"] = fetch_oui_fn()
        except Exception as exc:  # noqa: BLE001 - maker names are a nice-to-have
            log.warning("Could not download the OUI list: %s", exc)
    return cache


def cache_summary(cache: dict) -> dict:
    return {"generated": cache.get("generated"), "cves": len(cache.get("cves", [])),
            "kev": len(cache.get("kev", {})), "oui": len(cache.get("oui", {}))}


def meta_path(cache_path: str | Path) -> Path:
    path = Path(cache_path)
    return path.with_name(path.stem + ".meta.json")


def write_cache(cache: dict, out: str | Path) -> None:
    """Write the cache plus a small summary file (read by the console)."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps({k: v for k, v in cache.items() if not k.startswith("_")}), encoding="utf-8")
    os.replace(tmp, out)
    meta_path(out).write_text(json.dumps(cache_summary(cache)), encoding="utf-8")


def load_cache(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


# ---------------------------------------------------------------- matching
def parse_cpe(value: str) -> dict | None:
    parts = str(value).split(":")
    if len(parts) < 6 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return {"part": parts[2], "vendor": parts[3], "product": parts[4], "version": parts[5]}


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text).lower())


def version_tuple(value) -> tuple[int, ...] | None:
    found = _VERSION_RE.search(str(value or ""))
    if not found:
        return None
    return tuple(int(x) for x in re.split(r"[._]", found.group()))


def _cmp(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def version_in_range(version, match: dict) -> bool | None:
    """True/False when decidable, None when the version cannot be compared."""
    have = version_tuple(version)
    cpe = parse_cpe(match.get("criteria", ""))
    if have is None or cpe is None:
        return None
    if cpe["version"] not in ("*", "-", ""):
        exact = version_tuple(cpe["version"])
        return None if exact is None else _cmp(have, exact) == 0
    checks = (
        ("versionStartIncluding", lambda c: c >= 0),
        ("versionStartExcluding", lambda c: c > 0),
        ("versionEndIncluding", lambda c: c <= 0),
        ("versionEndExcluding", lambda c: c < 0),
    )
    for key, ok in checks:
        if key in match:
            bound = version_tuple(match[key])
            if bound is None:
                return None
            if not ok(_cmp(have, bound)):
                return False
    return True


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9]+", str(text).lower())
            if len(t) >= 3 and t not in GENERIC_TOKENS}


def _cpe_index(cache: dict) -> dict:
    """(vendor, product) -> [(cve, cpe match)], built once per loaded cache."""
    index = cache.get("_cpe_index")
    if index is None:
        index = {}
        for cve in cache.get("cves", []):
            for m in cve.get("cpe_matches", []):
                parsed = parse_cpe(m.get("criteria", ""))
                if parsed:
                    index.setdefault((_norm(parsed["vendor"]), _norm(parsed["product"])), []).append((cve, m))
        cache["_cpe_index"] = index
    return index


def match(cache: dict, *, identity: dict | None = None, cpe: str | None = None) -> list[dict]:
    """Candidate CVEs for one asset, KEV first, then by CVSS."""
    if cpe:
        want = parse_cpe(cpe)
        if not want:
            return []
        vendor, product = _norm(want["vendor"]), _norm(want["product"])
        version = want["version"] if want["version"] not in ("*", "-", "") else None
        product_text = ""
    elif identity:
        vendor = _norm(identity.get("VendorName", ""))
        product = None
        product_text = _norm(" ".join(str(identity.get(k, ""))
                                       for k in ("ProductName", "ProductCode", "ModelName")))
        version = identity.get("MajorMinorRevision")
    else:
        return []
    if not vendor:
        return []

    kev = cache.get("kev", {})
    best: dict[str, dict] = {}
    if product is not None:
        candidates = _cpe_index(cache).get((vendor, product), [])
    else:
        candidates = ((cve, m) for cve in cache.get("cves", []) for m in cve.get("cpe_matches", []))
    for cve, m in candidates:
        parsed = parse_cpe(m.get("criteria", ""))
        if not parsed:
            continue
        cve_vendor = _norm(parsed["vendor"])
        if product is not None:  # known CPE (inventory or service banner): exact vendor+product
            if cve_vendor != vendor or _norm(parsed["product"]) != product:
                continue
        else:  # inferred from the Modbus device identity: fuzzy
            vendor_ok = cve_vendor == vendor or (len(cve_vendor) >= 4 and (cve_vendor in vendor or vendor in cve_vendor))
            if not vendor_ok:
                continue
            if not any(tok in product_text for tok in _tokens(parsed["product"].replace("_", " "))):
                continue
        in_range = version_in_range(version, m) if version else None
        if in_range is False:
            continue
        if in_range:
            confidence = "exact" if product is not None else "version"
        else:
            confidence = "product"
        prev = best.get(cve["id"])
        if prev is None or CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[prev["confidence"]]:
            best[cve["id"]] = {
                "id": cve["id"],
                "severity": cve.get("severity"),
                "cvss": cve.get("cvss"),
                "description": cve.get("description", ""),
                "criteria": m.get("criteria"),
                "confidence": confidence,
                "kev": cve["id"] in kev,
                "kev_info": kev.get(cve["id"]),
            }
    return sorted(best.values(), key=lambda r: (not r["kev"], -(r["cvss"] or 0), r["id"]))


# --------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="scanner.cve_feed", description="Build/inspect the offline CVE cache.")
    sub = parser.add_subparsers(dest="command", required=True)
    upd = sub.add_parser("update", help="Download NVD + CISA KEV data into a cache file")
    upd.add_argument("--keyword", action="append", default=[], help="NVD keyword search (repeatable)")
    upd.add_argument("--cpe", action="append", default=[], help="CPE 2.3 name (repeatable)")
    upd.add_argument("--from-inventory", help="site.toml: use every [[assets]] cpe")
    upd.add_argument("--common", action="store_true",
                     help="Include common server software the scanner recognises (SSH, web, FTP, mail, databases)")
    upd.add_argument("--oui", action="store_true", help="Also download the IEEE network-card maker list")
    upd.add_argument("--out", default="data/cve_cache.json")
    show = sub.add_parser("show", help="Summarize a cache file")
    show.add_argument("cache", nargs="?", default="data/cve_cache.json")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    if args.command == "show":
        cache = load_cache(args.cache)
        print(f"generated {cache.get('generated')}: {len(cache.get('cves', []))} CVEs, "
              f"{len(cache.get('kev', {}))} KEV entries, queries={cache.get('queries')}")
        return 0

    cpes = list(args.cpe)
    if args.common:
        cpes += [f"{prefix}:*" for prefix in COMMON_PRODUCTS]
    if args.from_inventory:
        from scanner.inventory import load_inventory
        cpes += [a["cpe"] for a in load_inventory(args.from_inventory).values() if a.get("cpe")]
    if not (args.keyword or cpes):
        parser.error("give at least one --keyword, --cpe, --common or --from-inventory with cpe entries")
    try:
        cache = build_cache(args.keyword, cpes, api_key=os.environ.get("NVD_API_KEY"),
                            fetch_oui_fn=fetch_oui if args.oui else None)
    except OSError as exc:
        log.error("Download failed after %d attempts: %s. The vulnerability sites may be busy or "
                  "rate-limiting: try again in a few minutes (setting NVD_API_KEY makes this much less "
                  "likely). If it keeps failing, check this machine's internet access or proxy.", RETRIES, exc)
        return 1
    write_cache(cache, args.out)
    s = cache_summary(cache)
    log.info("Wrote %s: %d CVEs, %d known-exploited, %d network-card makers", args.out, s["cves"], s["kev"], s["oui"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
