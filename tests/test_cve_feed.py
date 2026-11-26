"""CVE cache building and CPE/version matching (scanner/cve_feed.py)."""
from scanner import cve_feed

CACHE = {
    "kev": {"CVE-2099-0001": {"required_action": "Apply updates per vendor instructions."}},
    "cves": [
        {"id": "CVE-2099-0001", "severity": "HIGH", "cvss": 8.6, "description": "PLC DoS",
         "cpe_matches": [{"criteria": "cpe:2.3:o:schneider-electric:modicon_m340_firmware:*:*:*:*:*:*:*:*",
                          "versionEndExcluding": "3.50"}]},
        {"id": "CVE-2099-0002", "severity": "CRITICAL", "cvss": 9.8, "description": "Auth bypass",
         "cpe_matches": [{"criteria": "cpe:2.3:o:schneider-electric:modicon_m340_firmware:2.10:*:*:*:*:*:*:*"}]},
        {"id": "CVE-2099-0003", "severity": "MEDIUM", "cvss": 5.0, "description": "Other vendor",
         "cpe_matches": [{"criteria": "cpe:2.3:o:siemens:simatic_s7-1200_firmware:*:*:*:*:*:*:*:*"}]},
    ],
}


def test_version_range_rules():
    m = {"criteria": "cpe:2.3:o:v:p:*:*:*:*:*:*:*:*",
         "versionStartIncluding": "2.0", "versionEndExcluding": "3.5"}
    assert cve_feed.version_in_range("3.4", m) is True
    assert cve_feed.version_in_range("v3.50", m) is False
    assert cve_feed.version_in_range("2", m) is True
    assert cve_feed.version_in_range("1.9.9", m) is False
    assert cve_feed.version_in_range("unknown", m) is None


def test_exact_version_criteria():
    m = {"criteria": "cpe:2.3:o:v:p:2.10:*:*:*:*:*:*:*"}
    assert cve_feed.version_in_range("2.10", m) is True
    assert cve_feed.version_in_range("2.11", m) is False


def test_inventory_cpe_match_with_kev():
    hits = cve_feed.match(CACHE, cpe="cpe:2.3:o:schneider-electric:modicon_m340_firmware:3.40")
    assert [h["id"] for h in hits] == ["CVE-2099-0001"]   # 0002 is for 2.10 only
    assert hits[0]["kev"] and hits[0]["confidence"] == "exact"


def test_identity_fuzzy_match():
    identity = {"VendorName": "Schneider Electric", "ProductName": "Modicon M340 CPU",
                "MajorMinorRevision": "v2.10"}
    hits = {h["id"]: h for h in cve_feed.match(CACHE, identity=identity)}
    assert set(hits) == {"CVE-2099-0001", "CVE-2099-0002"}
    assert hits["CVE-2099-0002"]["confidence"] == "version"
    # KEV entries sort first
    assert cve_feed.match(CACHE, identity=identity)[0]["id"] == "CVE-2099-0001"


def test_identity_without_version_is_product_confidence():
    hits = cve_feed.match(CACHE, identity={"VendorName": "Siemens", "ProductName": "SIMATIC S7-1200"})
    assert [h["id"] for h in hits] == ["CVE-2099-0003"]
    assert hits[0]["confidence"] == "product"


def test_unrelated_vendor_no_match():
    assert cve_feed.match(CACHE, identity={"VendorName": "Acme", "ProductName": "Modicon"}) == []


def test_simplify_nvd_record():
    raw = {
        "id": "CVE-2099-0100",
        "descriptions": [{"lang": "en", "value": "desc"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:a:b:*:*:*:*:*:*:*:*", "versionEndExcluding": "2"},
            {"vulnerable": False, "criteria": "cpe:2.3:h:a:hw:-:*:*:*:*:*:*:*"},
        ]}]}],
    }
    out = cve_feed.simplify(raw)
    assert out["severity"] == "HIGH" and out["cvss"] == 7.5
    assert out["cpe_matches"] == [{"criteria": "cpe:2.3:o:a:b:*:*:*:*:*:*:*:*", "versionEndExcluding": "2"}]


def test_fetch_nvd_paginates():
    pages = [
        {"resultsPerPage": 1, "totalResults": 2, "vulnerabilities": [{"cve": {"id": "CVE-1"}}]},
        {"resultsPerPage": 1, "totalResults": 2, "vulnerabilities": [{"cve": {"id": "CVE-2"}}]},
    ]
    urls = []

    def fake_get(url, headers=None):
        urls.append(url)
        return pages[len(urls) - 1]

    out = cve_feed.fetch_nvd(keyword="modicon", sleep=lambda s: None, get_json=fake_get)
    assert [c["id"] for c in out] == ["CVE-1", "CVE-2"]
    assert "startIndex=1" in urls[1] and "keywordSearch=modicon" in urls[0]


def test_parse_oui_csv():
    text = ("Registry,Assignment,Organization Name,Organization Address\n"
            "MA-L,000C29,\"VMware, Inc.\",Palo Alto US\n"
            "MA-L,0080F4,TELEMECANIQUE ELECTRIQUE,FR\n"
            "MA-L,bad,Ignored,\n")
    assert cve_feed.parse_oui_csv(text) == {"000C29": "VMware, Inc.", "0080F4": "TELEMECANIQUE ELECTRIQUE"}


def test_write_cache_and_summary(tmp_path):
    out = tmp_path / "cve_cache.json"
    cache = {"generated": "2026-11-23T00:00:00Z", "kev": {"A": {}}, "cves": CACHE["cves"], "oui": {"000C29": "VMware"}}
    cve_feed.match(cache, cpe="cpe:2.3:o:schneider-electric:modicon_m340_firmware:3.40")  # builds the in-memory index
    cve_feed.write_cache(cache, out)
    import json
    saved = json.loads(out.read_text())
    assert "_cpe_index" not in saved and len(saved["cves"]) == 3
    assert json.loads(cve_feed.meta_path(out).read_text()) == {
        "generated": "2026-11-23T00:00:00Z", "cves": 3, "kev": 1, "oui": 1}


def test_update_common_queries_every_known_product(tmp_path, monkeypatch):
    captured = {}

    def fake_build(keywords, cpes, **kw):
        captured["cpes"], captured["oui"] = cpes, kw.get("fetch_oui_fn")
        return {"generated": "now", "kev": {}, "cves": []}

    monkeypatch.setattr(cve_feed, "build_cache", fake_build)
    assert cve_feed.main(["update", "--common", "--oui", "--out", str(tmp_path / "c.json")]) == 0
    prefixes = {":".join(c.split(":")[:5]) for c in captured["cpes"]}
    assert prefixes == set(cve_feed.COMMON_PRODUCTS)
    assert captured["oui"] is cve_feed.fetch_oui
    assert (tmp_path / "c.meta.json").exists()


def test_build_cache_merges_queries():
    def fake_nvd(keyword=None, cpe_prefix=None, api_key=None):
        return [{"id": "CVE-A", "cpe_matches": []}, {"id": f"CVE-{keyword or 'cpe'}", "cpe_matches": []}]

    cache = cve_feed.build_cache(
        ["x"], ["cpe:2.3:o:v:p:1.0", "cpe:2.3:o:v:p:2.0"],
        fetch_nvd_fn=fake_nvd, fetch_kev_fn=lambda: {"CVE-A": {}}, sleep=lambda s: None,
    )
    assert [c["id"] for c in cache["cves"]] == ["CVE-A", "CVE-cpe", "CVE-x"]
    assert cache["queries"]["cpes"] == ["cpe:2.3:o:v:p"]  # de-duplicated prefix
    assert "CVE-A" in cache["kev"]


def test_download_retries_dropped_connections(monkeypatch):
    import ssl
    import urllib.error

    from scanner import cve_feed
    waits, calls = [], []

    def flaky():
        calls.append(1)
        if len(calls) < 3:
            raise urllib.error.URLError(ssl.SSLError("UNEXPECTED_EOF_WHILE_READING"))
        return {"ok": True}

    assert cve_feed._retrying(flaky, "https://services.nvd.nist.gov/x", sleep=waits.append) == {"ok": True}
    assert len(calls) == 3 and waits == [5.0, 10.0]


def test_download_gives_up_after_retries_and_skips_failed_product():
    from scanner import cve_feed

    def fetch_nvd(cpe_prefix=None, keyword=None, api_key=None):
        if "openssh" in (cpe_prefix or ""):
            raise OSError("connection reset")
        return [{"id": "CVE-2024-0001"}]

    cache = cve_feed.build_cache([], ["cpe:2.3:a:openbsd:openssh:*", "cpe:2.3:a:f5:nginx:*"],
                                 fetch_nvd_fn=fetch_nvd, fetch_kev_fn=dict, sleep=lambda s: None)
    assert [c["id"] for c in cache["cves"]] == ["CVE-2024-0001"]
