"""Discovery -> findings assessment (scanner/assess.py)."""
from scanner.assess import assess
from scanner.discover import Host, normalize_identity
from scanner.findings import render_markdown
from scanner.signatures import match_cves


def by_title(findings):
    return {f.title: f for f in findings}


def test_modbus_host_yields_auth_findings():
    h = Host(ip="10.0.0.5", open_ports={502: "Modbus/TCP"},
             modbus={"reachable": True, "unauth_read": True, "identity": {}})
    found = by_title(assess([h]))
    assert found["Modbus/TCP has no authentication or encryption"].severity == "HIGH"
    assert "Unauthenticated holding-register read confirmed" in found


def test_insecure_management_services():
    h = Host(ip="10.0.0.6", open_ports={23: "Telnet", 5900: "VNC", 22: "SSH"},
             banners={23: "PLC-1 login:"})
    found = by_title(assess([h]))
    assert found["Telnet enabled"].severity == "HIGH"
    assert found["VNC exposed"].severity == "HIGH"
    assert "Banner: PLC-1 login:" in found["Telnet service reachable"].detail
    assert not any(f.category == "config" and f.port == 22 for f in found.values())


def test_unknown_asset_flagged_with_inventory():
    known = Host(ip="10.0.0.10", open_ports={502: "Modbus/TCP"})
    rogue = Host(ip="10.0.0.77", open_ports={502: "Modbus/TCP"})
    findings = assess([known, rogue], inventory={"10.0.0.10": {"name": "PLC-1", "cpe": None}})
    unknown = [f for f in findings if f.category == "inventory"]
    assert [f.host for f in unknown] == ["10.0.0.77"] and unknown[0].severity == "HIGH"


def test_no_unknown_asset_findings_without_inventory():
    findings = assess([Host(ip="10.0.0.77", open_ports={80: "HTTP"})])
    assert not any(f.category == "inventory" for f in findings)


def test_cve_findings_from_cache_and_inventory_cpe():
    cache = {
        "kev": {"CVE-2099-0001": {"required_action": "Patch now."}},
        "cves": [{"id": "CVE-2099-0001", "severity": "HIGH", "cvss": 8.6, "description": "DoS",
                  "cpe_matches": [{"criteria": "cpe:2.3:o:acme:plc_firmware:*:*:*:*:*:*:*:*",
                                   "versionEndExcluding": "2.0"}]}],
    }
    h = Host(ip="10.0.0.10", open_ports={502: "Modbus/TCP"}, modbus={"identity": {}})
    inventory = {"10.0.0.10": {"name": "PLC", "cpe": "cpe:2.3:o:acme:plc_firmware:1.5"}}
    cve = [f for f in assess([h], cve_cache=cache, inventory=inventory) if f.category == "version"]
    assert len(cve) == 1
    assert cve[0].severity == "CRITICAL" and "[KEV]" in cve[0].title
    assert cve[0].recommendation == "Patch now."


def test_identity_disclosure_and_markdown():
    h = Host(ip="10.0.0.7", open_ports={502: "Modbus/TCP"},
             modbus={"identity": {"VendorName": "ExampleCorp"}, "unauth_read": False})
    findings = assess([h])
    assert any(f.title == "Device identity disclosed" for f in findings)
    md = render_markdown(findings, "10.0.0.0/24", {"ticket": "CHG-9"})
    assert "ExampleCorp" in md and "CHG-9" in md and "# ICS Assessment Report" in md


def test_normalize_identity_maps_object_ids():
    assert normalize_identity({0: b"Schneider Electric", 2: b"v3.40"}) == {
        "VendorName": "Schneider Electric", "MajorMinorRevision": "v3.40"}


def test_signature_match_empty_by_default():
    assert match_cves({"VendorName": "AnyVendor", "MajorMinorRevision": "9.9"}) == []
