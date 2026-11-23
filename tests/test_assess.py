"""Devices -> findings and device summaries (scanner/assess.py)."""
from scanner.assess import assess, describe
from scanner.discover import Host, normalize_identity
from scanner.findings import render_markdown
from scanner.signatures import match_cves


def by_title(findings):
    return {f.title: f for f in findings}


def svc(product, key, version, cpes=(), **extra):
    return {"service": "x", "product": product, "product_key": key, "version": version, "cpes": list(cpes), **extra}


def test_modbus_host_yields_auth_findings():
    h = Host(ip="10.0.0.5", open_ports={502: "Modbus/TCP"},
             modbus={"reachable": True, "unauth_read": True, "identity": {}})
    found = by_title(assess([h]))
    assert found["Modbus/TCP has no authentication or encryption"].severity == "HIGH"
    assert "Unauthenticated holding-register read confirmed" in found


def test_insecure_management_services():
    h = Host(ip="10.0.0.6", open_ports={23: "Telnet", 5900: "VNC", 22: "SSH"}, banners={23: "PLC-1 login:"})
    found = by_title(assess([h]))
    assert found["Telnet enabled"].severity == "HIGH"
    assert found["VNC exposed"].severity == "HIGH"
    assert "Banner: PLC-1 login:" in found["Telnet service reachable"].detail
    assert not any(f.category == "exposure" and f.port == 22 for f in found.values())


def test_other_industrial_protocols_are_high():
    h = Host(ip="10.0.0.7", open_ports={102: "Siemens S7comm (ISO-TSAP)", 44818: "EtherNet/IP (CIP)"})
    titles = {f.title: f.severity for f in assess([h])}
    assert titles["Industrial protocol reachable: Siemens S7comm (ISO-TSAP)"] == "HIGH"
    assert titles["Industrial protocol reachable: EtherNet/IP (CIP)"] == "HIGH"


def test_dangerous_it_services():
    h = Host(ip="10.0.0.8", open_ports={2375: "Docker API", 6379: "Redis", 445: "SMB", 9100: "Raw printing"})
    sev = {f.title: f.severity for f in assess([h])}
    assert sev["Docker API exposed without TLS"] == "CRITICAL"
    assert sev["Redis reachable"] == "HIGH"
    assert sev["Windows file sharing (SMB) reachable"] == "MEDIUM"
    assert sev["Raw printing port reachable"] == "LOW"


def test_builtin_version_check_on_service_without_database():
    h = Host(ip="10.0.0.9", open_ports={22: "SSH"},
             services={22: svc("OpenSSH", "openssh", "8.9p1", ["cpe:2.3:a:openbsd:openssh:8.9p1"])})
    found = by_title(assess([h]))
    f = found["CVE-2024-6387: OpenSSH \"regreSSHion\" remote code execution"]
    assert f.severity == "HIGH" and f.port == 22 and "OpenSSH 8.9p1" in f.detail
    assert "back-port" in f.detail  # honest about version-only detection


def test_database_matches_service_version_and_dedupes_builtin():
    cache = {
        "kev": {"CVE-2024-6387": {"required_action": "Apply mitigations per vendor instructions."}},
        "cves": [
            {"id": "CVE-2024-6387", "severity": "HIGH", "cvss": 8.1, "description": "race",
             "cpe_matches": [{"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                              "versionStartIncluding": "8.5", "versionEndExcluding": "9.8"}]},
            {"id": "CVE-2099-0007", "severity": "MEDIUM", "cvss": 5.3, "description": "other bug",
             "cpe_matches": [{"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                              "versionEndExcluding": "9.0"}]},
            {"id": "CVE-2099-0008", "severity": "HIGH", "cvss": 7.5, "description": "fixed long ago",
             "cpe_matches": [{"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                              "versionEndExcluding": "7.0"}]},
        ],
    }
    h = Host(ip="10.0.0.9", open_ports={22: "SSH"},
             services={22: svc("OpenSSH", "openssh", "8.9p1", ["cpe:2.3:a:openbsd:openssh:8.9p1"])})
    vulns = [f for f in assess([h], cve_cache=cache) if f.category == "version"]
    ids = sorted(f.evidence["cve"] for f in vulns)
    assert ids == ["CVE-2024-6387", "CVE-2099-0007"]  # 6387 once (built-in), 0008 not in range


def test_builtin_check_keeps_kev_flag_from_database():
    cache = {"kev": {"CVE-2018-15473": {}}, "cves": []}
    h = Host(ip="10.0.0.9", open_ports={22: "SSH"},
             services={22: svc("OpenSSH", "openssh", "7.4p1", ["cpe:2.3:a:openbsd:openssh:7.4p1"])})
    f = next(f for f in assess([h], cve_cache=cache) if f.evidence.get("cve") == "CVE-2018-15473")
    assert f.severity == "CRITICAL" and f.title.endswith("[KEV]") and f.evidence["kev"] is True


def test_kev_database_hit_is_critical():
    cache = {"kev": {"CVE-2099-0100": {}}, "cves": [
        {"id": "CVE-2099-0100", "severity": "HIGH", "cvss": 8.8, "description": "x",
         "cpe_matches": [{"criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.25"}]}]}
    h = Host(ip="10.0.0.2", open_ports={80: "HTTP"},
             services={80: svc("nginx", "nginx", "1.24.0", ["cpe:2.3:a:f5:nginx:1.24.0"])})
    hit = next(f for f in assess([h], cve_cache=cache) if f.evidence.get("cve") == "CVE-2099-0100")
    assert hit.severity == "CRITICAL" and "[KEV]" in hit.title


def test_http_cleartext_password_and_old_tls():
    h = Host(ip="10.0.0.3", open_ports={80: "HTTP", 443: "HTTPS"},
             services={80: {"service": "HTTP", "http": {"auth": "Basic", "server": ""}},
                       443: {"service": "HTTPS", "tls": "TLSv1", "http": {"auth": ""}}})
    titles = {f.title for f in assess([h])}
    assert "Password sent in cleartext (HTTP Basic auth)" in titles
    assert "Outdated encryption (TLSv1)" in titles


def test_device_without_open_ports_is_reported():
    h = Host(ip="10.0.0.4", found_by=["arp"], mac="00:0c:29:01:02:03")
    findings = assess([h])
    assert [f.title for f in findings] == ["Device found (no common services open)"]
    assert "firewalled" in findings[0].detail
    devices = describe([h], findings, cve_cache={"oui": {"000C29": "VMware, Inc."}})
    assert devices[0]["vendor"] == "VMware, Inc." and devices[0]["worst"] is None
    assert devices[0]["type"] == "Device (no common services open)" and devices[0]["firewalled"]


def test_unknown_device_flagged_with_inventory():
    known = Host(ip="10.0.0.10", open_ports={502: "Modbus/TCP"})
    rogue = Host(ip="10.0.0.77", open_ports={502: "Modbus/TCP"})
    silent = Host(ip="10.0.0.78")
    findings = assess([known, rogue, silent], inventory={"10.0.0.10": {"name": "PLC-1", "cpe": None}})
    unknown = {f.host: f.severity for f in findings if f.category == "inventory"}
    assert unknown == {"10.0.0.77": "HIGH", "10.0.0.78": "MEDIUM"}


def test_no_unknown_device_findings_without_inventory():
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


def test_describe_orders_worst_first_and_lists_software():
    a = Host(ip="10.0.0.20", open_ports={80: "HTTP"}, answered=True,
             services={80: svc("nginx", "nginx", "1.25.3")})
    b = Host(ip="10.0.0.21", open_ports={2375: "Docker API"}, answered=True)
    findings = assess([a, b])
    devices = describe([a, b], findings, inventory={"10.0.0.20": {"name": "Web HMI"}})
    assert [d["ip"] for d in devices] == ["10.0.0.21", "10.0.0.20"]
    assert devices[0]["worst"] == "CRITICAL"
    web = devices[1]
    assert web["name"] == "Web HMI" and web["services"][0]["product"] == "nginx"
    md = render_markdown(findings, "10.0.0.0/24", {"ticket": "CHG-9"}, devices)
    assert "## Devices found" in md and "nginx 1.25.3" in md and "CHG-9" in md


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
