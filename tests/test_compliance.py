"""Compliance map: findings to IEC 62443 / NIST CSF controls, with evidence of practice."""
from analyst.compliance import CONTROLS, build, controls_for


def f(title, sev="HIGH", category="exposure", port=0):
    return {"host": "10.0.0.10", "title": title, "severity": sev, "category": category, "port": port}


def test_controls_for_findings():
    assert "62443 SR 5.1" in controls_for(f("Modbus/TCP has no authentication or encryption", port=502))
    assert "62443 SR 1.5" in controls_for(f("Default password risk: Moxa NPort", category="auth"))
    assert "62443-2-3 patching" in controls_for(f("CVE-2021-1234: Apache httpd", category="version"))
    assert "62443 SR 4.1" in controls_for(f("Password sent in cleartext (HTTP Basic auth)", category="auth"))
    assert "CSF ID.AM-01" in controls_for(f("Unknown device (not in inventory)", category="inventory"))
    assert all(c in CONTROLS for t in ("x", "Modbus/TCP has no authentication") for c in controls_for(f(t)))


def test_build_counts_gaps_and_evidence():
    devices = [{"ip": "10.0.0.10", "seen_by": ["scan"], "in_inventory": True,
                "findings": [f("Modbus/TCP has no authentication or encryption", port=502),
                             f("Modbus service reachable", sev="INFO")]}]
    out = build(devices, inventory=True, sensor_alerts=4, scheduled=1,
                fixes=[{"state": "verified"}, {"state": "pending"}])
    rows = {r["id"]: r for r in out["controls"]}
    assert rows["62443 SR 5.1"]["status"] == "gaps" and rows["62443 SR 5.1"]["by_severity"] == {"HIGH": 1}
    assert rows["62443 SR 5.1"]["devices"] == 1
    assert rows["62443 SR 4.1"]["status"] == "gaps"              # Modbus has no encryption either
    assert rows["62443 SR 1.13"]["status"] == "no_gaps_found"    # never "compliant"
    assert rows["CSF DE.CM-01"]["evidence"] == ["passive sensor raised 4 alert(s)", "1 scheduled scan(s) watch for changes"]
    assert rows["CSF RS.MI-02"]["evidence"] == ["1 fix(es) verified by later scans"]
    assert out["controls"][0]["status"] == "gaps"                 # gaps first
    assert "not an audit" in out["disclaimer"]
