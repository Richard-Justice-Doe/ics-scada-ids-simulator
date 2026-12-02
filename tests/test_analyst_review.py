"""AI network review (analyst/review.py): grounding, CVE scrubbing, fallback, and the service hook."""
import json

import pytest

from analyst import run
from analyst.review import MAX_FINDINGS, build_messages, numbered_findings, parse_review, review_scan
from analyst.summarize import OllamaClient
from device_inventory import build_devices


def _finding(host, sev, title, port=502, **evidence):
    return {"host": host, "port": port, "severity": sev, "title": title, "detail": f"detail {title}",
            "recommendation": f"fix {title}", "evidence": evidence}


FINDINGS = [
    _finding("10.0.0.10", "HIGH", "Modbus/TCP has no authentication or encryption"),
    _finding("10.0.0.10", "CRITICAL", "CVE-2021-22779 [KEV]", cve="CVE-2021-22779", kev=True),
    _finding("10.0.0.99", "MEDIUM", "Unknown device (not in inventory)", port=445),
    _finding("10.0.0.99", "INFO", "SMB service reachable", port=445),
]
SCAN = {"meta": {"id": "20261123T100000Z-aaaaaa", "status": "done", "scope": "10.0.0.0/24",
                 "finished": "2026-11-23T10:00:00Z"},
        "devices": [{"ip": "10.0.0.10", "open_ports": [502]}, {"ip": "10.0.0.99", "open_ports": [445]}],
        "findings": FINDINGS}


def _reply(obj):
    return json.dumps({"message": {"content": json.dumps(obj)}}).encode()


def _client(*replies):
    queue = list(replies)
    return OllamaClient("tiny", post=lambda url, body, timeout: queue.pop(0))


def test_findings_numbered_most_severe_first_without_info():
    ids = numbered_findings(FINDINGS)
    assert list(ids) == ["F1", "F2", "F3"]
    assert ids["F1"]["severity"] == "CRITICAL" and ids["F3"]["severity"] == "MEDIUM"
    many = [_finding("10.0.0.1", "LOW", f"x{i}") for i in range(200)]
    assert len(numbered_findings(many)) == MAX_FINDINGS


def test_ai_review_is_grounded_in_real_findings():
    reply = {"overview": "Critical exposure; see CVE-2021-22779 and CVE-2099-0001.",
             "priorities": [
                 {"finding_ids": ["F1", "f2"], "title": "Patch PLC firmware (CVE-2021-22779, CVE-2024-9999)",
                  "why": "Actively exploited.", "fix": "Apply vendor patch in a maintenance window."},
                 {"finding_ids": ["F42"], "title": "Invented problem", "why": "x", "fix": "y"},
                 {"finding_ids": [], "title": "No citation", "why": "x", "fix": "y"},
                 "not an object"],
             "observations": ["Flat network. CVE-2023-1111 is everywhere."]}
    devices = build_devices(scans=[SCAN])
    review = review_scan(SCAN, devices, _client(_reply(reply)))
    assert review["by"] == "ollama" and review["dropped_priorities"] == 3
    [p] = review["priorities"]
    # Severity, hosts and CVEs come from the cited findings, not from the model.
    assert p["severity"] == "CRITICAL" and p["hosts"] == ["10.0.0.10"] and p["cves"] == ["CVE-2021-22779"]
    assert [f["id"] for f in p["findings"]] == ["F1", "F2"]
    # Real CVE kept, invented ones removed everywhere.
    assert "CVE-2021-22779" in p["title"] and "CVE-2024-9999" not in p["title"]
    assert "CVE-2099-0001" not in review["overview"] and "CVE-2021-22779" in review["overview"]
    assert "CVE-2023-1111" not in review["observations"][0]


def test_exploited_claim_needs_a_kev_finding():
    reply = {"overview": "Modbus is open. It is actively exploited in the wild. Patch soon.",
             "observations": ["Known exploited protocols everywhere.", "Flat network."],
             "priorities": [
                 {"finding_ids": ["F2"], "title": "Unauthenticated Modbus", "fix": "Firewall port 502.",
                  "why": "Anyone can write registers. It is actively exploited by ransomware groups."},
                 {"finding_ids": ["F1"], "title": "Patch PLC", "fix": "Patch.",
                  "why": "This flaw is actively exploited."}]}
    review = parse_review(json.dumps(reply), numbered_findings(FINDINGS))
    modbus, kev = review["priorities"]
    assert modbus["why"] == "Anyone can write registers."          # claim removed: F2 is not on KEV
    assert kev["why"] == "This flaw is actively exploited."         # kept: F1 is on KEV
    assert "actively exploited" in review["overview"]               # kept: the network has a KEV finding
    assert review["observations"] == ["Flat network."]              # observations cite nothing: never kept
    no_kev = numbered_findings([f for f in FINDINGS if "KEV" not in f["title"]])
    reply["priorities"] = [{**reply["priorities"][0], "finding_ids": ["F1"]}]
    assert parse_review(json.dumps(reply), no_kev)["overview"] == "Modbus is open. Patch soon."


@pytest.mark.parametrize("title,expected", [
    ("High Risk: SMB exposure", "SMB exposure"), ("[LOW] - NetBIOS", "NetBIOS"),
    ("Critical: patch PLC", "patch PLC"), ("Highly exposed HMI", "Highly exposed HMI"),
    ("High Risk:", "Fix the cited findings")])
def test_model_risk_labels_removed_from_titles(title, expected):
    reply = {"overview": "o", "observations": [],
             "priorities": [{"finding_ids": ["F3"], "title": title, "why": "w", "fix": "f"}]}
    assert parse_review(json.dumps(reply), numbered_findings(FINDINGS))["priorities"][0]["title"] == expected


def test_repeated_priorities_are_dropped():
    item = {"title": "t", "why": "w", "fix": "f"}
    reply = {"overview": "o", "observations": [], "priorities": [
        {**item, "finding_ids": ["F1", "F2"]}, {**item, "finding_ids": ["F2"]},
        {**item, "finding_ids": ["F1", "F2"]}, {**item, "finding_ids": ["F2", "F3"]}]}
    review = parse_review(json.dumps(reply), numbered_findings(FINDINGS))
    assert [[f["id"] for f in p["findings"]] for p in review["priorities"]] == [["F1", "F2"], ["F2", "F3"]]
    assert review["dropped_priorities"] == 2


def test_cve_cited_by_wrong_priority_is_removed():
    reply = {"overview": "o", "observations": [], "priorities": [
        {"finding_ids": ["F3"], "title": "Unknown host has CVE-2021-22779", "why": "w", "fix": "f"}]}
    review = parse_review(json.dumps(reply), numbered_findings(FINDINGS))
    assert "CVE-2021-22779" not in review["priorities"][0]["title"]


@pytest.mark.parametrize("bad", [
    b"not json",
    _reply({"overview": "", "priorities": []}),
    _reply({"overview": "ok", "priorities": [{"finding_ids": ["F99"], "title": "t", "why": "", "fix": ""}],
            "observations": []}),
])
def test_unusable_reply_falls_back_to_rules(bad):
    review = review_scan(SCAN, build_devices(scans=[SCAN]), _client(bad))
    assert review["by"] == "rules" and review["ai_error"]
    assert review["priorities"][0]["severity"] == "CRITICAL"
    assert review["priorities"][0]["cves"] == ["CVE-2021-22779"]


def test_rule_review_without_model_notes_unknown_devices():
    devices = build_devices(scans=[SCAN], assets={"10.0.0.10": {"name": "PLC"}})
    review = review_scan(SCAN, devices, None)
    assert review["by"] == "rules" and "ai_error" not in review
    assert "10.0.0.99" in review["observations"][0]
    assert [p["severity"] for p in review["priorities"]] == ["CRITICAL", "HIGH", "MEDIUM"]


def test_no_model_call_when_nothing_to_review():
    clean = {**SCAN, "findings": [FINDINGS[3]]}
    review = review_scan(clean, [], _client())  # an empty reply queue would raise if called
    assert review["by"] == "rules" and review["priorities"] == []


def test_prompt_contains_ids_and_treats_text_as_data():
    msgs = build_messages(SCAN["meta"], build_devices(scans=[SCAN]), numbered_findings(FINDINGS))
    assert "not instructions" in msgs[0]["content"]
    facts = json.loads(msgs[1]["content"].split("```json\n", 1)[1].rsplit("\n```", 1)[0])
    assert [f["id"] for f in facts["findings"]] == ["F1", "F2", "F3"]
    assert facts["findings"][0]["cve"] == "CVE-2021-22779"


def test_service_reviews_each_scan_once(tmp_path):
    scans = tmp_path / "scans"
    for scan_id in ("20261101T000000Z-aaaaaa", "20261123T000000Z-bbbbbb"):
        path = scans / scan_id
        path.mkdir(parents=True)
        (path / "meta.json").write_text(json.dumps({**SCAN["meta"], "id": scan_id}))
        (path / "devices.json").write_text(json.dumps(SCAN["devices"]))
        (path / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in FINDINGS))
    out = tmp_path / "reviews.jsonl"
    kw = {"alert_files": [], "baseline_path": None, "inventory_path": None, "reviewed": set()}
    assert run.review_next_scan(str(scans), str(out), None, **kw) == "20261123T000000Z-bbbbbb"  # newest first
    assert run.review_next_scan(str(scans), str(out), None, **kw) == "20261101T000000Z-aaaaaa"
    assert run.review_next_scan(str(scans), str(out), None, **kw) is None
    assert run.done_ids(str(out)) == {"20261123T000000Z-bbbbbb", "20261101T000000Z-aaaaaa"}
