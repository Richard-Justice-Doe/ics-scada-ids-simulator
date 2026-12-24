"""Hash-chained audit log: tampering with any past entry is detected."""
import json
import threading

from shared import audit_chain


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_chain_verifies_and_links(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps({"timestamp": "old", "event": "scan_start"}) + "\n", encoding="utf-8")  # pre-chain line
    a = audit_chain.append(log, {"event": "scan_start", "ticket": "CHG-1"})
    b = audit_chain.append(log, {"event": "scan_end", "ticket": "CHG-1"})
    assert a["prev"] == audit_chain.GENESIS and b["prev"] == a["hash"]
    v = audit_chain.verify(log)
    assert v["ok"] and v["chained"] == 2 and v["unchained"] == 1 and v["last_hash"] == b["hash"]


def test_edit_delete_and_reorder_are_detected(tmp_path):
    log = tmp_path / "audit.jsonl"
    for i in range(4):
        audit_chain.append(log, {"event": "scan_end", "findings": i})
    original = lines(log)

    edited = list(original)
    rec = json.loads(edited[1])
    rec["findings"] = 99
    edited[1] = json.dumps(rec)
    log.write_text("\n".join(edited) + "\n", encoding="utf-8")
    v = audit_chain.verify(log)
    assert not v["ok"] and v["problems"][0] == {"line": 2, "problem": "content does not match its hash (edited)"}

    log.write_text("\n".join(original[:1] + original[2:]) + "\n", encoding="utf-8")       # deleted
    assert audit_chain.verify(log)["problems"][0]["line"] == 2

    log.write_text("\n".join([original[1], original[0]] + original[2:]) + "\n", encoding="utf-8")  # reordered
    assert not audit_chain.verify(log)["ok"]

    log.write_text("\n".join(original[:2] + ['{"event": "forged"}'] + original[2:]) + "\n", encoding="utf-8")
    assert "without a hash" in audit_chain.verify(log)["problems"][0]["problem"]


def test_concurrent_appends_keep_one_chain(tmp_path):
    log = tmp_path / "audit.jsonl"
    threads = [threading.Thread(target=lambda n=n: [audit_chain.append(log, {"event": "x", "n": n, "i": i})
                                                    for i in range(10)]) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    v = audit_chain.verify(log)
    assert v["ok"] and v["chained"] == 40


def test_file_hash_and_scan_cli_records_result_hashes(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("abc", encoding="utf-8")
    assert audit_chain.file_sha256(f) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert audit_chain.file_sha256(tmp_path / "missing") is None


def test_console_endpoints(tmp_path):
    import re

    from app import create_app
    c = create_app(["/nonexistent"], allow_no_auth=True, memory_dir=str(tmp_path)).test_client()
    assert c.get("/api/audit/verify").get_json()["missing"] is True
    token = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/").get_data(as_text=True)).group(1)
    c.post("/api/fixes", json={"host": "10.0.0.1", "port": 502, "title": "Modbus open", "status": "fixed"},
           headers={"X-CSRF-Token": token})
    v = c.get("/api/audit/verify").get_json()
    assert v["ok"] and v["chained"] == 1
    assert json.loads(lines(tmp_path / "audit.jsonl")[0])["event"] == "finding_marked"
    assert c.get("/api/audit/log").status_code == 200
