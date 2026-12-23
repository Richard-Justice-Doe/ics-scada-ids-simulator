"""Ask AI: grounded context, streaming, learning from ratings, live status, re-review requests, training export."""
import json
import re
import urllib.error

import pytest

from analyst import assistant, run
from analyst.status import read_status, write_status
from analyst.summarize import OllamaClient, OllamaError
from site_memory import SiteMemory

PLC, HMI = "10.0.0.10", "10.0.0.20"


def _finding(host, sev, title, port=502):
    return {"host": host, "port": port, "severity": sev, "title": title, "detail": f"detail {title}",
            "recommendation": "fix", "evidence": {}}


FINDINGS = [_finding(PLC, "HIGH", "Modbus/TCP has no authentication or encryption"),
            _finding(HMI, "HIGH", "Telnet login service open", port=23)]


def _write_scan(root, scan_id="20261201T000000Z-aaaaaa"):
    path = root / scan_id
    path.mkdir(parents=True)
    (path / "meta.json").write_text(json.dumps({"id": scan_id, "status": "done", "scope": "10.0.0.0/24",
                                                "finished": "2026-12-01T00:00:00Z"}))
    (path / "devices.json").write_text(json.dumps([{"ip": PLC, "open_ports": [502]}, {"ip": HMI, "open_ports": [23]}]))
    (path / "findings.jsonl").write_text("".join(json.dumps(f) + "\n" for f in FINDINGS))


def _devices(n=2):
    devs = [{"ip": PLC, "type": "PLC", "worst": "HIGH", "findings": [FINDINGS[0]], "open_ports": [502]},
            {"ip": HMI, "worst": "HIGH", "findings": [FINDINGS[1]], "open_ports": [23]}]
    devs += [{"ip": f"10.0.1.{i}", "worst": None, "findings": [], "open_ports": [80],
              "type": "x" * 300} for i in range(n - 2)]
    return devs


# ------------------------------------------------------------------ context and checks
def test_context_puts_asked_device_first_with_fix_guidance():
    ctx = assistant.build_context(f"How do I fix {HMI}?", devices=_devices(), notes=[{"ip": PLC, "text": "PLC-1"}])
    assert ctx["devices"][0]["ip"] == HMI
    fix = ctx["devices"][0]["problems"][0]["fix"]
    assert "jump host" in fix["first_step"] and ctx["site_notes"] == [f"{PLC}: PLC-1"]


def test_context_stays_within_budget():
    ctx = assistant.build_context("overview", devices=_devices(400))
    assert len(json.dumps(ctx)) <= assistant.MAX_CONTEXT_CHARS + 2000
    assert ctx["devices_not_shown"] > 0 and ctx["network"]["devices"] == 400


def test_unverified_flags_invented_cves_and_addresses():
    ctx = assistant.build_context("q", devices=_devices())
    flagged = assistant.unverified(f"{PLC} has CVE-2021-22779; also 10.9.9.9 is at risk.", ctx)
    assert flagged == ["CVE-2021-22779", "10.9.9.9"]


def test_ratings_become_examples_and_training_data(tmp_path):
    mem = SiteMemory(str(tmp_path))
    good = mem.add_conversation(question="What first?", answer="Restrict port 502.", model="m", author="a",
                                context={"x": 1})
    bad = mem.add_conversation(question="Fix Telnet?", answer="Disable the PLC.", model="m", author="a")
    lazy = mem.add_conversation(question="Hmm?", answer="Whatever.", model="m", author="a")
    mem.add_feedback(review_id=f"ask:{good['id']}", title="What first?", verdict="helpful", note="", author="a")
    mem.add_feedback(review_id=f"ask:{bad['id']}", title="Fix Telnet?", verdict="wrong",
                     note="Never stop the PLC; block TCP 23 at the switch.", author="a")
    mem.add_feedback(review_id=f"ask:{lazy['id']}", title="Hmm?", verdict="wrong", note="", author="a")
    learned = assistant.examples(mem.conversations(), mem.feedback())
    assert learned["answers_rated_helpful"][0]["answer"] == "Restrict port 502."
    assert "block TCP 23" in learned["answers_marked_wrong"][1]["engineer_correction"] or \
        "block TCP 23" in learned["answers_marked_wrong"][0]["engineer_correction"]
    msgs = assistant.build_messages("next?", {"devices": []}, learned=learned)
    assert "answers_marked_wrong" in msgs[0]["content"]
    records = assistant.training_records(mem.conversations(), mem.feedback())
    targets = {r["messages"][-1]["content"] for r in records if r["meta"]["source"] == "ask"}
    assert targets == {"Restrict port 502.", "Never stop the PLC; block TCP 23 at the switch."}  # no empty target


# ------------------------------------------------------------------ streaming client
def test_stream_yields_pieces_and_retries_without_think():
    calls = []

    def fake(url, body, timeout):
        payload = json.loads(body)
        calls.append(payload)
        if "think" in payload:
            raise urllib.error.HTTPError(url, 400, "think is not supported", None, None)
        return iter([b'{"message":{"content":"Hel"}}\n', b"\n", b'{"message":{"content":"lo"},"done":true}\n',
                     b'{"message":{"content":"ignored"}}\n'])

    client = OllamaClient("m", stream_post=fake)
    assert "".join(client.stream([{"role": "user", "content": "hi"}])) == "Hello"
    assert "think" in calls[0] and "think" not in calls[1] and calls[1]["stream"] is True


def test_stream_reports_errors():
    client = OllamaClient("m", stream_post=lambda u, b, t: iter([b'{"error":"model not found"}\n']))
    with pytest.raises(OllamaError, match="model not found"):
        list(client.stream([]))
    down = OllamaClient("m", stream_post=lambda u, b, t: (_ for _ in ()).throw(urllib.error.URLError("refused")))
    with pytest.raises(OllamaError, match="cannot reach"):
        list(down.stream([]))


# ------------------------------------------------------------------ status and re-review
def test_status_file_and_staleness(tmp_path):
    assert read_status(str(tmp_path))["state"] == "unknown"
    write_status(str(tmp_path), "reviewing", "scan x")
    st = read_status(str(tmp_path))
    assert st["state"] == "reviewing" and st["detail"] == "scan x"
    assert read_status(str(tmp_path), now=st["epoch"] + 10_000)["state"] == "stopped"


def test_rereview_request_is_served_once(tmp_path):
    scans = tmp_path / "scans"
    _write_scan(scans)
    out = tmp_path / "analyst" / "reviews.jsonl"
    mem_dir = tmp_path / "analyst"
    kw = {"alert_files": [], "baseline_path": None, "inventory_path": None, "reviewed": set(),
          "memory_dir": str(mem_dir), "status_dir": str(mem_dir)}
    assert run.review_next_scan(str(scans), str(out), None, **kw) == "20261201T000000Z-aaaaaa"
    assert run.review_next_scan(str(scans), str(out), None, **kw) is None
    req = SiteMemory(str(mem_dir)).request_review("amy")
    assert run.review_next_scan(str(scans), str(out), None, **kw) == "20261201T000000Z-aaaaaa"
    last = json.loads(out.read_text().splitlines()[-1])
    assert last["request_id"] == req["id"] and last["requested_by"] == "amy"
    assert run.review_next_scan(str(scans), str(out), None, **kw) is None
    assert read_status(str(mem_dir))["state"] == "reviewing"  # the loop sets idle after the pass


# ------------------------------------------------------------------ console
@pytest.fixture
def console(tmp_path, monkeypatch):
    import analyst.summarize as summarize
    monkeypatch.setattr(summarize, "ollama_ready", lambda url, model, timeout=2.0: (True, "ready"))
    seen = {"messages": []}

    def fake_stream(self, messages, **kw):
        seen["messages"].append(messages)
        yield f"{PLC} needs port 502 restricted. "
        yield "See CVE-2099-0001."

    monkeypatch.setattr(summarize.OllamaClient, "stream", fake_stream)
    from app import create_app
    _write_scan(tmp_path / "scans")
    (tmp_path / "alerts.jsonl").write_text("")
    app = create_app([str(tmp_path / "alerts.jsonl")], allow_no_auth=True, scans_dir=str(tmp_path / "scans"),
                     reviews_path=str(tmp_path / "analyst" / "reviews.jsonl"), ollama_model="tiny")
    client = app.test_client()
    token = re.search(r'name="csrf-token" content="([^"]+)"', client.get("/").get_data(as_text=True)).group(1)
    return client, {"X-CSRF-Token": token}, seen


def _events(resp):
    return [json.loads(line[5:]) for line in resp.get_data(as_text=True).split("\n\n") if line.startswith("data:")]


def test_ask_streams_grounded_answer_and_learns(console):
    client, headers, seen = console
    resp = client.post("/api/ask", json={"question": f"Is {PLC} exposed?"}, headers=headers)
    assert resp.status_code == 200 and resp.mimetype == "text/event-stream"
    events = _events(resp)
    assert [e["type"] for e in events] == ["start", "chunk", "chunk", "done"]
    done = events[-1]
    assert done["unverified"] == ["CVE-2099-0001"] and done["id"]
    facts = seen["messages"][0][1]["content"]
    assert PLC in facts and "Modbus/TCP has no authentication" in facts

    hist = client.get("/api/ask/history").get_json()["conversations"]
    assert hist[0]["id"] == done["id"] and "context" not in hist[0]
    client.post("/api/feedback", headers=headers, json={"review_id": f"ask:{done['id']}", "title": "Is it?",
                                                        "verdict": "wrong", "note": "Say which hosts need 502."})
    assert client.get("/api/ask/history").get_json()["conversations"][0]["rating"] == "wrong"
    client.post("/api/ask", json={"question": "Again?"}, headers=headers).get_data()
    assert "Say which hosts need 502." in seen["messages"][1][0]["content"]  # the correction reached the model

    data = client.get("/api/ai/training-data")
    assert data.status_code == 200 and "attachment" in data.headers["Content-Disposition"]
    record = json.loads(data.get_data(as_text=True).splitlines()[0])
    assert record["messages"][-1]["content"] == "Say which hosts need 502."


def test_ask_validation_and_csrf(console):
    client, headers, _ = console
    assert client.post("/api/ask", json={"question": "hi"}).status_code == 403
    assert client.post("/api/ask", json={"question": "  "}, headers=headers).status_code == 400
    assert client.post("/api/ask", json={"question": "x" * 1001}, headers=headers).status_code == 400


def test_ai_status_and_rereview_endpoint(console, tmp_path):
    client, headers, _ = console
    write_status(str(tmp_path / "analyst"), "reviewing", "Reviewing 10.0.0.0/24")
    st = client.get("/api/ai/status").get_json()
    assert st["model"] == "tiny" and st["ready"] and st["ask_enabled"] and not st["answering"]
    assert st["analyst"]["state"] == "reviewing"
    assert client.post("/api/ai/review", headers=headers).status_code == 202
    assert len(SiteMemory(str(tmp_path / "analyst")).review_requests()) == 1


def test_ask_off_without_model(tmp_path):
    from app import create_app
    (tmp_path / "a.jsonl").write_text("")
    client = create_app([str(tmp_path / "a.jsonl")], allow_no_auth=True).test_client()
    token = re.search(r'name="csrf-token" content="([^"]+)"', client.get("/").get_data(as_text=True)).group(1)
    assert client.get("/api/ai/status").get_json()["ask_enabled"] is False
    assert client.post("/api/ask", json={"question": "hi"}, headers={"X-CSRF-Token": token}).status_code == 404
