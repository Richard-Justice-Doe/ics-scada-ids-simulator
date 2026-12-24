"""
ICS Security Console: the web interface.

  * Alerts tab: every alert in plain English (what happened, what it means,
    what to do), with severity filters, search and live updates.
  * Scan network tab: a "Scan now" button. Nothing is scanned until a user
    fills in the form, ticks the authorization box, clicks the button and
    confirms. Disabled unless SCAN_ENABLED=1 (always off on passive sensors).

Security:
  * Login required: DASHBOARD_USER + DASHBOARD_PASSWORD_HASH
    (python app.py hash-password). DASHBOARD_ALLOW_NO_AUTH=1 is for the
    localhost-only Docker lab.
  * Optional HTTPS: DASHBOARD_TLS_CERT + DASHBOARD_TLS_KEY.
  * CSRF token on every state-changing request; strict Content-Security-Policy;
    the page renders all data with textContent (no HTML injection).

Other settings: DASHBOARD_ALERT_FILES, BASELINE_PATH, SITE_NAME, INCIDENTS_PATH
(analyst/run.py output; enables the Incidents tab), REVIEWS_PATH (AI network
reviews, shown on the Devices tab), ANALYST_MEMORY_DIR (site notes and feedback on
AI advice, given to the analyst; default: next to REVIEWS_PATH), SCANS_DIR (scan results to merge into the
device list when scanning is off here; ICS_SITE_CONFIG/SCAN_INVENTORY give names),
SCAN_ALLOWED_SCOPES (default "auto": private networks + networks this machine
is on; set CIDRs to narrow or to allow other ranges), SCAN_DEFAULT_SCOPE,
SCAN_INVENTORY, SCAN_CVE_CACHE, SCAN_OUTPUT_DIR, SCAN_PORTS, SCAN_MAX_SECONDS,
CAPTURE_MAX_MB (largest traffic capture upload, default 1024), OLLAMA_URL / OLLAMA_MODEL
(the Ask AI tab; needs the analyst package next to the console).
"""
from __future__ import annotations

import getpass
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, Response, g, jsonify, render_template, request, send_file, stream_with_context
from werkzeug.security import check_password_hash, generate_password_hash

try:  # sensor image: shared/ is on PYTHONPATH
    from device_inventory import finished_scans, network_devices, summarize_devices
    import audit_chain
    from fix_status import fix_status
    from fix_status import summary as fix_summary
    from site_memory import MemoryError_, SiteMemory
except ImportError:  # console image: shared/ is a package under /app
    from shared.device_inventory import finished_scans, network_devices, summarize_devices
    from shared import audit_chain
    from shared.fix_status import fix_status
    from shared.fix_status import summary as fix_summary
    from shared.site_memory import MemoryError_, SiteMemory

UI_DIR = Path(__file__).resolve().parent / "ui"
API_LIMIT_DEFAULT = 500
API_LIMIT_MAX = 5000
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
DEFAULT_ALERT_FILE = "/var/log/ics/alerts.jsonl"

# Plain-English explanation for every alert type the sensors can raise.
ALERT_INFO = {
    "UNAUTHORIZED_WRITE": {
        "title": "Unauthorized command to a controller",
        "meaning": "A device that is not an approved HMI or engineering station sent a command that changes values in a PLC.",
        "action": "Find out who owns the source device. If no approved work is happening, block it at the OT firewall and ask operations to check the PLC values.",
    },
    "OUT_OF_RANGE": {
        "title": "Dangerous value written",
        "meaning": "A command tried to set a value outside its safe operating range.",
        "action": "Ask operations to check the process right away and confirm what value the PLC is using.",
    },
    "PROCESS_VALUE_OUT_OF_RANGE": {
        "title": "Reading outside safe range",
        "meaning": "The PLC is reporting a value outside its safe range. It could be manipulated data or a real process problem.",
        "action": "Have operations compare it with physical gauges or readings.",
    },
    "DEVICE_RESTART": {
        "title": "Device restart command",
        "meaning": "Someone sent a command that restarts a device's communications. Control can be lost for a moment.",
        "action": "Check the device is still responding to the HMI and find the source of the command.",
    },
    "FORCE_LISTEN_ONLY": {
        "title": "Device silenced",
        "meaning": "A command told a device to stop answering. It stays silent until restarted.",
        "action": "The device may need a restart on site. Block the source of the command.",
    },
    "ENGINEERING_COMMAND": {
        "title": "PLC programming or stop/start",
        "meaning": "Someone tried to change the PLC's program, read it out, or stop/start the PLC.",
        "action": "Confirm with the OT engineer whether this was approved. If not, block the source and compare the PLC program with the known-good backup.",
    },
    "RECON_DEVICE_ID": {
        "title": "Device fingerprinting",
        "meaning": "An unknown host asked a device for its make, model and firmware. This is often an attacker's first step.",
        "action": "Identify the source host and check whether it should be on this network.",
    },
    "RECON_SCAN": {
        "title": "Scanning detected",
        "meaning": "A host is probing devices for valid commands or addresses and getting many error replies.",
        "action": "Identify the source. Unless it is an approved scan, treat it as an intrusion attempt.",
    },
    "DIAGNOSTICS": {
        "title": "Diagnostics from an unknown host",
        "meaning": "An unapproved host used Modbus diagnostic commands.",
        "action": "Identify the source host.",
    },
    "FLOOD": {
        "title": "Request flood",
        "meaning": "One source sent far more requests than normal, which can overload a PLC.",
        "action": "Check the HMI is still updating, then block or rate-limit the source.",
    },
    "NEW_DEVICE": {
        "title": "New device on the control network",
        "meaning": "A device never seen during the learning period started talking to the control system.",
        "action": "Is it new, approved equipment? If not, find it (switch port, MAC address) and disconnect it.",
    },
    "NEW_TALKER": {
        "title": "New connection between devices",
        "meaning": "Two known devices started talking that never did before.",
        "action": "Check with operations whether this matches a recent change.",
    },
    "NEW_FUNCTION_CODE": {
        "title": "New kind of command",
        "meaning": "A known device used a type of command it never used before.",
        "action": "Check whether software on that device was changed or updated.",
    },
    "HONEYPOT_TOUCH": {
        "title": "Decoy device touched",
        "meaning": "Something connected to the decoy device. Nothing legitimate should ever do this.",
        "action": "Treat it as an intrusion unless it was an approved scan. Investigate the source host now.",
    },
    "SURICATA": {
        "title": "Known attack pattern",
        "meaning": "Suricata matched network traffic against a known attack or malware signature.",
        "action": "Read the signature name in the details and investigate the source host.",
    },
    "BASELINE_LEARNED": {
        "title": "Learning complete",
        "meaning": "The sensor finished learning normal traffic and now alerts on anything new.",
        "action": "No action needed.",
    },
}


def alert_files() -> list[str]:
    raw = os.environ.get("DASHBOARD_ALERT_FILES") or DEFAULT_ALERT_FILE
    return [p for p in raw.replace(",", " ").split() if p]


def read_alerts(paths: list[str]) -> list[dict]:
    """All alerts from every file, newest first."""
    alerts: list[dict] = []
    for path in paths:
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(record, dict):
                        alerts.append(record)
        except (FileNotFoundError, PermissionError):
            continue
    alerts.sort(key=lambda a: str(a.get("timestamp", "")), reverse=True)
    return alerts


def read_incidents(path: str | None, sort_key: str = "end") -> list[dict]:
    """Analyst records (incidents.jsonl / reviews.jsonl), newest first; a later line for the same id wins."""
    if not path:
        return []
    latest: dict[str, dict] = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(record, dict) and record.get("id"):
                    latest[str(record["id"])] = record
    except (FileNotFoundError, PermissionError):
        return []
    return sorted(latest.values(), key=lambda r: str(r.get(sort_key, "")), reverse=True)


def summarize(alerts: list[dict]) -> dict:
    return {
        "total": len(alerts),
        "by_severity": dict(Counter(a.get("severity", "UNKNOWN") for a in alerts)),
        "by_type": Counter(a.get("alert_type", "UNKNOWN") for a in alerts).most_common(),
    }


def baseline_status(path: str | None) -> dict | None:
    if not path:
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return {"mode": "learning"}
    except (OSError, json.JSONDecodeError):
        return {"mode": "unknown"}
    return {"mode": "enforcing", "devices": len(data.get("devices", [])),
            "conversations": len(data.get("talkers", [])), "saved": data.get("saved")}


def csv_cell(value) -> str:
    """One CSV cell, safe to open in a spreadsheet: text a spreadsheet would treat as a formula
    (starting with = + - @, tab or carriage return) is prefixed with a quote."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r") and not _NUMBER.match(text):
        return "'" + text
    return text


_NUMBER = re.compile(r"^-?\d+(\.\d+)?$")


def create_app(
    paths: list[str] | None = None,
    *,
    user: str | None = None,
    password_hash: str | None = None,
    allow_no_auth: bool = False,
    scan_manager=None,
    baseline_path: str | None = None,
    site_name: str = "",
    incidents_path: str | None = None,
    reviews_path: str | None = None,
    inventory_path: str | None = None,
    scans_dir: str | None = None,
    memory_dir: str | None = None,
    ollama_url: str = "http://localhost:11434",
    ollama_model: str = "",
    scheduler=None,
    users_file: str | None = None,
) -> Flask:
    if not allow_no_auth and not (user and password_hash):
        raise ValueError("dashboard credentials required (or allow_no_auth for the lab)")
    app = Flask(__name__, template_folder=str(UI_DIR), static_folder=str(UI_DIR), static_url_path="/ui")
    # Largest request (traffic capture upload); everything else is tiny JSON.
    app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("CAPTURE_MAX_MB", "1024")) * 2**20
    files = paths or alert_files()
    csrf_token = secrets.token_urlsafe(32)
    if memory_dir is None and reviews_path:
        memory_dir = os.path.dirname(os.path.abspath(reviews_path))
    memory = SiteMemory(memory_dir) if memory_dir else None
    from users import UserError, UserStore, allowed, required_role
    users = UserStore(users_file, admin_user=user or "", admin_hash=password_hash or "")

    def current_user() -> str:
        auth = request.authorization
        return auth.username if (auth and auth.username) else "lab-user"

    def error(message: str, status: int):
        return jsonify({"error": message}), status

    @app.before_request
    def require_auth():
        if request.path == "/healthz":
            return None
        if allow_no_auth:
            g.role = "admin"  # lab mode only
        else:
            auth = request.authorization
            g.role = users.authenticate(auth.username if auth else None, auth.password if auth else None)
            if g.role is None:
                return Response("Authentication required\n", 401,
                                {"WWW-Authenticate": 'Basic realm="ICS Security Console", charset="UTF-8"'})
        if request.method == "POST":
            sent = request.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(sent.encode(), csrf_token.encode()):
                return error("Security check failed. Reload the page and try again.", 403)
        if not allowed(g.role, request.method, request.path):
            need = required_role(request.method, request.path)
            return error(f"Your role ({g.role}) cannot do this; it needs {need}. Ask an admin.", 403)
        return None

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/")
    def index():
        return render_template("index.html", csrf=csrf_token, site=site_name or "ICS / OT network")

    @app.get("/api/meta")
    def api_meta():
        scan = (scan_manager.config() if scan_manager else
                {"enabled": False, "reason": "Scanning is turned off here. Passive sensors never send "
                 "traffic. Run the console on your assessment host with SCAN_ENABLED=1 to scan."})
        return jsonify({"site": site_name, "user": current_user(), "role": g.role, "alert_info": ALERT_INFO,
                        "severities": SEVERITIES, "scan": scan})

    @app.get("/api/alerts")
    def api_alerts():
        try:
            limit = max(1, min(int(request.args.get("limit", API_LIMIT_DEFAULT)), API_LIMIT_MAX))
        except ValueError:
            limit = API_LIMIT_DEFAULT
        alerts = read_alerts(files)
        body = {**summarize(alerts), "alerts": alerts[:limit], "baseline": baseline_status(baseline_path),
                "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
        return Response(json.dumps(body, default=str), mimetype="application/json")

    @app.get("/api/incidents")
    def api_incidents():
        incidents = read_incidents(incidents_path)
        body = {"enabled": bool(incidents_path), "total": len(incidents), "incidents": incidents[:API_LIMIT_DEFAULT]}
        return Response(json.dumps(body, default=str), mimetype="application/json")

    @app.get("/api/devices")
    def api_devices():
        devices = network_devices(
            baseline_path=baseline_path, alerts=read_alerts(files),
            scans_dir=scans_dir or (str(scan_manager.output_dir) if scan_manager else None),
            inventory_path=inventory_path)
        body = {"summary": summarize_devices(devices), "devices": devices[:API_LIMIT_MAX],
                "inventory": bool(inventory_path)}
        return Response(json.dumps(body, default=str), mimetype="application/json")

    @app.get("/api/reviews")
    def api_reviews():
        reviews = read_incidents(reviews_path, sort_key="generated")
        return Response(json.dumps({"enabled": bool(reviews_path), "reviews": reviews[:20]}, default=str),
                        mimetype="application/json")

    # ---------------------------------------------------------- site memory
    # What engineers tell the analyst about this site. Given to the model with
    # every review; it is never executed and the UI renders it as text.
    def site_memory() -> SiteMemory:
        if memory is None:
            raise MemoryOff()
        return memory

    class MemoryOff(Exception):
        pass

    @app.errorhandler(MemoryOff)
    def memory_off(_exc):
        return error("Site notes are not set up on this console (no analyst data folder).", 404)

    @app.errorhandler(MemoryError_)
    def memory_input(exc):
        return error(str(exc), 400)

    @app.get("/api/notes")
    def api_notes():
        if memory is None:
            return jsonify({"enabled": False, "notes": []})
        return jsonify({"enabled": True, "notes": memory.notes()})

    @app.post("/api/notes")
    def api_note_add():
        body = request.get_json(silent=True) or {}
        note = site_memory().add_note(str(body.get("text", "")), current_user(), str(body.get("ip", "")))
        return jsonify(note), 201

    @app.post("/api/notes/<note_id>/delete")
    def api_note_delete(note_id):
        site_memory().delete_note(note_id, current_user())
        return jsonify({"deleted": note_id})

    @app.post("/api/feedback")
    def api_feedback():
        body = request.get_json(silent=True) or {}
        record = site_memory().add_feedback(review_id=str(body.get("review_id", "")),
                                            title=str(body.get("title", "")), verdict=str(body.get("verdict", "")),
                                            note=str(body.get("note", "")), author=current_user())
        return jsonify(record), 201

    # ------------------------------------------------------------- audit log
    def audit_path() -> Path | None:
        if scan_manager is not None:
            return Path(scan_manager.output_dir) / "audit.jsonl"
        return Path(memory_dir) / "audit.jsonl" if memory_dir else None

    def audit(event: dict) -> None:
        path = audit_path()
        if path is not None:
            try:
                audit_chain.append(path, event)
            except OSError:
                pass

    # ---------------------------------------------------------------- users
    @app.get("/api/users")
    def api_users():
        if g.role != "admin":
            return error("Only admins can see the user list.", 403)
        return jsonify({"users": users.list(), "file": bool(users.path), "roles": ["viewer", "engineer", "admin"]})

    @app.post("/api/users")
    def api_user_save():
        body = request.get_json(silent=True) or {}
        try:
            saved = users.save(str(body.get("name", "")), str(body.get("role", "")), body.get("password") or None,
                               current_user())
        except UserError as exc:
            return error(str(exc), 400)
        audit({"event": "user_saved", "user": saved["name"], "role": saved["role"],
               "password_changed": bool(body.get("password")), "operator": current_user()})
        return jsonify(saved), 201

    @app.post("/api/users/<name>/delete")
    def api_user_delete(name):
        try:
            users.delete(name, current_user())
        except UserError as exc:
            return error(str(exc), 400)
        audit({"event": "user_deleted", "user": name, "operator": current_user()})
        return jsonify({"deleted": name})

    @app.get("/api/audit/verify")
    def api_audit_verify():
        path = audit_path()
        if path is None:
            return jsonify({"enabled": False})
        return jsonify({"enabled": True, **audit_chain.verify(path)})

    @app.get("/api/audit/log")
    def api_audit_log():
        path = audit_path()
        if path is None or not path.exists():
            return error("No audit log yet.", 404)
        return send_file(path, mimetype="application/x-ndjson", as_attachment=True, download_name="audit.jsonl")

    # ---------------------------------------------------------- fix tracking
    def site_prefix() -> str:
        from sites import slug
        s = slug(site_name)
        return f"{s}-" if s else ""

    def all_scans_dir():
        return scans_dir or (str(scan_manager.output_dir) if scan_manager else None)

    @app.get("/api/fixes")
    def api_fixes():
        if memory is None:
            return jsonify({"enabled": False, "fixes": [], "summary": {}})
        entries = fix_status(memory.fix_marks(), finished_scans(all_scans_dir()))
        return jsonify({"enabled": True, "fixes": entries[:API_LIMIT_DEFAULT], "summary": fix_summary(entries)})

    @app.post("/api/fixes")
    def api_fix_mark():
        body = request.get_json(silent=True) or {}
        record = site_memory().mark_finding(
            host=str(body.get("host", "")), port=body.get("port"), title=str(body.get("title", "")),
            status=str(body.get("status", "")), note=str(body.get("note", "")), author=current_user(),
            scan_id=str(body.get("scan_id", "")), severity=str(body.get("severity", "")))
        audit({"event": "finding_marked", "status": record["status"], "host": record["host"], "port": record["port"],
               "title": record["title"], "note": record["note"], "operator": record["author"]})
        return jsonify(record), 201

    # ------------------------------------------------- scheduled scans
    def schedules():
        if scheduler is None:
            raise ScanningDisabled()
        return scheduler

    @app.get("/api/schedules")
    def api_schedules():
        if scheduler is None:
            return jsonify({"enabled": False, "schedules": [], "changes": []})
        return jsonify({"enabled": True, "schedules": scheduler.schedules(), "changes": scheduler.changes()})

    @app.post("/api/schedules")
    def api_schedule_create():
        from scheduler import ScheduleError
        try:
            return jsonify(schedules().create(request.get_json(silent=True) or {}, current_user())), 201
        except ScheduleError as exc:
            return error(str(exc), 400)

    @app.post("/api/schedules/<schedule_id>/<action>")
    def api_schedule_action(schedule_id, action):
        from scheduler import ScheduleError
        sched = schedules()
        try:
            if action == "pause":
                return jsonify(sched.set_enabled(schedule_id, False, current_user()))
            if action == "resume":
                return jsonify(sched.set_enabled(schedule_id, True, current_user()))
            if action == "delete":
                sched.delete(schedule_id, current_user())
                return jsonify({"deleted": schedule_id})
            if action == "run":
                return jsonify(sched.run_now(schedule_id, current_user())), 202
        except ScheduleError as exc:
            return error(str(exc), 409 if "already running" in str(exc) else 400)
        return error("Unknown action.", 404)

    @app.get("/api/feedback")
    def api_feedback_list():
        return jsonify({"enabled": memory is not None, "feedback": memory.feedback()[:200] if memory else []})

    # ------------------------------------------------------------- Ask AI
    # Engineers ask questions about their network; the local model answers from the console's data,
    # streamed as it writes. One answer at a time: a laptop runs one model call well, not several.
    try:
        from analyst import assistant
        from analyst.status import read_status
        from analyst.summarize import OllamaClient, OllamaError, ollama_ready
    except ImportError:  # sensor image without the analyst package: Ask AI is simply off
        assistant = None
    model = ollama_model if assistant is not None else ""
    ask_lock = threading.Lock()
    ready_cache = {"at": 0.0, "value": (False, "not checked")}

    def ai_ready() -> tuple[bool, str]:
        if not model:
            return False, "No AI model is configured (OLLAMA_MODEL)."
        if time.monotonic() - ready_cache["at"] > 30:
            ready_cache["value"] = ollama_ready(ollama_url, model)
            ready_cache["at"] = time.monotonic()
        return ready_cache["value"]

    def current_devices() -> list[dict]:
        return network_devices(baseline_path=baseline_path, alerts=read_alerts(files),
                               scans_dir=scans_dir or (str(scan_manager.output_dir) if scan_manager else None),
                               inventory_path=inventory_path)

    def ask_inputs():
        """(devices, data block, learned examples): identical between questions while nothing changes."""
        devices = current_devices()
        reviews = read_incidents(reviews_path, sort_key="generated") if reviews_path else []
        context = assistant.build_context(
            devices=devices, review=reviews[0] if reviews else None, alerts=read_alerts(files)[:200],
            notes=memory.notes() if memory else [], changes=scheduler.changes(limit=5) if scheduler else [],
            fixes=fix_status(memory.fix_marks(), finished_scans(all_scans_dir())) if memory else [])
        learned = assistant.examples(memory.conversations(), memory.feedback()) if memory else {}
        return devices, context, learned

    def new_client():
        return OllamaClient(model, ollama_url, timeout=float(os.environ.get("OLLAMA_TIMEOUT", "300")))

    # Warm-up: read the data block before the first question, so the answer starts quickly.
    warm = {"state": "cold", "key": None, "at": 0.0, "read_s": None}

    def warm_up() -> None:
        try:
            _devices, context, learned = ask_inputs()
            prefix = assistant.prefix_messages(context, learned)
            key = hash(json.dumps(prefix, sort_keys=True))
            if warm["key"] == key and time.monotonic() - warm["at"] < 20 * 60:
                return  # already read, and the model is still loaded (keep_alive 30 min)
            if not ask_lock.acquire(blocking=False):
                return  # answering: that reads the data anyway
            try:
                warm["state"] = "warming"
                timing = new_client().prefill(prefix)
                warm.update(state="warm", key=key, at=time.monotonic(), read_s=timing.get("read_s"))
            finally:
                ask_lock.release()
        except Exception:  # noqa: BLE001 - warm-up is an optimisation; never surface its failures
            warm["state"] = "cold"

    @app.get("/api/ai/status")
    def api_ai_status():
        ready, reason = ai_ready()
        analyst = (read_status(os.path.dirname(os.path.abspath(reviews_path))) if reviews_path and assistant
                   else {"state": "off", "detail": "No AI analyst is configured."})
        rated = [f for f in memory.feedback()] if memory else []
        return jsonify({
            "model": model or None, "ready": ready, "reason": reason, "ask_enabled": bool(model),
            "answering": ask_lock.locked() and warm["state"] != "warming", "warm": warm["state"],
            "analyst": analyst,
            "learning": {"answers": len(memory.conversations()) if memory else 0,
                         "rated_helpful": sum(f.get("verdict") == "helpful" for f in rated),
                         "rated_wrong": sum(f.get("verdict") == "wrong" for f in rated),
                         "notes": len(memory.notes()) if memory else 0},
        })

    @app.post("/api/ai/warm")
    def api_ai_warm():
        if not model or not ai_ready()[0]:
            return jsonify({"warm": "unavailable"}), 200
        if warm["state"] != "warming":
            threading.Thread(target=warm_up, name="ai-warm", daemon=True).start()
        return jsonify({"warm": "started"}), 202

    @app.post("/api/ai/review")
    def api_ai_rereview():
        if not reviews_path:
            return error("AI reviews are not set up on this console.", 404)
        request_record = site_memory().request_review(current_user())
        return jsonify({"requested": request_record["id"]}), 202

    @app.get("/api/ask/history")
    def api_ask_history():
        if memory is None:
            return jsonify({"conversations": []})
        rated = {}
        for fb in reversed(memory.feedback()):  # oldest first: newest rating wins
            if str(fb.get("review_id", "")).startswith("ask:"):
                rated[fb["review_id"][4:]] = fb.get("verdict")
        convs = [{k: c.get(k) for k in ("id", "question", "answer", "model", "author", "created", "unverified")}
                 | {"rating": rated.get(c.get("id"))} for c in memory.conversations()[:30]]
        return jsonify({"conversations": convs})

    @app.post("/api/ask")
    def api_ask():
        if not model:
            return error("Ask AI needs a local model: start Ollama and set OLLAMA_MODEL.", 404)
        body = request.get_json(silent=True) or {}
        question = " ".join(str(body.get("question", "")).split())
        if not question:
            return error("Type a question first.", 400)
        if len(question) > 1000:
            return error("Keep the question under 1000 characters.", 400)
        history = [h for h in (body.get("history") or [])[-4:] if isinstance(h, dict)]
        devices, context, learned = ask_inputs()
        focused = assistant.focus(question, devices)
        messages = assistant.build_messages(question, context, history=history, learned=learned, focused=focused)
        user_name = current_user()
        client = new_client()
        started = time.monotonic()

        def event(obj) -> str:
            return "data: " + json.dumps(obj, ensure_ascii=False) + "\n\n"

        def generate():
            if not ask_lock.acquire(blocking=False):
                yield event({"type": "error", "message": "The AI is answering another question. Try again in a moment."})
                return
            try:
                yield event({"type": "start", "model": model, "learned_from": sum(len(v) for v in learned.values()),
                             "devices_given": len(context.get("devices", []))})
                parts: list[str] = []
                try:
                    for piece in client.stream(messages, max_tokens=assistant.MAX_ANSWER_TOKENS):
                        parts.append(piece)
                        yield event({"type": "chunk", "text": piece})
                except OllamaError as exc:
                    yield event({"type": "error", "message": f"The AI could not answer: {exc}"})
                    return
                answer = "".join(parts).strip()
                given = {**context, "asked_devices": focused} if focused else context
                flagged = assistant.unverified(answer, given)
                saved = (memory.add_conversation(question=question, answer=answer, model=model, author=user_name,
                                                 context=given, unverified=flagged) if memory and answer else None)
                # The model has just read this data block: the next question can reuse it.
                warm.update(state="warm", key=hash(json.dumps(assistant.prefix_messages(context, learned),
                                                              sort_keys=True)), at=time.monotonic())
                yield event({"type": "done", "id": saved["id"] if saved else None, "unverified": flagged,
                             "timing": {**getattr(client, "last_timing", {}),
                                        "total_s": round(time.monotonic() - started, 1)}})
            finally:
                ask_lock.release()

        return Response(stream_with_context(generate()), mimetype="text/event-stream",
                        headers={"X-Accel-Buffering": "no"})

    @app.get("/api/ai/training-data")
    def api_training_data():
        if memory is None or assistant is None:
            return error("No site memory on this console.", 404)
        records = assistant.training_records(memory.conversations(), memory.feedback())
        body = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        return Response(body, mimetype="application/x-ndjson",
                        headers={"Content-Disposition": f'attachment; filename="ics-ai-training-{stamp}.jsonl"'})

    # -------------------------------------------------------------- reports
    # Security report for managers (analyst/report.py): facts from the data, a checked AI summary.
    # Built in the background (the model takes a while on a laptop); one at a time, never alongside an answer.
    reports_dir = Path(memory_dir) / "reports" if memory_dir else None
    report_job = {"state": "idle", "id": None, "error": None, "started": None}
    report_lock = threading.Lock()
    REPORT_ID = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")

    def build_report(days: int, report_id: str) -> None:
        from analyst import report as report_mod
        try:
            reviews = read_incidents(reviews_path, sort_key="generated") if reviews_path else []
            facts = report_mod.build_facts(
                site=site_name, days=days, devices=current_devices(), scans=finished_scans(all_scans_dir()),
                changes=scheduler.changes(limit=1000) if scheduler else [],
                fixes=fix_status(memory.fix_marks(), finished_scans(all_scans_dir())) if memory else [],
                alerts=read_alerts(files), incidents=read_incidents(incidents_path) if incidents_path else [],
                review=reviews[0] if reviews else None)
            client = None
            if model and ai_ready()[0]:
                if ask_lock.acquire(timeout=600):  # wait for a running answer to finish
                    try:
                        summary = report_mod.ai_summary(new_client(), facts)
                    finally:
                        ask_lock.release()
                else:
                    summary = {**report_mod.rule_summary(facts), "ai_error": "the AI was busy"}
            else:
                summary = report_mod.ai_summary(client, facts)
            reports_dir.mkdir(parents=True, exist_ok=True)
            (reports_dir / f"{report_id}.md").write_text(report_mod.render_markdown(facts, summary), encoding="utf-8")
            (reports_dir / f"{report_id}.html").write_text(report_mod.render_html(facts, summary), encoding="utf-8")
            audit({"event": "report_written", "report": report_id, "days": days,
                   "operator": report_job.get("author"),
                   "sha256": {"md": audit_chain.file_sha256(reports_dir / f"{report_id}.md"),
                              "html": audit_chain.file_sha256(reports_dir / f"{report_id}.html")}})
            (reports_dir / f"{report_id}.json").write_text(json.dumps(
                {"id": report_id, "days": days, "generated": facts["generated"], "by": summary.get("by"),
                 "ai_withheld": summary.get("ai_withheld"), "ai_error": summary.get("ai_error"),
                 "author": report_job.get("author"), "summary": summary.get("summary")}), encoding="utf-8")
            report_job.update(state="done", id=report_id)
            return {"id": report_id, "summary": summary.get("summary")}
        except Exception as exc:  # noqa: BLE001 - shown to the user
            report_job.update(state="failed", error=f"The report could not be built: {exc}")
            return None

    def scheduled_report(days: int):
        """Weekly report from the scheduler (same job slot as the button, so never two at once)."""
        with report_lock:
            if report_job["state"] == "running":
                return None
            report_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
            report_job.update(state="running", id=report_id, error=None, author="weekly schedule",
                              started=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        return build_report(days, report_id)

    if scheduler is not None and reports_dir is not None:
        scheduler.report_hook = scheduled_report

    @app.get("/api/compliance")
    def api_compliance():
        try:
            from analyst import compliance
        except ImportError:
            return jsonify({"enabled": False})
        devices = current_devices()
        alerts = [a for a in read_alerts(files) if a.get("alert_type") != "BASELINE_LEARNED"]
        fixes = fix_status(memory.fix_marks(), finished_scans(all_scans_dir())) if memory else []
        body = compliance.build(devices, inventory=bool(inventory_path), sensor_alerts=len(alerts),
                                scheduled=len(scheduler.schedules()) if scheduler else 0, fixes=fixes)
        return jsonify({"enabled": True, **body})

    @app.get("/api/watch/windows")
    def api_windows():
        if scheduler is None:
            return jsonify({"enabled": False, "windows": [], "blocked_now": None})
        return jsonify({"enabled": True, "windows": scheduler.windows(), "blocked_now": scheduler.blocked(scheduler.clock())})

    @app.post("/api/watch/windows")
    def api_windows_set():
        from scheduler import ScheduleError
        body = request.get_json(silent=True) or {}
        try:
            return jsonify({"windows": schedules().set_windows(body.get("windows") or [], current_user())})
        except (ScheduleError, TypeError, ValueError, AttributeError) as exc:
            return error(str(exc) if isinstance(exc, ScheduleError) else "Windows not valid.", 400)

    @app.get("/api/reports/settings")
    def api_report_settings():
        if scheduler is None:
            return jsonify({"enabled": False})
        return jsonify({"enabled": True, **scheduler.settings()})

    @app.post("/api/reports/settings")
    def api_report_settings_set():
        if scheduler is None or reports_dir is None:
            return error("Weekly reports need scanning and the analyst data folder on this console.", 404)
        from scheduler import ScheduleError
        body = request.get_json(silent=True) or {}
        try:
            weekday = int(body.get("weekday", 0))
        except (TypeError, ValueError):
            weekday = -1
        try:
            return jsonify(scheduler.set_weekly_report(body.get("enabled") is True, weekday, str(body.get("at", "07:00"))))
        except ScheduleError as exc:
            return error(str(exc), 400)

    # --------------------------------------------------------------- export
    # CSV for asset registers and handover (opens in Excel). Device names and banners come from the
    # network, so cells that a spreadsheet would run as a formula are prefixed with ' (CSV injection).
    def csv_response(name: str, header: list[str], rows: list[list]):
        import csv
        import io
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(header)
        for row in rows:
            writer.writerow([csv_cell(v) for v in row])
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{site_prefix()}{name}-{stamp}.csv"'})

    @app.get("/api/export/devices.csv")
    def api_export_devices():
        devices = current_devices()
        return csv_response("devices", [
            "IP address", "Name", "Type", "Maker", "MAC", "Open ports", "Worst problem", "Critical", "High",
            "Medium", "Low", "Actively exploited", "In inventory", "Unknown device", "Seen by", "Last scanned",
            "First seen", "Last seen", "Firmware", "Firmware seen since", "Approved firmware", "Firmware behind"],
            [[d["ip"], d.get("name"), d.get("type"), d.get("vendor"), d.get("mac"),
              " ".join(map(str, d.get("open_ports") or [])), d.get("worst"),
              *[(d.get("finding_counts") or {}).get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")],
              "yes" if d.get("kev") else "", "yes" if d.get("in_inventory") else "",
              "yes" if d.get("unknown") else "", " ".join(d.get("seen_by") or []), d.get("scanned"),
              d.get("first_seen"), d.get("last_seen"), (d.get("firmware") or {}).get("version"),
              (d.get("firmware") or {}).get("since"), (d.get("firmware") or {}).get("latest"),
              {True: "yes", False: "no"}.get((d.get("firmware") or {}).get("behind"), "")] for d in devices])

    @app.get("/api/export/findings.csv")
    def api_export_findings():
        marks = {e["key"]: e for e in fix_status(memory.fix_marks(), finished_scans(all_scans_dir()))} if memory else {}
        rows = []
        for d in current_devices():
            for f in d.get("findings") or []:
                key = f"{f.get('host')}|{f.get('port')}|{f.get('title')}"
                mark = marks.get(key) or {}
                rows.append([f.get("host"), d.get("name"), f.get("port"), f.get("severity"), f.get("category"),
                             f.get("title"), f.get("detail"), f.get("recommendation"),
                             ((f.get("evidence") or {}).get("cve") if isinstance(f.get("evidence"), dict) else ""),
                             "yes" if isinstance(f.get("evidence"), dict) and f["evidence"].get("kev") else "",
                             d.get("scan_id"), mark.get("state", ""), mark.get("note", "")])
        return csv_response("findings", ["IP address", "Device name", "Port", "Severity", "Category", "Title",
                                         "Detail", "How to fix", "CVE", "Actively exploited", "Scan",
                                         "Fix status", "Fix note"], rows)

    @app.get("/api/reports")
    def api_reports():
        if reports_dir is None:
            return jsonify({"enabled": False, "reports": [], "job": report_job})
        out = []
        if reports_dir.exists():
            for path in sorted(reports_dir.glob("*.json"), reverse=True)[:30]:
                try:
                    out.append(json.loads(path.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError):
                    continue
        return jsonify({"enabled": True, "reports": out, "job": report_job, "ai": bool(model)})

    @app.post("/api/reports")
    def api_report_create():
        if reports_dir is None:
            return error("Reports need the analyst data folder (site memory) on this console.", 404)
        body = request.get_json(silent=True) or {}
        try:
            days = int(body.get("days", 7))
        except (TypeError, ValueError):
            days = 0
        if days not in (7, 14, 30, 90):
            return error("Choose 7, 14, 30 or 90 days.", 400)
        with report_lock:
            if report_job["state"] == "running":
                return error("A report is already being written.", 409)
            report_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
            report_job.update(state="running", id=report_id, error=None, author=current_user(),
                              started=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        threading.Thread(target=build_report, args=(days, report_id), name="report", daemon=True).start()
        return jsonify(report_job), 202

    @app.get("/api/reports/<report_id>.<ext>")
    def api_report_file(report_id, ext):
        if reports_dir is None or not REPORT_ID.match(report_id) or ext not in ("md", "html"):
            return error("No such report.", 404)
        path = reports_dir / f"{report_id}.{ext}"
        if not path.exists():
            return error("No such report.", 404)
        if ext == "md":
            return send_file(path, mimetype="text/markdown", as_attachment=True,
                             download_name=f"security-report-{report_id[:8]}.md")
        return send_file(path, mimetype="text/html")

    # ------------------------------------------------------------- scanning
    class ScanningDisabled(Exception):
        pass

    @app.errorhandler(ScanningDisabled)
    def scanning_disabled(_exc):
        return error("Scanning is turned off on this console.", 403)

    def scanning():
        if scan_manager is None:
            raise ScanningDisabled()
        return scan_manager

    @app.post("/api/scan")
    def api_scan_start():
        manager = scanning()
        body = request.get_json(silent=True) or {}
        from scan_runner import ScanError
        try:
            meta = manager.start(
                scope_text=str(body.get("scope", "")),
                ticket=str(body.get("ticket", "")),
                authorized=body.get("authorized") is True,
                operator=current_user(),
                gentle=body.get("gentle", True) is not False,
                modbus_probe=body.get("modbus_probe", True) is not False,
                profile=str(body.get("profile", "standard")),
                target=str(body.get("target", "all")),
            )
        except ScanError as exc:
            return error(str(exc), exc.status)
        return jsonify(meta), 202

    @app.post("/api/scan/<scan_id>/rescan")
    def api_scan_rescan(scan_id):
        """Re-scan one device of a recent scan (same ticket and settings), e.g. to check a fix now."""
        manager = scanning()
        body = request.get_json(silent=True) or {}
        from scan_runner import ScanError
        try:
            meta = manager.rescan(scan_id, str(body.get("ip", "")), operator=current_user())
        except ScanError as exc:
            return error(str(exc), exc.status)
        return jsonify(meta), 202

    @app.post("/api/capture")
    def api_capture_start():
        """Upload a pcap/pcapng for passive analysis (multipart form: file, ticket, authorized)."""
        manager = scanning()
        from scan_runner import ScanError
        try:
            meta = manager.start_capture(request.files.get("file"), ticket=request.form.get("ticket", ""),
                                         authorized=request.form.get("authorized") == "true",
                                         operator=current_user())
        except ScanError as exc:
            return error(str(exc), exc.status)
        return jsonify(meta), 202

    @app.errorhandler(413)
    def too_large(_exc):
        return error(f"The file is larger than {app.config['MAX_CONTENT_LENGTH'] // 2**20} MB. Capture a "
                     "shorter period, or raise CAPTURE_MAX_MB.", 413)

    @app.get("/api/scan/status")
    def api_scan_status():
        return jsonify(scanning().status())

    @app.post("/api/scan/cancel")
    def api_scan_cancel():
        from scan_runner import ScanError
        try:
            return jsonify(scanning().cancel())
        except ScanError as exc:
            return error(str(exc), exc.status)

    @app.get("/api/scan/history")
    def api_scan_history():
        return jsonify(scanning().history())

    @app.get("/api/scan/<scan_id>")
    def api_scan_results(scan_id):
        from scan_runner import ScanError
        try:
            return jsonify(scanning().results(scan_id))
        except ScanError as exc:
            return error(str(exc), exc.status)

    @app.get("/api/scan/<scan_id>/report")
    def api_scan_report(scan_id):
        from scan_runner import ScanError
        try:
            path = scanning().report_path(scan_id)
        except ScanError as exc:
            return error(str(exc), exc.status)
        return send_file(path, mimetype="text/markdown", as_attachment=True,
                         download_name=f"scan-{scan_id}.md")

    def vulndb():
        updater = getattr(scanning(), "vulndb", None)
        if updater is None:
            raise ScanningDisabled()
        return updater

    @app.get("/api/vulndb")
    def api_vulndb_status():
        return jsonify(vulndb().status())

    @app.post("/api/vulndb/update")
    def api_vulndb_update():
        from scan_runner import ScanError
        try:
            return jsonify(vulndb().start()), 202
        except ScanError as exc:
            return error(str(exc), exc.status)

    @app.get("/healthz")
    def healthz():
        return Response("ok\n", mimetype="text/plain")

    return app


def build_scan_manager():
    if os.environ.get("SCAN_ENABLED") != "1":
        return None
    from scan_runner import ScanManager
    return ScanManager(
        os.environ.get("SCAN_OUTPUT_DIR", "/var/lib/ics-console/scans"),
        os.environ.get("SCAN_ALLOWED_SCOPES", "auto"),
        scanner_home=os.environ.get("SCANNER_HOME", str(Path(__file__).resolve().parent)),
        default_scope=os.environ.get("SCAN_DEFAULT_SCOPE", ""),
        inventory=os.environ.get("SCAN_INVENTORY"),
        cve_cache=os.environ.get("SCAN_CVE_CACHE", "/var/lib/ics-console/cve_cache.json"),
        ports=os.environ.get("SCAN_PORTS"),
        max_seconds=float(os.environ.get("SCAN_MAX_SECONDS", "0")),
        site=os.environ.get("SITE_NAME", ""),
    )


def start_embedded_analyst() -> None:
    """Run the AI analyst (analyst/run.py) inside this process, for a single-machine install.

    Configured by the same ANALYST_* / OLLAMA_* variables as the analyst container.
    It only reads alert and scan files and appends its own output, so a background
    thread is enough; if it cannot start, the console still runs.
    """
    import threading
    try:
        from analyst import run as analyst_run
    except ImportError as exc:
        print(f"WARNING: AI analyst not started ({exc}); is the repo root on PYTHONPATH?", file=sys.stderr)
        return
    threading.Thread(target=analyst_run.main, args=([],), name="analyst", daemon=True).start()
    print(f"AI analyst running in the console: model {os.environ.get('OLLAMA_MODEL') or '(rules only)'} "
          f"at {os.environ.get('OLLAMA_URL', 'http://localhost:11434')}", file=sys.stderr)


def main(argv: list[str]) -> int:
    if argv[1:2] == ["hash-password"]:
        password = getpass.getpass("Console password: ")
        if len(password) < 12:
            print("Use at least 12 characters.", file=sys.stderr)
            return 2
        if getpass.getpass("Repeat: ") != password:
            print("Passwords do not match.", file=sys.stderr)
            return 2
        print(generate_password_hash(password))
        return 0

    user = os.environ.get("DASHBOARD_USER", "")
    password_hash = os.environ.get("DASHBOARD_PASSWORD_HASH", "")
    allow_no_auth = os.environ.get("DASHBOARD_ALLOW_NO_AUTH") == "1"
    if not allow_no_auth and not (user and password_hash):
        print("Refusing to start: set DASHBOARD_USER and DASHBOARD_PASSWORD_HASH "
              "(python app.py hash-password).", file=sys.stderr)
        return 2
    if allow_no_auth:
        print("WARNING: console login disabled (lab mode). Never use this on a real network.", file=sys.stderr)

    # Multi-site: refuse to open another site's data folder (see sites.py).
    from sites import SiteMismatch, claim
    site_id = os.environ.get("SITE_ID", "")
    try:
        for folder in (os.environ.get("SCAN_OUTPUT_DIR") if os.environ.get("SCAN_ENABLED") == "1" else None,
                       os.environ.get("ANALYST_MEMORY_DIR")):
            if folder and (site_id or Path(folder).exists()):
                claim(folder, site_id, os.environ.get("SITE_NAME", ""))
    except SiteMismatch as exc:
        print(f"Refusing to start: {exc}", file=sys.stderr)
        return 2

    try:
        scan_manager = build_scan_manager()
    except Exception as exc:  # noqa: BLE001 - bad SCAN_* setting: refuse to start with a clear message
        print(f"Refusing to start: {exc}", file=sys.stderr)
        return 2
    scheduler = None
    if scan_manager:
        from scheduler import Scheduler
        scheduler = Scheduler(scan_manager, webhook_url=os.environ.get("CHANGE_WEBHOOK_URL", ""))
        scheduler.start()
        print(f"Scan button enabled. Detected networks: "
              f"{', '.join(str(n) for n in scan_manager.detected) or 'none'}; "
              f"allowed: {scan_manager.allowed_label}", file=sys.stderr)

    cert, key = os.environ.get("DASHBOARD_TLS_CERT"), os.environ.get("DASHBOARD_TLS_KEY")
    ssl_context = (cert, key) if cert and key else None
    if ssl_context is None and not allow_no_auth:
        print("WARNING: serving plain HTTP. Set DASHBOARD_TLS_CERT/KEY or put a TLS reverse proxy in front.",
              file=sys.stderr)

    if os.environ.get("ANALYST_EMBEDDED") == "1":
        start_embedded_analyst()

    app = create_app(user=user, password_hash=password_hash, allow_no_auth=allow_no_auth,
                     scan_manager=scan_manager, baseline_path=os.environ.get("BASELINE_PATH"),
                     site_name=os.environ.get("SITE_NAME", ""),
                     incidents_path=os.environ.get("INCIDENTS_PATH"),
                     reviews_path=os.environ.get("REVIEWS_PATH"),
                     inventory_path=os.environ.get("SCAN_INVENTORY") or os.environ.get("ICS_SITE_CONFIG"),
                     scans_dir=os.environ.get("SCANS_DIR"),
                     memory_dir=os.environ.get("ANALYST_MEMORY_DIR") or None,
                     ollama_url=os.environ.get("OLLAMA_URL", "http://localhost:11434"),
                     ollama_model=os.environ.get("OLLAMA_MODEL", ""),
                     scheduler=scheduler, users_file=os.environ.get("DASHBOARD_USERS_FILE") or None)
    app.run(host=os.environ.get("DASHBOARD_BIND", "0.0.0.0"),
            port=int(os.environ.get("DASHBOARD_PORT", "8080")),
            ssl_context=ssl_context, threaded=True, debug=False)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
