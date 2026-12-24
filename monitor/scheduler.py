"""
Scheduled scans ("watch the network") and change alerts.

A schedule is a saved scan (scope, what to look for, profile, gentle mode) that
runs hourly, daily or weekly. It is a standing authorization, so it carries the
same gates as a manual scan, decided once by a logged-in user:
  * the scope must pass ScanManager.validate (allowed networks only);
  * the user confirms they are authorized and gives the approval / ticket number;
  * the authorization has an end date (at most MAX_DAYS ahead). After it the
    schedule stops by itself and must be renewed.
Every run goes through ScanManager.start like a button press: one scan at a time
(a busy scanner just delays the run), the scanner's own gates and audit log.

A run that was missed because the console was off is not caught up later
(a surprise scan on start-up is not welcome on a live plant): it is skipped
and logged as a change record.

When a scheduled scan finishes, it is compared with the previous run of the
same schedule: new and missing devices, newly opened and closed ports, new and
fixed problems. Each comparison is a record in changes.jsonl, shown on the
console and optionally posted to a webhook (CHANGE_WEBHOOK_URL).
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import threading
import urllib.request
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

log = logging.getLogger("ics.scheduler")

EVERY = ("hourly", "daily", "weekly")
MAX_DAYS = 366
MAX_SCHEDULES = 20
GRACE = timedelta(minutes=30)      # a run later than this after its time is skipped, not caught up
TICK_SECONDS = 20
MAX_LISTED = 50
TIME_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class ScheduleError(ValueError):
    """Shown to the user."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _local_now() -> datetime:
    return datetime.now().astimezone()


def next_run(schedule: dict, after: datetime) -> datetime:
    """The first scheduled time strictly after `after` (local time)."""
    hour, minute = (int(x) for x in schedule["at"].split(":"))
    if schedule["every"] == "hourly":
        t = after.replace(minute=minute, second=0, microsecond=0)
        return t if t > after else t + timedelta(hours=1)
    t = after.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if schedule["every"] == "daily":
        return t if t > after else t + timedelta(days=1)
    days = (int(schedule.get("weekday", 0)) - t.weekday()) % 7
    t += timedelta(days=days)
    return t if t > after else t + timedelta(days=7)


# ----------------------------------------------------------------- changes
def _devices(scan_dir: Path) -> dict[str, dict]:
    try:
        data = json.loads((scan_dir / "devices.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return {d["ip"]: d for d in data if isinstance(d, dict) and d.get("ip")}


def _problems(scan_dir: Path) -> dict[str, dict]:
    out = {}
    try:
        with open(scan_dir / "findings.jsonl", encoding="utf-8") as handle:
            for line in handle:
                try:
                    f = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(f, dict) and f.get("severity") not in (None, "INFO"):
                    out[f"{f.get('host')}|{f.get('port')}|{f.get('title')}"] = f
    except OSError:
        pass
    return out


def _evidence(d: dict) -> dict:
    services = {s.get("port"): s for s in d.get("services") or [] if isinstance(s, dict)}
    return {"ports": set(d.get("open_ports") or []), "services": services,
            "banners": {p: s.get("banner") for p, s in services.items() if s.get("banner")},
            "vendor": d.get("vendor"), "hostname": d.get("hostname"), "netbios_name": d.get("netbios_name"),
            "mdns_name": d.get("mdns_name"), "role": d.get("role")}


def rogue_reasons(d: dict, *, inventory: dict | None, known_vendors: set[str]) -> list[str]:
    """Why a device that just appeared deserves attention (empty: an ordinary new device).

    Evidence only: not in the asset inventory, looks like Wi-Fi / network equipment (someone's own
    router or access point), or a network-card maker this network has never had before."""
    from scanner.targets import match
    reasons = []
    if inventory and d.get("ip") not in inventory:
        reasons.append("not in the asset inventory")
    for target, label in (("access_points", "Wi-Fi access point"), ("network", "router / switch / firewall")):
        why = match(target, _evidence(d))
        if why and why != "this network's default gateway":
            reasons.append(f"looks like a {label} ({why})")
            break
    vendor = d.get("vendor")
    if vendor and known_vendors and vendor not in known_vendors and not vendor.startswith("Locally administered"):
        reasons.append(f"network-card maker never seen here before: {vendor}")
    return reasons


def _brief_device(d: dict) -> dict:
    return {"ip": d.get("ip"), "name": d.get("display_name") or d.get("name") or d.get("hostname"),
            "type": d.get("type"), "vendor": d.get("vendor"), "open_ports": d.get("open_ports") or []}


def _brief_problem(f: dict) -> dict:
    return {"host": f.get("host"), "port": f.get("port"), "title": f.get("title"), "severity": f.get("severity")}


def compare(current: Path, previous: Path | None, inventory: dict | None = None) -> dict:
    """What changed between two scan folders of the same schedule."""
    now_dev, now_prob = _devices(current), _problems(current)
    if previous is None:
        return {"first_run": True, "devices": len(now_dev), "problems": len(now_prob),
                "new_devices": [], "missing_devices": [], "new_ports": [], "closed_ports": [],
                "new_problems": [], "fixed_problems": [], "firmware_changes": [], "change_count": 0}
    old_dev, old_prob = _devices(previous), _problems(previous)
    new_ports, closed_ports = [], []
    for ip in sorted(set(now_dev) & set(old_dev)):
        a, b = set(now_dev[ip].get("open_ports") or []), set(old_dev[ip].get("open_ports") or [])
        if a - b:
            new_ports.append({"ip": ip, "ports": sorted(a - b)})
        if b - a:
            closed_ports.append({"ip": ip, "ports": sorted(b - a)})
    both = set(now_dev) & set(old_dev)
    try:
        from firmware import changes_between
    except ImportError:
        from shared.firmware import changes_between
    firmware_changes = changes_between(old_dev, now_dev)
    new_problems = sorted((_brief_problem(f) for k, f in now_prob.items() if k not in old_prob),
                          key=lambda f: SEV_ORDER.get(f["severity"], 9))
    fixed = [_brief_problem(f) for k, f in old_prob.items() if k not in now_prob and f.get("host") in both]
    known_vendors = {d.get("vendor") for d in old_dev.values() if d.get("vendor")}
    new_devices = []
    for ip in sorted(set(now_dev) - set(old_dev)):
        brief = _brief_device(now_dev[ip])
        reasons = rogue_reasons(now_dev[ip], inventory=inventory, known_vendors=known_vendors)
        if reasons:
            brief["rogue"] = reasons
        new_devices.append(brief)
    rec = {
        "first_run": False, "devices": len(now_dev), "problems": len(now_prob),
        "new_devices": new_devices,
        "rogue_devices": sum(bool(d.get("rogue")) for d in new_devices),
        "missing_devices": [_brief_device(old_dev[ip]) for ip in sorted(set(old_dev) - set(now_dev))],
        "new_ports": new_ports, "closed_ports": closed_ports,
        "new_problems": new_problems, "fixed_problems": fixed, "firmware_changes": firmware_changes,
    }
    rec["change_count"] = sum(len(rec[k]) for k in ("new_devices", "missing_devices", "new_ports",
                                                     "closed_ports", "new_problems", "fixed_problems",
                                                     "firmware_changes"))
    for k in ("new_devices", "missing_devices", "new_ports", "closed_ports", "new_problems", "fixed_problems",
              "firmware_changes"):
        rec[k] = rec[k][:MAX_LISTED]
    return rec


def change_text(record: dict) -> str:
    """One plain-text summary (webhook message, logs)."""
    name = record.get("schedule_name") or "Scheduled scan"
    if record.get("skipped"):
        return f"{name}: run at {record.get('due')} skipped ({record.get('reason')})."
    if record.get("first_run"):
        return f"{name}: first run recorded {record['devices']} device(s), {record['problems']} problem(s)."
    if not record.get("change_count"):
        return f"{name}: no changes ({record['devices']} device(s))."
    parts = []
    for key, label in (("new_devices", "new device(s)"), ("missing_devices", "missing device(s)"),
                       ("new_ports", "device(s) with newly open ports"), ("new_problems", "new problem(s)"),
                       ("fixed_problems", "problem(s) fixed"), ("closed_ports", "device(s) with closed ports"),
                       ("firmware_changes", "firmware change(s)")):
        if record.get(key):
            parts.append(f"{len(record[key])} {label}")
    lines = [f"{name}: " + ", ".join(parts) + "."]
    lines += [f"ROGUE DEVICE {d['ip']}: {'; '.join(d['rogue'])}" for d in record.get("new_devices", []) if d.get("rogue")][:5]
    lines += [f"NEW DEVICE {d['ip']} {d.get('type') or ''} {d.get('vendor') or ''}".rstrip()
              for d in record.get("new_devices", []) if not d.get("rogue")][:5]
    lines += [f"FIRMWARE CHANGED {f['ip']}: {f['from']} -> {f['to']}" for f in record.get("firmware_changes", [])[:5]]
    lines += [f"NEW PORTS {p['ip']}: {', '.join(map(str, p['ports']))}" for p in record.get("new_ports", [])[:5]]
    lines += [f"[{f['severity']}] {f['host']}: {f['title']}" for f in record.get("new_problems", [])[:5]]
    return "\n".join(lines)


# --------------------------------------------------------------- scheduler
class Scheduler:
    def __init__(self, manager, *, directory: str | None = None, webhook_url: str = "", clock=_local_now):
        self.manager = manager
        self.dir = Path(directory or manager.output_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "schedules.json"
        self.changes_path = self.dir / "changes.jsonl"
        self.webhook_url = webhook_url
        self.clock = clock
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.settings_path = self.dir / "watch_settings.json"
        self.report_hook = None  # set by the console: fn(days) -> {"id", "summary"} (writes a security report)

    # ------------------------------------------------------- weekly report
    def settings(self) -> dict:
        defaults = {"weekly_report": False, "report_weekday": 0, "report_at": "07:00", "last_weekly_report": None}
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        return {**defaults, **{k: v for k, v in data.items() if k in defaults}}

    def _raw_settings(self) -> dict:
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def set_weekly_report(self, enabled: bool, weekday: int = 0, at: str = "07:00") -> dict:
        if not TIME_RE.match(str(at)) or not (isinstance(weekday, int) and 0 <= weekday <= 6):
            raise ScheduleError("Choose a day and a time (HH:MM) for the weekly report.")
        with self._lock:
            settings = {**self._raw_settings(), "weekly_report": bool(enabled), "report_weekday": weekday, "report_at": at}
            tmp = self.settings_path.with_name(self.settings_path.name + ".tmp")
            tmp.write_text(json.dumps(settings, indent=2), encoding="utf-8")
            os.replace(tmp, self.settings_path)
        return settings

    def _weekly_report_due(self, now: datetime) -> bool:
        st = self.settings()
        if not st["weekly_report"] or self.report_hook is None:
            return False
        slot = next_run({"every": "weekly", "at": st["report_at"], "weekday": st["report_weekday"]},
                        now - timedelta(days=7))  # this week's slot (the latest one at or before now)
        while slot + timedelta(days=7) <= now:
            slot += timedelta(days=7)
        if slot > now or now - slot > timedelta(hours=12):
            return False
        return (st.get("last_weekly_report") or "") < slot.isoformat(timespec="minutes")

    def _weekly_report(self, now: datetime) -> None:
        stamp = now.isoformat(timespec="minutes")
        with self._lock:  # mark first: a failing report must not be retried every tick
            settings = {**self._raw_settings(), "last_weekly_report": stamp}
            self.settings_path.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        try:
            rep = self.report_hook(7) or {}
        except Exception as exc:  # noqa: BLE001
            log.warning("Weekly report failed: %s", exc)
            return
        if self.webhook_url and rep.get("summary"):
            threading.Thread(target=self._post, args=("Weekly security report: " + rep["summary"],),
                             daemon=True).start()

    # ------------------------------------------------------------ storage
    def _load(self) -> list[dict]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        return [s for s in data if isinstance(s, dict) and s.get("id")] if isinstance(data, list) else []

    def _save(self, schedules: list[dict]) -> None:
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(schedules, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)

    def _record_change(self, record: dict) -> dict:
        record = {"id": secrets.token_hex(6), "created": _utc_now(), **record}
        with self._lock:
            with open(self.changes_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        if self.webhook_url and (record.get("change_count") or record.get("skipped")):
            threading.Thread(target=self._post, args=(change_text(record),), daemon=True).start()
        return record

    def _post(self, text: str) -> None:
        try:
            req = urllib.request.Request(self.webhook_url, data=json.dumps({"text": text}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            urllib.request.urlopen(req, timeout=10).close()  # noqa: S310 - administrator-set URL
        except Exception as exc:  # noqa: BLE001 - a dead webhook must not stop scheduling
            log.warning("Change webhook failed: %s", exc)

    # ---------------------------------------------------------------- API
    def schedules(self) -> list[dict]:
        with self._lock:
            schedules = self._load()
        now = self.clock()
        for s in schedules:
            s["expired"] = s["until"] < now.date().isoformat()
        return schedules

    def changes(self, limit: int = 30) -> list[dict]:
        out = []
        try:
            with open(self.changes_path, encoding="utf-8") as handle:
                for line in handle:
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(rec, dict):
                        out.append(rec)
        except OSError:
            pass
        return list(reversed(out))[:limit]

    def create(self, body: dict, operator: str) -> dict:
        name = " ".join(str(body.get("name") or "").split())[:60]
        if not name:
            raise ScheduleError("Give the schedule a name (for example: Nightly controller check).")
        every = str(body.get("every") or "")
        if every not in EVERY:
            raise ScheduleError("Choose hourly, daily or weekly.")
        at = str(body.get("at") or "")
        if not TIME_RE.match(at):
            raise ScheduleError("Enter the time as HH:MM (24-hour), for example 02:30.")
        try:
            weekday = int(body.get("weekday", 0))
        except (TypeError, ValueError):
            weekday = -1
        if not 0 <= weekday <= 6:
            raise ScheduleError("Choose the day of the week.")
        today = self.clock().date()
        try:
            until = date.fromisoformat(str(body.get("until") or ""))
        except ValueError as exc:
            raise ScheduleError("Enter the date the authorization ends.") from exc
        if until < today:
            raise ScheduleError("The authorization end date is in the past.")
        if until > today + timedelta(days=MAX_DAYS):
            raise ScheduleError(f"Authorizations can run at most {MAX_DAYS} days; renew the schedule after that.")
        profile = str(body.get("profile") or "standard")
        target = str(body.get("target") or "all")
        from scan_runner import PROFILE_NAMES, ScanError
        from scanner.targets import TARGETS
        if profile not in PROFILE_NAMES or target not in TARGETS:
            raise ScheduleError("Choose what to look for and how thorough.")
        if profile == "all" and every == "hourly":
            raise ScheduleError("An all-ports scan every hour is too heavy for a plant network: "
                                "choose daily or weekly, or the Standard profile.")
        try:  # the same scope / authorization / ticket gates as the Scan now button
            scope = self.manager.validate(str(body.get("scope") or ""), str(body.get("ticket") or ""),
                                          body.get("authorized") is True)
        except ScanError as exc:
            raise ScheduleError(str(exc)) from exc
        schedule = {
            "id": secrets.token_hex(5), "name": name, "scope": ",".join(str(n) for n in scope.networks),
            "target": target, "target_label": TARGETS[target]["label"], "profile": profile,
            "gentle": body.get("gentle", True) is not False, "modbus_probe": body.get("modbus_probe", True) is not False,
            "ticket": str(body["ticket"]).strip(), "every": every, "at": at, "weekday": weekday,
            "until": until.isoformat(), "enabled": True, "created_by": operator, "created": _utc_now(),
            "last_run": None, "last_scan_id": None, "last_result": None, "last_error": None,
        }
        schedule["next_run"] = next_run(schedule, self.clock()).isoformat(timespec="minutes")
        if every != "hourly" and (window := self.blocked(datetime.fromisoformat(schedule["next_run"]))):
            raise ScheduleError(f"{at} is inside a production-critical window "
                                f"({window.get('label') or window['from'] + '-' + window['to']}). Pick another time.")
        with self._lock:
            schedules = self._load()
            if len(schedules) >= MAX_SCHEDULES:
                raise ScheduleError(f"At most {MAX_SCHEDULES} schedules; delete one first.")
            schedules.append(schedule)
            self._save(schedules)
        self._audit("schedule_created", schedule, operator)
        return schedule

    def _update(self, schedule_id: str, fn) -> dict:
        with self._lock:
            schedules = self._load()
            for s in schedules:
                if s["id"] == schedule_id:
                    fn(s)
                    self._save(schedules)
                    return s
        raise ScheduleError("No such schedule.")

    def set_enabled(self, schedule_id: str, enabled: bool, operator: str) -> dict:
        def apply(s):
            if enabled and s["until"] < self.clock().date().isoformat():
                raise ScheduleError("This schedule's authorization has ended. Create a new one with a new end date.")
            s["enabled"] = enabled
            s["next_run"] = next_run(s, self.clock()).isoformat(timespec="minutes")
        s = self._update(schedule_id, apply)
        self._audit("schedule_enabled" if enabled else "schedule_paused", s, operator)
        return s

    def delete(self, schedule_id: str, operator: str) -> None:
        with self._lock:
            schedules = self._load()
            gone = [s for s in schedules if s["id"] == schedule_id]
            if not gone:
                raise ScheduleError("No such schedule.")
            self._save([s for s in schedules if s["id"] != schedule_id])
        self._audit("schedule_deleted", gone[0], operator)

    def run_now(self, schedule_id: str, operator: str) -> dict:
        s = next((x for x in self._load() if x["id"] == schedule_id), None)
        if s is None:
            raise ScheduleError("No such schedule.")
        if s["until"] < self.clock().date().isoformat():
            raise ScheduleError("This schedule's authorization has ended.")
        return self._start(s, by=operator)

    def _audit(self, event: str, s: dict, operator: str) -> None:
        try:
            with open(self.manager.output_dir / "audit.jsonl", "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"timestamp": _utc_now(), "event": event, "schedule": s["id"],
                                         "name": s["name"], "scope": s["scope"], "ticket": s["ticket"],
                                         "until": s["until"], "operator": operator}) + "\n")
        except OSError:
            pass

    # ------------------------------------------------------------ running
    def _start(self, s: dict, *, by: str) -> dict:
        from scan_runner import ScanError
        try:
            meta = self.manager.start(
                scope_text=s["scope"], ticket=s["ticket"], authorized=True,
                operator=f"{s['created_by']} (schedule: {s['name']})" if by == "schedule" else by,
                gentle=s["gentle"], modbus_probe=s["modbus_probe"], profile=s["profile"], target=s["target"],
                extra_meta={"schedule_id": s["id"], "schedule_name": s["name"]})
        except ScanError as exc:
            raise ScheduleError(str(exc)) from exc

        def apply(x):
            x["last_run"], x["last_scan_id"], x["last_error"], x["last_result"] = _utc_now(), meta["id"], None, None
            x["next_run"] = next_run(x, self.clock()).isoformat(timespec="minutes")
        self._update(s["id"], apply)
        log.info("Schedule %s started scan %s", s["name"], meta["id"])
        return meta

    def tick(self) -> None:
        """Start due runs, skip missed ones, compare finished runs. Called every TICK_SECONDS."""
        now = self.clock()
        if self._weekly_report_due(now):
            threading.Thread(target=self._weekly_report, args=(now,), name="weekly-report", daemon=True).start()
        for s in self._load():
            self._check_finished(s)
            if not s.get("enabled"):
                continue
            if s["until"] < now.date().isoformat():
                self._update(s["id"], lambda x: x.update(enabled=False, last_error="Authorization ended "
                                                         f"{x['until']}: schedule stopped. Create a new one to continue."))
                self._audit("schedule_expired", s, "scheduler")
                continue
            due = datetime.fromisoformat(s["next_run"])
            if now < due:
                continue
            if now - due > GRACE:
                self._record_change({"schedule_id": s["id"], "schedule_name": s["name"], "skipped": True,
                                     "due": s["next_run"], "reason": "the console was not running at that time"})
                self._update(s["id"], lambda x: x.update(
                    next_run=next_run(x, now).isoformat(timespec="minutes")))
                continue
            window = self.blocked(now)
            if window:
                self._record_change({"schedule_id": s["id"], "schedule_name": s["name"], "skipped": True,
                                     "due": s["next_run"], "reason": "inside a production-critical window "
                                     f"({window.get('label') or window['from'] + '-' + window['to']})"})
                self._update(s["id"], lambda x: x.update(next_run=next_run(x, now).isoformat(timespec="minutes")))
                continue
            if self.manager.status().get("status") == "running":
                continue  # another scan is running: try again next tick (within the grace period)
            try:
                self._start(s, by="schedule")
            except ScheduleError as exc:
                self._update(s["id"], lambda x: x.update(last_error=str(exc)))

    def _check_finished(self, s: dict) -> None:
        scan_id = s.get("last_scan_id")
        if not scan_id or s.get("last_result"):
            return
        scan_dir = self.manager.output_dir / scan_id
        try:
            meta = json.loads((scan_dir / "meta.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if meta.get("status") == "running":
            return
        if meta.get("status") != "done":
            self._update(s["id"], lambda x: x.update(last_result=meta.get("status"),
                                                     last_error=meta.get("error") or f"Scan {meta.get('status')}"))
            return
        previous = self._previous_run(s["id"], scan_id)
        record = self._record_change({"schedule_id": s["id"], "schedule_name": s["name"], "scan_id": scan_id,
                                      "compared_with": previous.name if previous else None,
                                      **compare(scan_dir, previous, self._inventory())})
        log.info("%s", change_text(record))
        self._update(s["id"], lambda x: x.update(last_result="done", last_change_count=record["change_count"]))

    def _inventory(self) -> dict:
        path = getattr(self.manager, "inventory", None)
        if not path:
            return {}
        try:
            from device_inventory import load_assets
        except ImportError:
            from shared.device_inventory import load_assets
        return load_assets(path)

    # --------------------------------------------------- maintenance windows
    # Production-critical times when scheduled scans must not run (e.g. weekdays 06:00-22:00 during a
    # campaign). A run that falls inside a window is skipped and logged, like a missed run.
    def windows(self) -> list[dict]:
        try:
            data = json.loads(self.settings_path.read_text(encoding="utf-8")).get("blocked_windows", [])
        except (OSError, json.JSONDecodeError, AttributeError):
            return []
        return [w for w in data if isinstance(w, dict)]

    def set_windows(self, windows: list, operator: str) -> list[dict]:
        clean = []
        for w in (windows or [])[:10]:
            days = sorted({int(d) for d in (w.get("days") or []) if str(d).isdigit() and 0 <= int(d) <= 6})
            start, end = str(w.get("from", "")), str(w.get("to", ""))
            if not days or not TIME_RE.match(start) or not TIME_RE.match(end) or start == end:
                raise ScheduleError("Each window needs at least one day and a from/to time (HH:MM), not equal.")
            clean.append({"days": days, "from": start, "to": end,
                          "label": " ".join(str(w.get("label") or "").split())[:60]})
        with self._lock:
            try:
                data = json.loads(self.settings_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                data = {}
            data["blocked_windows"] = clean
            tmp = self.settings_path.with_name(self.settings_path.name + ".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, self.settings_path)
        try:
            with open(self.manager.output_dir / "audit.jsonl", "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"timestamp": _utc_now(), "event": "maintenance_windows_set",
                                         "windows": clean, "operator": operator}) + "\n")
        except OSError:
            pass
        return clean

    def blocked(self, when: datetime) -> dict | None:
        """The window `when` falls in, or None. A window whose end is before its start runs past midnight."""
        hm = when.strftime("%H:%M")
        for w in self.windows():
            if w["from"] < w["to"]:
                if when.weekday() in w["days"] and w["from"] <= hm < w["to"]:
                    return w
            else:  # overnight, e.g. 22:00-06:00: the evening part on the listed day, the morning part on the next
                if (when.weekday() in w["days"] and hm >= w["from"]) or \
                        ((when.weekday() - 1) % 7 in w["days"] and hm < w["to"]):
                    return w
        return None

    def _previous_run(self, schedule_id: str, before: str) -> Path | None:
        from scan_runner import SCAN_ID_RE
        for path in sorted(self.manager.output_dir.iterdir(), reverse=True):
            if not (path.is_dir() and SCAN_ID_RE.match(path.name)) or path.name >= before:
                continue
            try:
                meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if meta.get("schedule_id") == schedule_id and meta.get("status") == "done":
                return path
        return None

    # ------------------------------------------------------------- thread
    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="scheduler", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(TICK_SECONDS):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - keep scheduling whatever one tick hit
                log.exception("Scheduler tick failed")
