"use strict";
// ICS Security Console front end.
// All data is inserted with textContent / DOM nodes (never innerHTML), because
// alert details and scan findings can contain attacker-controlled text.
(() => {
  const $ = (id) => document.getElementById(id);
  const CSRF = document.querySelector('meta[name="csrf-token"]').content;
  const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  const PAGE = 50;
  const TABS = ["alerts", "devices", "incidents", "ask", "compliance", "scan", "help"];

  let meta = null;
  let alerts = [];
  let sevFilter = "";
  let typeFilter = "";
  let query = "";
  let shown = PAGE;
  let alertTimer = null;
  let scanTimer = null;
  let scanRunning = false;
  let watchScanId = null;
  const knownTypes = new Set();

  // ------------------------------------------------------------ helpers
  function el(tag, attrs = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else node.setAttribute(key, value);
    }
    for (const child of children) if (child != null) node.append(child);
    return node;
  }

  async function api(path, options = {}) {
    const opts = { ...options, credentials: "same-origin", headers: { Accept: "application/json" } };
    if (opts.method === "POST") {
      opts.headers["Content-Type"] = "application/json";
      opts.headers["X-CSRF-Token"] = CSRF;
    }
    const resp = await fetch(path, opts);
    let data = null;
    try { data = await resp.json(); } catch (_) { /* not JSON */ }
    if (!resp.ok) throw new Error((data && data.error) || `Request failed (${resp.status})`);
    return data;
  }

  function toast(message) {
    const t = $("toast");
    t.textContent = message;
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, 4000);
  }

  function timeAgo(iso) {
    const t = Date.parse(iso);
    if (Number.isNaN(t)) return iso || "";
    const s = Math.round((Date.now() - t) / 1000);
    if (s < 45) return "just now";
    if (s < 90) return "1 min ago";
    const m = Math.round(s / 60);
    if (m < 60) return `${m} min ago`;
    const h = Math.round(m / 60);
    if (h < 24) return `${h} h ago`;
    const d = Math.round(h / 24);
    return d === 1 ? "yesterday" : `${d} days ago`;
  }

  function localTime(iso) {
    const t = Date.parse(iso);
    return Number.isNaN(t) ? (iso || "") : new Date(t).toLocaleString();
  }

  function fmtDuration(secs) {
    if (secs < 60) return `${secs} s`;
    return `${Math.floor(secs / 60)} min ${secs % 60} s`;
  }

  const sevNorm = (s) => (s in SEV_RANK ? s : "INFO");
  const titleCase = (s) => s.charAt(0) + s.slice(1).toLowerCase();

  function info(type) {
    const known = meta && meta.alert_info && meta.alert_info[type];
    if (known) return known;
    const pretty = String(type || "Alert").replaceAll("_", " ").toLowerCase();
    return { title: pretty.charAt(0).toUpperCase() + pretty.slice(1), meaning: "", action: "" };
  }

  const STATUS_TEXT = { running: "Running", done: "Finished", failed: "Failed", cancelled: "Stopped", timed_out: "Timed out" };
  const statusText = (s) => STATUS_TEXT[s] || s;

  // --------------------------------------------------------------- tabs
  function showTab(name) {
    document.querySelectorAll(".tab").forEach((b) => {
      const on = b.dataset.tab === name;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    for (const panel of TABS) $(`panel-${panel}`).hidden = panel !== name;
    if (name === "devices") { loadDevices(); loadNotes(); }
    if (name === "compliance") loadCompliance();
    if (name === "ask") { loadAskHistory(); warmAi(); loadAiStatus(); loadReports(); setTimeout(() => $("ask-input").focus(), 50); }
    if (name === "scan" && meta && meta.scan.enabled) {
      pollScan();
      // Show the latest finished scan straight away instead of an empty page.
      loadHistory().then((rows) => {
        if (rows && rows.length && $("results-card").hidden && rows[0].status !== "running") {
          showResults(rows[0].id, false);
        }
      });
    }
    try { history.replaceState(null, "", `#${name}`); } catch (_) { /* ignore */ }
    try { localStorage.setItem("ics-tab", name); } catch (_) { /* storage unavailable */ }
  }

  // ------------------------------------------------------------- alerts
  async function loadAlerts() {
    try {
      const data = await api("/api/alerts?limit=2000");
      alerts = data.alerts || [];
      updateStatus(data.baseline);
      updateCounts(data);
      updateTypes();
      renderAlerts();
      $("pill-updated").textContent = `Updated ${new Date().toLocaleTimeString()}`;
    } catch (_) {
      const pill = $("pill-baseline");
      pill.textContent = "Connection lost, retrying";
      pill.className = "pill bad";
    }
  }

  function updateStatus(baseline) {
    const pill = $("pill-baseline");
    if (!baseline) {
      pill.textContent = "Monitoring";
      pill.className = "pill ok";
    } else if (baseline.mode === "enforcing") {
      pill.textContent = `Watching: ${baseline.devices} known devices`;
      pill.className = "pill ok";
      pill.title = "The sensor has learned normal traffic and alerts on anything new.";
    } else if (baseline.mode === "learning") {
      pill.textContent = "Learning normal traffic";
      pill.className = "pill warn";
      pill.title = "The sensor is recording normal traffic. Rule-based alerts still work.";
    } else {
      pill.textContent = "Sensor status unknown";
      pill.className = "pill warn";
    }
  }

  function updateCounts(data) {
    const bs = data.by_severity || {};
    $("n-all").textContent = data.total || 0;
    for (const s of ["CRITICAL", "HIGH", "MEDIUM"]) $(`n-${s}`).textContent = bs[s] || 0;
    $("n-LOW").textContent = (bs.LOW || 0) + (bs.INFO || 0);
    const urgent = (bs.CRITICAL || 0) + (bs.HIGH || 0);
    const badge = $("tab-alert-count");
    badge.hidden = !urgent;
    badge.textContent = urgent;
    document.title = urgent ? `(${urgent}) ICS Security Console` : "ICS Security Console";
  }

  function updateTypes() {
    const select = $("type-filter");
    for (const a of alerts) {
      if (a.alert_type && !knownTypes.has(a.alert_type)) {
        knownTypes.add(a.alert_type);
        select.append(el("option", { value: a.alert_type, text: info(a.alert_type).title }));
      }
    }
  }

  function matches(a) {
    const sev = sevNorm(a.severity);
    if (sevFilter === "LOW" ? !(sev === "LOW" || sev === "INFO") : (sevFilter && sev !== sevFilter)) return false;
    if (typeFilter && a.alert_type !== typeFilter) return false;
    if (query) {
      const hay = [a.alert_type, info(a.alert_type).title, a.source_ip, a.dest_ip, a.asset,
        a.details, a.sensor, a.attack && a.attack.id].join(" ").toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  }

  const GROUP_WINDOW_MS = 10 * 60 * 1000;

  // Collapse repeats (same type, source, target and severity within 10 minutes)
  // into one card, so a single scan touching 7 decoy ports reads as one event.
  function groupAlerts(items) {
    const groups = [];
    const open = new Map();
    for (const a of items) { // newest first
      const key = [a.alert_type, a.source_ip, a.dest_ip, a.severity].join("|");
      const t = Date.parse(a.timestamp);
      const g = open.get(key);
      if (g && !Number.isNaN(t) && g.oldestMs - t <= GROUP_WINDOW_MS) {
        g.items.push(a);
        g.oldestMs = t;
        continue;
      }
      const group = { key, items: [a], oldestMs: t };
      groups.push(group);
      open.set(key, group);
    }
    for (const g of groups) g.id = `${g.key}|${g.items[g.items.length - 1].timestamp}`;
    return groups;
  }

  function renderAlerts() {
    const list = $("alert-list");
    const open = new Set([...list.querySelectorAll("details[open]")].map((d) => d.dataset.key));
    const items = alerts.filter(matches);
    const groups = groupAlerts(items);
    list.replaceChildren(...groups.slice(0, shown).map((g) => alertCard(g, open)));
    $("more").hidden = groups.length <= shown;

    const filtered = Boolean(sevFilter || typeFilter || query);
    const grouped = groups.length < items.length ? ` (${items.length} alerts, repeats grouped)` : "";
    $("list-caption").textContent = !items.length ? "" : filtered
      ? `${groups.length} matching event${groups.length === 1 ? "" : "s"}${grouped}, newest first.`
      : `Newest first${grouped}. Click an alert to see what it means and what to do.`;
    $("alert-empty").hidden = items.length > 0;
    if (!items.length) {
      $("empty-title").textContent = filtered ? "No matching alerts" : "All quiet";
      $("empty-text").textContent = filtered
        ? "Try another filter or clear the search box."
        : "No alerts. The sensor is watching and will show anything suspicious here.";
    }
  }

  function alertCard(group, open) {
    const a = group.items[0]; // newest
    const count = group.items.length;
    const sev = sevNorm(a.severity);
    const i = info(a.alert_type);
    const card = el("details", { class: `alert sev-${sev}` });
    card.dataset.key = group.id;
    if (open.has(group.id)) card.open = true;

    const target = a.asset && a.asset !== a.dest_ip ? `${a.dest_ip} (${a.asset})` : a.dest_ip;
    let sub = a.source_ip && a.source_ip !== "-" ? `From ${a.source_ip} to ${target}` : (a.details || "");
    if (count > 1) sub += `  ·  happened ${count} times`;
    card.append(el("summary", {},
      el("span", { class: `sev sev-${sev}`, text: titleCase(sev) }),
      el("span", { class: "alert-title" }, i.title, count > 1 ? el("span", { class: "repeat", text: `×${count}` }) : null),
      el("span", { class: "alert-time", title: localTime(a.timestamp), text: timeAgo(a.timestamp) }),
      el("span", { class: "alert-sub", text: sub })));

    const body = el("div", { class: "alert-body" });
    const explain = el("div", { class: "explain" });
    if (i.meaning) explain.append(el("div", {}, el("h4", { text: "What it means" }), el("p", { text: i.meaning })));
    if (i.action) explain.append(el("div", { class: "todo" }, el("h4", { text: "What to do" }), el("p", { text: i.action })));
    body.append(explain);

    const kv = el("dl", { class: "kv" });
    const add = (label, value, mono) => {
      if (value === undefined || value === null || value === "") return;
      kv.append(el("dt", { text: label }), el("dd", { class: mono ? "mono" : "", text: String(value) }));
    };
    if (count > 1) {
      add("When", `${localTime(group.items[count - 1].timestamp)} to ${localTime(a.timestamp)}`);
    } else {
      add("When", localTime(a.timestamp));
      add("Details", a.details);
    }
    if (a.source_ip !== "-") add("Source", a.source_ip, true);
    if (a.dest_ip !== "-") add("Target", target, true);
    if (a.attack) add("Attack technique", `${a.attack.id} ${a.attack.name || ""} (MITRE ATT&CK for ICS)`);
    add("Sensor", a.sensor);
    add("Alert code", a.alert_type, true);
    body.append(kv);
    if (count > 1) {
      const shownItems = group.items.slice(0, 25);
      const occ = el("ol", { class: "occurrences" }, ...shownItems.map((x) =>
        el("li", {}, el("span", { class: "occ-time", text: new Date(Date.parse(x.timestamp)).toLocaleTimeString() }),
          document.createTextNode(` ${x.details || ""}`))));
      body.append(el("h4", { class: "occ-title", text: `All ${count} occurrences` }), occ);
      if (count > shownItems.length) body.append(el("p", { class: "muted", text: `…and ${count - shownItems.length} more` }));
    }
    card.append(body);
    return card;
  }

  function scheduleAlerts() {
    clearInterval(alertTimer);
    alertTimer = setInterval(() => {
      if (!$("live").checked) return;
      loadAlerts();
      loadIncidents();
      if (!$("panel-devices").hidden) loadDevices();
    }, 5000);
  }

  // ------------------------------------------------------------ devices
  let devices = [];
  let deviceQuery = "";

  async function loadDevices() {
    let data, rev;
    try {
      [data, rev] = await Promise.all([api("/api/devices"), api("/api/reviews")]);
    } catch (_) { return; }
    devices = data.devices || [];
    const s = data.summary || {};
    $("d-total").textContent = fmtCount(s.total);
    $("d-unknown").textContent = fmtCount(s.unknown);
    $("d-risk").textContent = fmtCount(s.with_high_risk);
    $("d-kev").textContent = fmtCount(s.kev);
    $("d-unscanned").textContent = fmtCount(s.never_scanned);
    const badge = $("tab-device-count");
    badge.hidden = !s.total;
    badge.textContent = String(s.total || 0);
    const latest = (rev && rev.reviews || [])[0];
    const key = latest ? `${latest.id}|${latest.generated}` : "";
    if (key !== shownReview) {  // re-render only when a new review arrives, so typing is not wiped
      shownReview = key;
      renderReview(latest);
    }
    renderDevices();
    renderMap();
  }

  let shownReview = null;
  let notesLoaded = false;

  function renderProgress(pr) {
    $("review-progress").hidden = !pr;
    if (!pr) return;
    const parts = [`${pr.fixed_count} fixed`, `${pr.new_count} new`, `${pr.still_open} still open`];
    if ((pr.new_devices || []).length) parts.push(`${pr.new_devices.length} new device(s)`);
    if ((pr.missing_devices || []).length) parts.push(`${pr.missing_devices.length} device(s) no longer answering`);
    $("review-progress-line").textContent =
      `Since the previous scan (${localTime(pr.compared_finished)}): ${parts.join(", ")}.`;
    const items = [
      ...(pr.fixed || []).map((f) => `Fixed: ${f.title} on ${f.host}${f.port ? `:${f.port}` : ""}`),
      ...(pr.new || []).map((f) => `New: ${f.title} on ${f.host}${f.port ? `:${f.port}` : ""}`),
      ...(pr.new_devices || []).map((ip) => `New device: ${ip}`),
      ...(pr.missing_devices || []).map((ip) => `No longer answering: ${ip}`),
    ];
    $("review-progress-detail").hidden = !items.length;
    $("review-progress-list").replaceChildren(...items.map((t) => el("li", { text: t })));
  }

  function guideBlock(g, refs) {
    if (!g) return null;
    const box = el("details", { class: "guide" }, el("summary", { text: "Safe way to fix it" }),
      el("p", {}, el("strong", { text: "This week: " }), document.createTextNode(g.first_step || "")),
      el("p", {}, el("strong", { text: "Lasting fix: " }), document.createTextNode(g.lasting_fix || "")),
      el("p", {}, el("strong", { text: "Check first: " }), document.createTextNode(g.check_first || "")));
    if ((refs || []).length) box.append(el("p", { class: "muted small", text: `Standards: ${refs.join("; ")}` }));
    return box;
  }

  function feedbackBlock(reviewId, title, placeholder = "What is wrong? (optional, helps the AI)") {
    const wrap = el("div", { class: "feedback" });
    const note = el("input", { type: "text", maxlength: "500", placeholder,
      "aria-label": "Feedback note", hidden: true });
    const status = el("span", { class: "muted small" });
    const send = async (verdict) => {
      try {
        await api("/api/feedback", { method: "POST",
          body: JSON.stringify({ review_id: reviewId, title, verdict, note: note.value }) });
        wrap.replaceChildren(el("span", { class: "muted small",
          text: verdict === "helpful" ? "Thanks: marked helpful." : "Thanks: the AI will avoid this advice in future reviews." }));
      } catch (e) { status.textContent = e.message; }
    };
    const good = el("button", { type: "button", class: "secondary mini", text: "Helpful" });
    const bad = el("button", { type: "button", class: "secondary mini", text: "Not right" });
    const sendBad = el("button", { type: "button", class: "secondary mini", text: "Send", hidden: true });
    good.addEventListener("click", () => send("helpful"));
    bad.addEventListener("click", () => { note.hidden = false; sendBad.hidden = false; bad.hidden = true; note.focus(); });
    sendBad.addEventListener("click", () => send("wrong"));
    wrap.append(good, bad, note, sendBad, status);
    return wrap;
  }

  async function loadNotes(force = false) {
    if (notesLoaded && !force) return;
    let data;
    try { data = await api("/api/notes"); } catch (_) { return; }
    notesLoaded = true;
    $("notes-card").hidden = !data.enabled;
    const notes = data.notes || [];
    $("note-empty").hidden = notes.length > 0;
    $("note-list").replaceChildren(...notes.map((n) => {
      const del = el("button", { type: "button", class: "secondary mini", text: "Delete" });
      del.addEventListener("click", async () => {
        try {
          await api(`/api/notes/${encodeURIComponent(n.id)}/delete`, { method: "POST", body: "{}" });
          loadNotes(true);
        } catch (e) { toast(e.message); }
      });
      return el("li", {},
        el("div", {}, n.ip ? el("strong", { text: `${n.ip}: ` }) : null, document.createTextNode(n.text)),
        el("div", { class: "note-meta" }, el("span", { class: "muted small", text: `${n.author || ""} · ${timeAgo(n.created)}` }), del));
    }));
  }

  async function addNote(e) {
    e.preventDefault();
    const text = $("note-text").value.trim();
    if (!text) return;
    try {
      await api("/api/notes", { method: "POST", body: JSON.stringify({ text, ip: $("note-ip").value.trim() }) });
      $("note-text").value = "";
      $("note-ip").value = "";
      toast("Note saved. The AI will use it in the next review.");
      loadNotes(true);
    } catch (err) { toast(err.message); }
  }

  function renderReview(r) {
    $("review-card").hidden = !r;
    $("review-none").hidden = Boolean(r);
    if (!r) return;
    renderProgress(r.progress);
    $("review-sub").textContent =
      `Scan of ${r.scope || "?"}, finished ${localTime(r.scan_finished)}  ·  ${r.findings_reviewed} findings reviewed`;
    const src = $("review-source");
    src.className = `ai-source ${r.by === "ollama" ? "ai" : "rules"}`;
    src.textContent = r.by === "ollama"
      ? `AI review by ${r.model} (advisory). Every item below is backed by a verified scan finding.`
      : `Rule-based review${r.ai_error ? ` (AI unavailable: ${r.ai_error})` : ""}`;
    $("review-overview").textContent = r.overview || "";
    $("review-priorities").replaceChildren(...(r.priorities || []).map((p) => {
      const sev = sevNorm(p.severity);
      const li = el("li", { class: `priority sev-${sev}` },
        el("div", { class: "priority-head" },
          el("span", { class: `sev sev-${sev}`, text: titleCase(sev) }),
          el("strong", { text: p.title || "" })));
      if (p.why) li.append(el("p", { text: p.why }));
      if (p.fix) li.append(el("p", { class: "fix" }, el("strong", { text: "Fix: " }), document.createTextNode(p.fix)));
      const meta = [];
      if ((p.hosts || []).length) meta.push(`Devices: ${p.hosts.join(", ")}`);
      if ((p.cves || []).length) meta.push(`CVEs: ${p.cves.join(", ")}`);
      meta.push(`Findings: ${(p.findings || []).map((f) => f.id).join(", ")}`);
      li.append(el("p", { class: "muted small", text: meta.join("  ·  ") }));
      const guide = guideBlock(p.guide, p.references);
      if (guide) li.append(guide);
      li.append(feedbackBlock(r.id, p.title || ""));
      return li;
    }));
    const obs = r.observations || [];
    $("review-obs-wrap").hidden = !obs.length;
    $("review-observations").replaceChildren(...obs.map((o) => el("li", { text: o })));
  }

  function deviceMatches(d) {
    if (!deviceQuery) return true;
    const hay = [d.ip, d.name, d.type, d.vendor, d.mac, ...(d.cves || []),
      ...(d.services || []).map((s) => `${s.service} ${s.product || ""} ${s.version || ""}`)].join(" ").toLowerCase();
    return hay.includes(deviceQuery);
  }

  // ------------------------------------------------------------ network map
  // SVG built with createElementNS and textContent only (device names come from the network).
  const SVG_NS = "http://www.w3.org/2000/svg";
  function svg(tag, attrs = {}, ...children) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) if (v != null) node.setAttribute(k, String(v));
    for (const c of children) if (c != null) node.append(c);
    return node;
  }
  const SEV_COLOR = { CRITICAL: "#cf222e", HIGH: "#e16f24", MEDIUM: "#d4a72c", LOW: "#2f81f7" };

  function renderMap() {
    const box = $("net-map");
    if (!$("map-card").open) return;
    const shown = devices.filter((d) => !d.not_seen).slice(0, 300);
    const groups = new Map();
    for (const d of shown) {
      const key = (d.type || "Unidentified").replace(/ \(.*\)$/, "");
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(d);
    }
    const names = [...groups.keys()].sort((a, b) => groups.get(b).length - groups.get(a).length);
    const W = 960, H = Math.max(520, 160 + names.length * 30), cx = W / 2, cy = H / 2;
    const R = Math.min(W, H) / 2 - 110;
    const pos = new Map();
    const layer = svg("g");
    names.forEach((name, gi) => {
      const angle = (2 * Math.PI * gi) / Math.max(1, names.length) - Math.PI / 2;
      const gx = cx + R * Math.cos(angle), gy = cy + R * Math.sin(angle);
      const members = groups.get(name);
      const cols = Math.ceil(Math.sqrt(members.length));
      members.forEach((d, i) => {
        const x = gx + ((i % cols) - (cols - 1) / 2) * 16, y = gy + (Math.floor(i / cols) - (cols - 1) / 2) * 16;
        pos.set(d.ip, [x, y]);
      });
      const labelY = gy + (Math.ceil(members.length / cols) / 2) * 16 + 14;
      layer.append(svg("text", { x: gx, y: labelY, "text-anchor": "middle", class: "map-label" },
        document.createTextNode(`${name} (${members.length})`)));
    });
    const edges = svg("g", { class: "map-edges" });
    const drawn = new Set();
    let links = 0;
    for (const d of shown) {
      for (const peer of d.talks_to || []) {
        const key = [d.ip, peer].sort().join("|");
        if (drawn.has(key) || !pos.has(peer)) continue;
        drawn.add(key);
        links++;
        const [x1, y1] = pos.get(d.ip), [x2, y2] = pos.get(peer);
        edges.append(svg("line", { x1, y1, x2, y2 }));
      }
    }
    const nodes = svg("g");
    for (const d of shown) {
      const [x, y] = pos.get(d.ip);
      const dot = svg("circle", { cx: x, cy: y, r: d.unknown ? 7 : 6, fill: SEV_COLOR[d.worst] || "#8c959f",
        class: `map-node${d.unknown ? " unknown" : ""}`, tabindex: 0 },
        svg("title", {}, document.createTextNode(`${d.name ? `${d.name} ` : ""}${d.ip}\n${d.type || "Unidentified"}`
          + `${d.vendor ? `, ${d.vendor}` : ""}${d.worst ? `\nWorst problem: ${d.worst}` : ""}`
          + `${(d.talks_to || []).length ? `\nTalks to ${d.talks_to.length} device(s)` : ""}`)));
      const open = () => {
        $("device-search").value = d.ip;
        deviceQuery = d.ip;
        renderDevices();
        const item = document.querySelector(`#device-list details[data-key="${CSS.escape(d.ip)}"]`);
        if (item) { item.open = true; item.scrollIntoView({ behavior: "smooth", block: "center" }); }
      };
      dot.addEventListener("click", open);
      dot.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      nodes.append(dot);
    }
    box.replaceChildren(svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Network map" }, edges, layer, nodes));
    $("map-caption").textContent = `${shown.length} devices in ${names.length} groups, ${links} conversation line${links === 1 ? "" : "s"}. `
      + "Colour = worst problem (grey: none found); bigger dots = not in the asset inventory. Click a dot to open the device."
      + (links ? "" : " No conversations yet: the passive sensor or a traffic capture shows who talks to whom.");
  }

  // ------------------------------------------------------------ compliance
  let complianceData = null;
  async function loadCompliance() {
    try {
      complianceData = await api("/api/compliance");
    } catch (err) {
      toast(err.message);
      return;
    }
    renderCompliance();
  }

  function renderCompliance() {
    const data = complianceData;
    if (!data || !data.enabled) return;
    $("comp-disclaimer").textContent = data.disclaimer;
    $("comp-cards").replaceChildren(...Object.entries(data.frameworks).map(([name, f]) =>
      el("div", { class: `stat${f.with_gaps ? " sev-HIGH" : ""}` },
        el("span", { class: "stat-label", text: name }),
        el("span", { class: "stat-num", text: `${f.with_gaps}/${f.controls}` }),
        el("span", { class: "stat-hint", text: "controls with gaps found" }))));
    const gapsOnly = $("comp-gaps-only").checked;
    const fw = $("comp-framework").value;
    const rows = data.controls.filter((c) => (!gapsOnly || c.status === "gaps") && (!fw || c.framework.startsWith(fw)));
    $("comp-list").replaceChildren(...rows.map((c) => {
      const sev = c.worst ? sevNorm(c.worst) : "OK";
      const card = el("details", { class: `alert sev-${sev}` },
        el("summary", {},
          el("span", { class: `sev sev-${c.worst ? sev : "OK"}`, text: c.worst ? titleCase(sev) : "No gaps found" }),
          el("span", { class: "alert-title", text: `${c.id}: ${c.name}` }),
          el("span", { class: "alert-time", text: c.findings ? `${c.findings} finding${c.findings === 1 ? "" : "s"} on ${c.devices} device${c.devices === 1 ? "" : "s"}` : "" }),
          el("span", { class: "alert-sub", text: c.framework })));
      const body = el("div", { class: "alert-body" });
      if (c.findings) {
        body.append(el("p", { text: `Open findings by severity: ${Object.entries(c.by_severity).map(([k, v]) => `${v} ${k.toLowerCase()}`).join(", ")}.` }),
          el("p", { class: "field-help", text: "Examples:" }), el("ul", {}, ...c.examples.map((x) => el("li", { text: x }))));
      } else {
        body.append(el("p", { class: "muted", text: "No scanner or capture finding maps to this control. That is not proof of compliance." }));
      }
      if (c.evidence.length) {
        body.append(el("p", { class: "field-help", text: "Evidence this console sees:" }), el("ul", {}, ...c.evidence.map((x) => el("li", { text: x }))));
      }
      card.append(body);
      return card;
    }));
    if (!rows.length) $("comp-list").replaceChildren(el("p", { class: "muted", text: "No controls match this filter." }));
  }

  function renderDevices() {
    const list = $("device-list");
    const open = new Set([...list.querySelectorAll("details[open]")].map((x) => x.dataset.key));
    const items = devices.filter(deviceMatches);
    list.replaceChildren(...items.map((d) => deviceItem(d, open)));
    $("device-empty").hidden = devices.length > 0;
    $("device-caption").textContent = items.length
      ? `${items.length} device${items.length === 1 ? "" : "s"}, most at risk first. Click a device for its services and findings.`
      : (devices.length ? "No matching devices." : "");
  }

  const SEEN_TEXT = { sensor: "sensor (passive)", scan: "scan", capture: "traffic capture", inventory: "asset list" };

  function deviceItem(d, open) {
    const sev = d.worst ? sevNorm(d.worst) : "OK";
    const card = el("details", { class: `alert sev-${sev}` });
    card.dataset.key = d.ip;
    if (open.has(d.ip)) card.open = true;
    const tags = [];
    if (d.unknown) tags.push(el("span", { class: "tag warn", text: "Unknown device" }));
    if (d.kev) tags.push(el("span", { class: "tag bad", text: "Actively exploited" }));
    if (d.not_seen) tags.push(el("span", { class: "tag", text: "Listed, not seen" }));
    const fw = d.firmware;
    if (fw && fw.behind) tags.push(el("span", { class: "tag warn", text: "Firmware behind" }));
    if (fw && (fw.changes || []).length) tags.push(el("span", { class: "tag warn", text: "Firmware changed" }));
    const label = d.name && d.name !== d.ip ? `${d.name} (${d.ip})` : d.ip;
    const sub = [d.type, d.vendor, (d.open_ports || []).length ? `ports ${d.open_ports.slice(0, 8).join(", ")}${d.open_ports.length > 8 ? "…" : ""}` : null,
      `seen by ${(d.seen_by || []).map((x) => SEEN_TEXT[x] || x).join(", ")}`].filter(Boolean).join("  ·  ");
    card.append(el("summary", {},
      el("span", { class: `sev sev-${sev === "OK" ? "LOW" : sev}`, text: sev === "OK" ? (d.scan_id ? "No issues" : "Not scanned") : titleCase(sev) }),
      el("span", { class: "alert-title" }, label, ...tags),
      el("span", { class: "alert-time", title: localTime(d.last_seen), text: d.last_seen ? timeAgo(d.last_seen) : "" }),
      el("span", { class: "alert-sub", text: sub })));

    const body = el("div", { class: "alert-body" });
    const kv = el("dl", { class: "kv" });
    const add = (k, v, mono) => {
      if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) return;
      kv.append(el("dt", { text: k }), el("dd", { class: mono ? "mono" : "", text: Array.isArray(v) ? v.join(", ") : String(v) }));
    };
    add("IP address", d.ip, true);
    add("MAC", d.mac, true);
    add("Network card maker", d.vendor);
    add("Type", d.type);
    add("Seen by", (d.seen_by || []).map((x) => SEEN_TEXT[x] || x));
    add("First / last seen", d.first_seen ? `${localTime(d.first_seen)}  →  ${localTime(d.last_seen)}` : "");
    add("Talks to (Modbus)", d.talks_to, true);
    add("Alerts from it", Object.entries(d.alerts || {}).map(([t, n]) => `${info(t).title} ×${n}`));
    for (const [k, v] of Object.entries(d.ics_identity || {})) add(k, v);
    if (fw) {
      add("Firmware", `${fw.version}${fw.since ? `, seen since ${localTime(fw.since)}` : ""}`
        + (fw.unchanged_days != null ? ` (unchanged for ${fw.unchanged_days} days)` : "")
        + (fw.latest ? `. Site's approved version: ${fw.latest}${fw.behind ? " (this device is behind)" : fw.behind === false ? " (up to date)" : ""}` : ""));
      if ((fw.changes || []).length) {
        add("Firmware changes", fw.changes.map((c) => `${c.from} → ${c.to} (${localTime(c.at)})`).join(", "));
      }
    }
    add("Last scanned", d.scanned ? localTime(d.scanned) : (d.not_seen ? "" : "Never: run a scan to check its services"));
    body.append(kv);
    body.append(el("div", { class: "rescan-row" }, explainButton(d)));

    if ((d.services || []).length) {
      body.append(el("h4", { class: "occ-title", text: "Services" }),
        el("div", { class: "table-wrap" }, el("table", { class: "history" },
          el("thead", {}, el("tr", {}, ...["Port", "Service", "Software", "Details"].map((h) => el("th", { text: h })))),
          el("tbody", {}, ...d.services.map((s) => el("tr", {},
            el("td", { class: "mono", text: String(s.port) }),
            el("td", { text: s.service || "" }),
            el("td", { text: [s.product, s.version].filter(Boolean).join(" ") || "unknown" }),
            el("td", { class: "wrap", text: [s.tls, s.title, s.banner].filter(Boolean).join("  ·  ") })))))));
    }
    const fs = (d.findings || []).filter((f) => f.severity !== "INFO");
    if (fs.length) {
      body.append(el("h4", { class: "occ-title", text: `Findings (${fs.length})` }),
        ...fs.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)).map(findingCard));
    }
    card.append(body);
    return card;
  }

  // ---------------------------------------------------------- incidents
  async function loadIncidents() {
    let data;
    try { data = await api("/api/incidents"); } catch (_) { return; }
    $("tab-incidents").hidden = !data.enabled;
    const items = data.incidents || [];
    const badge = $("tab-incident-count");
    badge.hidden = !items.length;
    badge.textContent = String(data.total || items.length);
    const list = $("incident-list");
    const open = new Set([...list.querySelectorAll("details[open]")].map((d) => d.dataset.key));
    list.replaceChildren(...items.map((inc) => incidentCard(inc, open)));
    $("incident-empty").hidden = items.length > 0;
  }

  function incidentCard(inc, open) {
    const sev = sevNorm(inc.severity || inc.rule_severity);
    const an = inc.analysis || {};
    const card = el("details", { class: `alert sev-${sev}` });
    card.dataset.key = inc.id;
    if (open.has(inc.id)) card.open = true;
    const n = inc.alert_count || 0;
    card.append(el("summary", {},
      el("span", { class: `sev sev-${sev}`, text: titleCase(sev) }),
      el("span", { class: "alert-title", text: `${inc.source_ip || "?"} → ${inc.dest_ip || "?"}  ·  ${n} alert${n === 1 ? "" : "s"}` }),
      el("span", { class: "alert-time", title: localTime(inc.end), text: timeAgo(inc.end) }),
      el("span", { class: "alert-sub", text: an.summary || "" })));

    const body = el("div", { class: "alert-body" });
    const byAi = an.by === "ollama";
    body.append(el("p", { class: `ai-source ${byAi ? "ai" : "rules"}`,
      text: byAi
        ? `AI summary by ${an.model} (advisory${an.likely_intent ? `, confidence in intent: ${an.confidence || "low"}` : ""})`
        : `Rule-based summary${an.ai_error ? ` (AI unavailable: ${an.ai_error})` : ""}` }));
    const explain = el("div", { class: "explain" });
    explain.append(el("div", {}, el("h4", { text: "Summary" }), el("p", { text: an.summary || "" })));
    if (an.likely_intent) explain.append(el("div", {}, el("h4", { text: "Likely intent" }), el("p", { text: an.likely_intent })));
    const actions = Array.isArray(an.recommended_actions) ? an.recommended_actions : [];
    if (actions.length) {
      explain.append(el("div", { class: "todo" }, el("h4", { text: "What to do" }),
        el("ol", { class: "steps" }, ...actions.map((a) => el("li", { text: String(a) })))));
    }
    body.append(explain);

    const kv = el("dl", { class: "kv" });
    const add = (label, value, mono) => {
      if (value === undefined || value === null || value === "") return;
      kv.append(el("dt", { text: label }), el("dd", { class: mono ? "mono" : "", text: String(value) }));
    };
    add("When", inc.start === inc.end ? localTime(inc.start) : `${localTime(inc.start)} to ${localTime(inc.end)}`);
    add("Alerts", Object.entries(inc.alert_types || {}).map(([t, c]) => `${info(t).title} ×${c}`).join(", "));
    add("Rule severity", inc.rule_severity);
    if ((inc.attack_ids || []).length) add("Attack techniques", `${inc.attack_ids.join(", ")} (MITRE ATT&CK for ICS)`);
    add("Incident ID", inc.id, true);
    body.append(kv);
    card.append(body);
    return card;
  }

  // --------------------------------------------------------------- scan
  function setupScan() {
    const s = meta.scan;
    if (!s.enabled) {
      $("scan-disabled").textContent = s.reason || "Scanning is turned off on this console.";
      $("scan-disabled").hidden = false;
      $("scan-area").hidden = true;
      return;
    }
    $("scan-area").hidden = false;
    $("allowed").textContent = s.allowed_scopes;
    if (!$("scope").value) $("scope").value = s.default_scope || "";
    const nets = s.detected_networks || [];
    $("detected-wrap").hidden = nets.length === 0;
    $("detected-chips").replaceChildren(...nets.map((net) => {
      const chip = el("button", { type: "button", class: "chip", title: "Scan this whole network", text: net });
      chip.addEventListener("click", () => { $("scope").value = net; validateForm(); $("ticket").focus(); });
      return chip;
    }));
    ["scope", "ticket"].forEach((id) => $(id).addEventListener("input", validateForm));
    $("authorized").addEventListener("change", validateForm);
    $("scan-btn").addEventListener("click", openConfirm);
    $("confirm-no").addEventListener("click", () => $("confirm-dialog").close());
    $("confirm-yes").addEventListener("click", startScan);
    $("cancel-btn").addEventListener("click", cancelScan);
    setupCapture();
    validateForm();
    if (s.vulndb) {
      $("vulndb").hidden = false;
      $("vulndb-btn").addEventListener("click", updateVulnDb);
      loadVulnDb();
    }
  }

  // ------------------------------------------------- vulnerability data
  let vulnTimer = null;

  function fmtCount(n) { return Number(n || 0).toLocaleString(); }

  async function loadVulnDb() {
    clearTimeout(vulnTimer);
    let st;
    try { st = await api("/api/vulndb"); } catch (_) { return; }
    const job = st.job;
    const running = Boolean(job && job.status === "running");
    $("vulndb-running").hidden = !running;
    $("vulndb-btn").disabled = running;
    $("vulndb-btn").textContent = st.exists ? "Update now" : "Download now";
    if (st.exists && st.generated) {
      $("vulndb-text").textContent = `Updated ${timeAgo(st.generated)}: ${fmtCount(st.cves)} known vulnerabilities, `
        + `${fmtCount(st.kev)} actively exploited (CISA KEV)` + (st.oui ? `, ${fmtCount(st.oui)} device makers.` : ".");
    } else {
      $("vulndb-text").textContent = "Not downloaded yet. Scans use the built-in checks only until you download it.";
    }
    const err = $("vulndb-error");
    err.hidden = !(job && job.status === "failed");
    if (job && job.status === "failed") err.textContent = job.error || "The download failed.";
    if (running) {
      const last = [...(st.log || [])].reverse().find((l) => /NVD query|Downloading/.test(l)) || "";
      const m = /NVD query (\d+)\/(\d+)/.exec(last);
      $("vulndb-progress").textContent = m ? `Downloading vulnerability data: ${m[1]} of ${m[2]} products`
        : last.includes("Known Exploited") ? "Downloading the actively-exploited list"
          : last.includes("OUI") ? "Downloading device maker names" : "Starting download";
      vulnTimer = setTimeout(loadVulnDb, 3000);
    } else if (job && job.status === "done" && loadVulnDb.wasRunning) {
      toast("Vulnerability data updated");
    }
    loadVulnDb.wasRunning = running;
  }

  async function updateVulnDb() {
    $("vulndb-error").hidden = true;
    try {
      await api("/api/vulndb/update", { method: "POST" });
      loadVulnDb.wasRunning = true;
      loadVulnDb();
    } catch (err) {
      $("vulndb-error").textContent = err.message;
      $("vulndb-error").hidden = false;
    }
  }

  // ------------------------------------------------- traffic capture upload
  function setupCapture() {
    ["capture-file", "capture-ticket"].forEach((id) => $(id).addEventListener("input", validateCapture));
    $("capture-file").addEventListener("change", validateCapture);
    $("capture-authorized").addEventListener("change", validateCapture);
    $("capture-form").addEventListener("submit", uploadCapture);
    validateCapture();
  }

  let uploading = false;

  function validateCapture() {
    const file = $("capture-file").files[0];
    const ready = Boolean(file && $("capture-ticket").value.trim() && $("capture-authorized").checked);
    $("capture-btn").disabled = !ready || scanRunning || uploading;
    $("capture-help").textContent = uploading ? "Uploading…"
      : scanRunning ? "A scan or analysis is running. Wait for it to finish."
        : ready ? `Ready: ${file.name} (${(file.size / 1e6).toFixed(1)} MB). Nothing is sent to the network.`
          : "Choose a file, enter the ticket number and tick the box.";
  }

  async function uploadCapture(e) {
    e.preventDefault();
    const err = $("capture-error");
    err.hidden = true;
    const file = $("capture-file").files[0];
    if (!file) return;
    const form = new FormData();
    form.append("file", file);
    form.append("ticket", $("capture-ticket").value.trim());
    form.append("authorized", $("capture-authorized").checked ? "true" : "false");
    uploading = true;
    validateCapture();
    try {
      // Not api(): the browser must set the multipart Content-Type itself.
      const resp = await fetch("/api/capture", { method: "POST", body: form, credentials: "same-origin",
        headers: { Accept: "application/json", "X-CSRF-Token": CSRF } });
      let data = null;
      try { data = await resp.json(); } catch (_) { /* not JSON */ }
      if (!resp.ok) throw new Error((data && data.error) || `Upload failed (${resp.status})`);
      watchScanId = data.id;
      $("capture-file").value = "";
      $("capture-authorized").checked = false;
      toast("Capture uploaded. Analysing…");
      $("scan-status-card").scrollIntoView({ behavior: "smooth", block: "start" });
      pollScan();
    } catch (ex) {
      err.textContent = ex.message;
      err.hidden = false;
    } finally {
      uploading = false;
      validateCapture();
    }
  }

  function validateForm() {
    const ready = Boolean($("scope").value.trim() && $("ticket").value.trim() && $("authorized").checked);
    $("scan-btn").disabled = !ready || scanRunning;
    $("schedule-btn").disabled = !ready;
    $("btn-help").textContent = scanRunning
      ? "A scan is already running. Wait for it to finish or stop it."
      : ready
        ? "Ready. You will be asked to confirm before anything starts."
        : "Fill in steps 1 and 2 and tick the confirmation box to enable the button.";
  }

  const profileValue = () => {
    const picked = document.querySelector('input[name="profile"]:checked');
    return picked ? picked.value : "all";
  };

  const targetValue = () => ($("target") && $("target").value) || "all";

  // "What to look for": filled from the server's list of custom searches.
  function setupTargets() {
    const sel = $("target");
    const opts = (meta && meta.scan && meta.scan.targets) || [];
    if (!sel || !opts.length) return;
    sel.replaceChildren(...opts.map((o) => el("option", { value: o.value, text: o.label })));
    const help = () => {
      const o = opts.find((x) => x.value === sel.value);
      $("target-help").textContent = o ? o.help
        + (o.value === "all" ? "" : " Every address is still checked, but only matching devices are reported.") : "";
    };
    sel.addEventListener("change", help);
    help();
  }

  const PROFILE_TEXT = {
    all: "All ports: every device, every TCP port (1 to 65535)",
    thorough: "Thorough: every device, about 130 services each (takes longer)",
    standard: "Standard: every device, about 50 common services each",
  };

  // IPv4 "a.b.c.d" or "a.b.c.d/n" -> {net, mask}; null for anything else (ranges, IPv6).
  function parseCidr(text) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(text.trim());
    if (!m) return null;
    const ip = ((Number(m[1]) << 24) >>> 0) + (Number(m[2]) << 16) + (Number(m[3]) << 8) + Number(m[4]);
    const bits = m[5] === undefined ? 32 : Number(m[5]);
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return { net: (ip & mask) >>> 0, mask };
  }

  function overlaps(a, b) {
    const mask = (a.mask & b.mask) >>> 0;
    return ((a.net & mask) >>> 0) === ((b.net & mask) >>> 0);
  }

  // Scope parts that are not on any network this machine is connected to.
  function offNetworkParts(scopeText) {
    const nets = ((meta && meta.scan.detected_networks) || []).map(parseCidr).filter(Boolean);
    if (!nets.length) return [];
    return scopeText.split(/[\s,]+/).filter(Boolean).filter((part) => {
      const p = parseCidr(part);
      return p && !nets.some((n) => overlaps(p, n));
    });
  }

  function openConfirm() {
    $("form-error").hidden = true;
    const scopeText = $("scope").value.trim();
    $("confirm-scope").textContent = scopeText;
    const lines = [
      `Approval / ticket: ${$("ticket").value.trim()}`,
      targetValue() === "all" ? "Looks for: every device"
        : `Looks for: ${$("target").selectedOptions[0].textContent} only (other devices are not reported)`,
      PROFILE_TEXT[profileValue()] || PROFILE_TEXT.standard,
      $("gentle").checked ? "Gentle mode: few connections to each device at a time" : "Normal speed (gentle mode is off)",
      $("probe").checked ? "Reads device make, model and firmware (read-only)" : "Only checks which services are open",
      "Nothing on any device will be changed",
    ];
    const off = offNetworkParts(scopeText);
    const items = lines.map((t) => el("li", { text: t }));
    if (blockedNow) {
      items.unshift(el("li", { class: "form-error", text: `Warning: this is a production-critical window (${windowText(blockedNow)}). `
        + "Scheduled scans are held off now. Only continue if operations agreed to this scan." }));
    }
    if (off.length) {
      const nets = (meta.scan.detected_networks || []).join(", ");
      items.unshift(el("li", { class: "form-error", text:
        `Warning: ${off.join(", ")} is not a network this computer is on (it is on ${nets}). `
        + "Devices there are only found if a router connects the two networks." }));
    }
    $("confirm-list").replaceChildren(...items);
    $("confirm-dialog").showModal();
    $("confirm-no").focus();
  }

  async function startScan() {
    $("confirm-dialog").close();
    $("scan-btn").disabled = true;
    try {
      const started = await api("/api/scan", {
        method: "POST",
        body: JSON.stringify({
          scope: $("scope").value,
          ticket: $("ticket").value,
          authorized: $("authorized").checked,
          gentle: $("gentle").checked,
          modbus_probe: $("probe").checked,
          profile: profileValue(),
          target: targetValue(),
        }),
      });
      $("authorized").checked = false; // every scan needs a fresh confirmation
      watchScanId = started.id;
      liveSeen.clear();
      $("results-card").hidden = true;
      toast("Scan started");
      pollScan();
    } catch (err) {
      $("form-error").textContent = err.message;
      $("form-error").hidden = false;
      validateForm();
    }
  }

  async function cancelScan() {
    if (!window.confirm("Stop the running scan?")) return;
    try {
      await api("/api/scan/cancel", { method: "POST" });
      toast("Stopping scan");
    } catch (err) {
      toast(err.message);
    }
  }

  // Reads the scanner's "Progress: done/total" lines.
  function progressOf(log) {
    for (let i = (log || []).length - 1; i >= 0; i--) {
      const m = /Progress: (\d+)\/(\d+)/.exec(log[i]);
      if (m) return { done: Number(m[1]), total: Number(m[2]) };
    }
    return null;
  }

  function stageText(log, progress) {
    const text = (log || []).join("\n");
    if (text.includes("Found ") && text.includes("in the capture")) return "Checking what the traffic shows";
    if (text.includes("Stage: Reading traffic capture")) {
      return progress && progress.total
        ? `Reading traffic capture: ${Math.round((100 * progress.done) / progress.total)}%` : "Reading traffic capture";
    }
    if (text.includes("Discovery complete")) return "Checking for vulnerabilities";
    let stage = "";
    for (let i = (log || []).length - 1; i >= 0; i--) {
      if (log[i].includes("Stage: ")) { stage = log[i]; break; }
    }
    if (stage.includes("Looking up device names")) return "Looking up device names";
    if (stage.includes("Identifying services")) {
      return progress ? `Identifying services: ${progress.done} of ${progress.total} open ports` : "Identifying services";
    }
    if (stage.includes("Checking ports") || stage.includes("Checking services")) {
      return progress ? `Checking ports: ${fmtCount(progress.done)} of ${fmtCount(progress.total)}` : "Checking ports";
    }
    if (stage.includes("Finding devices")) {
      return progress ? `Finding devices: ${fmtCount(progress.done)} of ${fmtCount(progress.total)} checks` : "Finding devices";
    }
    return "Starting";
  }

  async function pollScan() {
    clearTimeout(scanTimer);
    let st;
    try {
      st = await api("/api/scan/status");
    } catch (_) {
      scanTimer = setTimeout(pollScan, 3000);
      return;
    }
    scanRunning = st.status === "running";
    renderRunning(st);
    validateForm();
    validateCapture();
    if (scanRunning) {
      if (!watchScanId) watchScanId = st.id; // page reloaded mid-scan
      scanTimer = setTimeout(pollScan, 1500);
      return;
    }
    if (watchScanId && st.id === watchScanId) {
      watchScanId = null;
      const what = st.kind === "capture" ? "Capture analysis" : "Scan";
      toast(st.status === "done" ? `${what} finished` : `${what} ${statusText(st.status).toLowerCase()}`);
      notify(`${what} ${st.status === "done" ? "finished" : statusText(st.status).toLowerCase()}`,
        `${st.scope}${st.summary ? `: ${st.summary.findings} findings` : ""}`);
      await showResults(st.id);
    }
    loadHistory();
    loadWatch();
  }

  function renderRunning(st) {
    const running = st.status === "running";
    $("scan-idle").hidden = running;
    $("scan-running").hidden = !running;
    if (!running) return;
    const progress = progressOf(st.log);
    $("run-title").textContent = `${stageText(st.log, progress)}…`;
    const bar = $("progress");
    if (progress && progress.total) {
      bar.classList.add("determinate");
      bar.firstElementChild.style.width = `${Math.round((100 * progress.done) / progress.total)}%`;
    } else {
      bar.classList.remove("determinate");
      bar.firstElementChild.style.width = "";
    }
    const secs = Math.max(0, Math.round((Date.now() - Date.parse(st.started)) / 1000));
    $("run-sub").textContent = `Running for ${fmtDuration(secs)}`;
    const kv = $("run-kv");
    kv.replaceChildren();
    const log = st.log || [];
    const found = log.map((l) => /Found (\d+) live device/.exec(l)).filter(Boolean).pop();
    const openSoFar = log.filter((l) => /: port \d+ open \(/.test(l)).length;
    const rows = [];
    if (st.kind === "capture") {
      rows.push(["Capture", `${st.capture_file} (${(Number(st.capture_bytes || 0) / 1e6).toFixed(1)} MB)`]);
      if (found) rows.push(["Devices found", found[1]]);
      rows.push(["Ticket", st.ticket], ["Started by", st.operator], ["Mode", "Passive: nothing is sent to the network"]);
    } else {
      rows.push(["Addresses", `${st.scope} (${fmtCount(st.addresses)} total)`]);
      if (found) rows.push(["Devices found", found[1]]);
      if (found) rows.push(["Open ports so far", String(openSoFar)]);
      if (st.target && st.target !== "all") rows.push(["Looking for", st.target_label || st.target]);
      rows.push(["Ticket", st.ticket], ["Started by", st.operator],
        ["Mode", `${st.gentle ? "Gentle" : "Normal"}, ${st.profile === "all" ? "all ports" : st.profile || "standard"}`]);
    }
    renderLive(st);
    for (const [k, v] of rows) {
      kv.append(el("dt", { text: k }), el("dd", { text: String(v) }));
    }
    const out = $("run-log");
    const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 24;
    out.textContent = log.join("\n");
    if (atBottom) out.scrollTop = out.scrollHeight;
  }

  // Live table of what the running scan has found (scanner/live.py snapshot).
  const liveSeen = new Set();
  function renderLive(st) {
    const live = st.live;
    const devices = (live && live.devices) || [];
    $("live-wrap").hidden = st.kind === "capture" || !devices.length;
    if ($("live-wrap").hidden) return;
    const custom = st.target && st.target !== "all";
    const label = (st.target_label || "").toLowerCase();
    const matched = devices.filter((d) => d.match).length;
    const done = devices.filter((d) => d.state === "done").length;
    $("live-caption").textContent = custom
      ? `${devices.length} device${devices.length === 1 ? "" : "s"} on the network, ${done} fully checked. `
        + `${matched} match${matched === 1 ? "es" : ""} "${label}" so far (highlighted). Updates every few seconds.`
      : `${devices.length} device${devices.length === 1 ? "" : "s"} found, ${done} fully checked. Updates every few seconds.`;
    // Matches first in a custom search, then by address (the snapshot is in address order).
    const order = custom ? [...devices.filter((d) => d.match), ...devices.filter((d) => !d.match)] : devices;
    const rows = order.map((d) => {
      const isNew = !liveSeen.has(d.ip);
      liveSeen.add(d.ip);
      const ports = d.ports.length ? d.ports.map((p) => (p.service ? `${p.port} (${p.service})` : String(p.port))).join(", ")
        : d.state === "done" ? "none" : "checking…";
      let kind = d.type || (d.state === "done" ? "Unknown" : "checking…");
      if (custom && d.state === "done") kind = d.match ? `✓ ${d.match}` : `${kind} (not a match)`;
      const cls = [isNew ? "live-new" : "", custom && d.match ? "live-match" : "",
        custom && d.state === "done" && !d.match ? "live-miss" : ""].filter(Boolean).join(" ");
      return el("tr", { class: cls },
        el("td", { class: "mono", text: d.ip }),
        el("td", { class: "wrap", text: [d.name, d.vendor].filter(Boolean).join("  ·  ") || "—" }),
        el("td", { class: "wrap", text: ports }),
        el("td", { class: "wrap", text: kind }));
    });
    $("live-body").replaceChildren(...rows);
  }

  async function showResults(id, scroll = true) {
    let res;
    try {
      res = await api(`/api/scan/${encodeURIComponent(id)}`);
    } catch (err) {
      toast(err.message);
      return;
    }
    const s = res.scan;
    const findings = res.findings || [];
    $("results-card").hidden = false;
    const what = s.kind === "capture" ? "Capture" : "Scan";
    $("results-title").textContent = s.status === "done" ? `${what} results` : `${what} ${statusText(s.status).toLowerCase()}`;
    $("results-sub").textContent = `${localTime(s.started)}  ·  ${s.scope}  ·  ticket ${s.ticket}  ·  by ${s.operator}`;
    const link = $("report-link");
    link.href = `/api/scan/${encodeURIComponent(id)}/report`;
    link.hidden = s.status !== "done";

    // Older scans have no device summaries: build minimal ones from the findings.
    const devices = res.devices || [...new Set(findings.map((f) => f.host))].map((ip) => ({ ip, services: [] }));
    const problems = findings.filter((f) => f.severity !== "INFO");
    const counts = {};
    for (const f of problems) counts[f.severity] = (counts[f.severity] || 0) + 1;
    const cards = [["Devices found", devices.length, ""]]
      .concat(["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sv) => [`${titleCase(sv)} problems`, counts[sv] || 0, sv]));
    $("result-cards").replaceChildren(...cards.map(([label, n, sv]) =>
      el("div", { class: `stat${sv ? ` sev-${sv}` : ""}` },
        el("span", { class: "stat-label", text: label }),
        el("span", { class: "stat-num", text: String(n) }))));

    const box = $("findings");
    box.replaceChildren();
    if (s.status === "failed" && s.error) box.append(el("p", { class: "form-error", text: s.error }));
    const withProblems = devices.filter((d) => problems.some((f) => f.host === d.ip)).length;
    const custom = s.target && s.target !== "all";
    $("devices-caption").textContent = devices.length
      ? `${custom ? `Custom search (${s.target_label || s.target}): ` : ""}`
        + `${devices.length} ${custom ? "matching " : ""}device${devices.length === 1 ? "" : "s"} found, ${withProblems} with problems. `
        + "Most serious first; click a device to see its software and what to fix."
      : "";
    if (!devices.length && s.kind === "capture") {
      box.append(el("p", { class: "muted", text: s.status === "done"
        ? "No devices on private networks sent traffic in this capture. Check that the capture came from the control network's mirror port."
        : "No results were recorded." }));
    } else if (!devices.length) {
      const off = offNetworkParts(s.scope || "");
      box.append(el("p", { class: "muted", text: s.status !== "done"
        ? "No results were recorded."
        : off.length
          ? `No devices responded. ${off.join(", ")} is not a network this computer is on `
            + `(it is on ${(meta.scan.detected_networks || []).join(", ")}): scan that network instead.`
          : custom
            ? `No device on the network looks like ${(s.target_label || s.target).toLowerCase()}. `
              + "If you expected some, run \"Every device\" to see everything that answered."
            : "No devices responded inside the scanned addresses." }));
    } else {
      box.append(deviceTable(devices));
      await loadFixes();
      const active = s.kind !== "capture" && s.status === "done";  // a capture cannot verify fixes or be re-scanned
      devices.forEach((d, i) => box.append(deviceCard(d, findings.filter((f) => f.host === d.ip), i, active ? s.id : null)));
    }
    if (scroll) $("results-card").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  const FOUND_BY = {
    ping: "answered ping", tcp: "answered a connection", arp: "answered on the local network (ARP)",
    self: "is this scanner", capture: "was active in the traffic capture",
  };
  const NAME_SOURCE = {
    inventory: "asset inventory", dns: "network DNS", netbios: "Windows network name", mdns: "Bonjour / mDNS",
    modbus: "controller identity", "web page": "its web page title", role: "its role on the network",
  };

  const deviceTitle = (d) => d.display_name || d.name || d.hostname || d.ip;
  const openPortsOf = (d) => d.open_ports || (d.services || []).map((s) => s.port);

  // One-glance list of every device: name, address, maker and open ports.
  function deviceTable(devices) {
    const head = el("tr", {}, ...["Device name", "IP address", "MAC / maker", "Open ports"].map((t) => el("th", { text: t })));
    const rows = devices.map((d) => {
      const ports = openPortsOf(d);
      const svc = new Map((d.services || []).map((s) => [s.port, s]));
      const portText = ports.length
        ? ports.map((p) => { const s = svc.get(p); return s && s.service ? `${p} (${s.service})` : String(p); }).join(", ")
        : "none";
      return el("tr", {},
        el("td", { class: "wrap", text: deviceTitle(d) === d.ip ? "(no name found)" : deviceTitle(d) }),
        el("td", { class: "mono", text: d.ip }),
        el("td", { class: "wrap", text: [d.mac, d.vendor].filter(Boolean).join("  ·  ") }),
        el("td", { class: "wrap", text: portText }));
    });
    return el("div", { class: "table-wrap device-table" },
      el("table", { class: "history" }, el("thead", {}, head), el("tbody", {}, ...rows)));
  }

  function deviceCard(d, deviceFindings, index, scanId) {
    const problems = deviceFindings.filter((f) => f.severity !== "INFO")
      .sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
    const worst = problems.length ? sevNorm(problems[0].severity) : null;
    const card = el("details", { class: `device alert sev-${worst || "OK"}` });
    if (worst === "CRITICAL" || (index === 0 && worst)) card.open = true;

    const title = deviceTitle(d);
    const sub = [title !== d.ip ? d.ip : null, d.type, d.vendor].filter(Boolean).join("  ·  ");
    card.append(el("summary", {},
      worst ? el("span", { class: `sev sev-${worst}`, text: titleCase(worst) })
        : el("span", { class: "sev sev-OK", text: "No issues" }),
      el("span", { class: "alert-title", text: title }),
      el("span", { class: "alert-time", text: problems.length
        ? `${problems.length} problem${problems.length === 1 ? "" : "s"}` : "" }),
      el("span", { class: "alert-sub", text: sub || "Device" })));

    const body = el("div", { class: "alert-body" });
    const kv = el("dl", { class: "kv" });
    const add = (label, value, mono) => {
      if (value === undefined || value === null || value === "") return;
      kv.append(el("dt", { text: label }), el("dd", { class: mono ? "mono" : "", text: String(value) }));
    };
    add("IP address", d.ip, true);
    if (d.display_name && d.name_source) add("Name", `${d.display_name} (from ${NAME_SOURCE[d.name_source] || d.name_source})`);
    add("Name in inventory", d.name);
    add("DNS name", d.hostname);
    add("Windows name", d.netbios_name);
    add("Bonjour name", d.mdns_name);
    const ports = openPortsOf(d);
    add("Open ports", ports.length ? `${ports.length}: ${ports.join(", ")}` : "none");
    if (d.ports_checked) add("Ports checked", fmtCount(d.ports_checked));
    add("MAC address", d.mac, true);
    add("Network card maker", d.vendor);
    add("Looks like", d.type);
    add("Matched the search because", d.match_reason);
    if (d.found_by && d.found_by.length) add("Found because it", d.found_by.map((r) => FOUND_BY[r] || r).join(", "));
    if (d.firewalled && !(d.services || []).length) add("Note", "No port answered: the device is firewalled or only allows other services.");
    const identity = d.ics_identity || {};
    if (Object.keys(identity).length) add("Controller identity", Object.entries(identity).map(([k, v]) => `${k}: ${v}`).join(", "));
    body.append(kv);
    const actions = el("div", { class: "rescan-row" }, explainButton(d));
    if (scanId && can("engineer")) {
      const again = el("button", { type: "button", class: "secondary small rescan-btn", text: "Re-scan this device" });
      again.addEventListener("click", () => rescanDevice(scanId, d));
      actions.append(again, el("span", { class: "field-help", text: " Re-scan checks just this device now, with this scan's ticket and settings (e.g. after a fix)." }));
    }
    body.append(actions);

    if ((d.services || []).length) {
      body.append(el("h4", { class: "occ-title", text: `Open ports and software (${d.services.length})` }));
      body.append(el("div", { class: "services" }, ...d.services.map((svc) =>
        el("span", { class: "svc", title: [svc.tls ? `Encryption: ${svc.tls}` : "", svc.title ? `Page: ${svc.title}` : "",
          svc.banner || ""].filter(Boolean).join("\n") },
          el("span", { class: "svc-port", text: String(svc.port) }),
          document.createTextNode(` ${svc.product ? `${svc.product}${svc.version ? ` ${svc.version}` : ""}` : (svc.service || "")}`)))));
    }

    // Configuration/exposure problems in full; known vulnerabilities (CVEs) can
    // run into the dozens, so show the most serious few and fold the rest.
    const isVuln = (f) => f.category === "version";
    const others = problems.filter((f) => !isVuln(f));
    const vulns = problems.filter(isVuln).sort((a, b) =>
      (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
      || Number(Boolean(b.evidence && b.evidence.kev)) - Number(Boolean(a.evidence && a.evidence.kev)));
    if (!problems.length) {
      body.append(el("h4", { class: "occ-title", text: "Problems" }));
      body.append(el("p", { class: "muted", text: "No problems found on this device." }));
    }
    if (others.length) {
      body.append(el("h4", { class: "occ-title", text: "Problems to fix (most serious first)" }));
      others.forEach((f) => body.append(findingCard(f, scanId)));
    }
    if (vulns.length) {
      const kevCount = vulns.filter((f) => f.evidence && f.evidence.kev).length;
      body.append(el("h4", { class: "occ-title", text:
        `Known vulnerabilities in its software: ${vulns.length}`
        + (kevCount ? ` (${kevCount} actively exploited)` : "") }));
      const SHOW = 5;
      vulns.slice(0, SHOW).forEach((f) => body.append(findingCard(f, scanId)));
      if (vulns.length > SHOW) {
        const more = el("details", { class: "more-vulns" },
          el("summary", { text: `Show ${vulns.length - SHOW} more known vulnerabilities` }));
        vulns.slice(SHOW).forEach((f) => more.append(findingCard(f, scanId)));
        body.append(more);
      }
    }
    card.append(body);
    return card;
  }

  // "Explain this device": ask the AI about one device (its IP in the question pulls in its full details).
  function explainButton(d) {
    const b = el("button", { type: "button", class: "secondary small", text: "Explain with AI" });
    b.addEventListener("click", (e) => {
      e.preventDefault();
      const name = d.display_name || d.name;
      showTab("ask");
      $("ask-input").value = `Explain device ${d.ip}${name && name !== d.ip ? ` (${name})` : ""}: what is it, `
        + "what are its main risks, and what should we do first?";
      askQuestion();
    });
    return b;
  }

  async function rescanDevice(scanId, d) {
    if (scanRunning) { toast("A scan is already running. Wait for it to finish."); return; }
    if (!window.confirm(`Re-scan ${d.ip}${d.display_name && d.display_name !== d.ip ? ` (${d.display_name})` : ""} now?\n\n`
      + "Only this device is contacted, read-only, with the same ticket and settings as this scan.")) return;
    try {
      const started = await api(`/api/scan/${encodeURIComponent(scanId)}/rescan`, { method: "POST", body: JSON.stringify({ ip: d.ip }) });
      watchScanId = started.id;
      liveSeen.clear();
      toast(`Re-scanning ${d.ip}`);
      $("scan-status-card").scrollIntoView({ behavior: "smooth", block: "start" });
      pollScan();
    } catch (ex) {
      toast(ex.message);
    }
  }

  // ------------------------------------------------------------ fix tracking
  let fixes = new Map(); // "host|port|title" -> {state, status, note, author, checked_by, ...}
  const fixKey = (f) => `${f.host}|${f.port ?? null}|${f.title}`.replace("|undefined|", "|null|");
  const FIX_STATE = {
    pending: ["fix-pending", "Marked fixed: the next scan will check it"],
    verified: ["fix-ok", "Fix verified by a later scan"],
    not_fixed: ["fix-bad", "Marked fixed, but a later scan still found it"],
    accepted: ["fix-accepted", "Accepted risk"],
  };

  async function loadFixes() {
    try {
      const data = await api("/api/fixes");
      fixes = new Map((data.fixes || []).map((e) => [e.key.replace("|None|", "|null|"), e]));
      return data;
    } catch (_) {
      return null;
    }
  }

  function fixBlock(f, scanId) {
    const box = el("div", { class: "fix-track" });
    const draw = () => {
      box.replaceChildren();
      const mark = fixes.get(fixKey(f));
      if (mark) {
        const [cls, label] = FIX_STATE[mark.state] || ["fix-pending", mark.state];
        const by = `${mark.author || "someone"}, ${localTime(mark.created)}`;
        box.append(el("span", { class: `fix-badge ${cls}`, text: label }),
          el("span", { class: "field-help", text: ` ${mark.note ? `"${mark.note}" ` : ""}(${by})` }));
        const reopen = el("button", { type: "button", class: "linkish", text: "Undo" });
        reopen.addEventListener("click", () => send("open", ""));
        box.append(reopen);
        return;
      }
      const note = el("input", { class: "fix-note", maxlength: "500", placeholder: "What was done, or why the risk is accepted" });
      const fixed = el("button", { type: "button", class: "secondary small", text: "Mark fixed" });
      const accept = el("button", { type: "button", class: "secondary small", text: "Accept risk" });
      const err = el("span", { class: "form-error", hidden: true });
      fixed.addEventListener("click", () => send("fixed", note.value, err));
      accept.addEventListener("click", () => send("accepted", note.value, err));
      box.append(note, fixed, accept, err);
    };
    async function send(status, note, err) {
      try {
        await api("/api/fixes", { method: "POST", body: JSON.stringify({
          host: f.host, port: f.port ?? null, title: f.title, severity: f.severity, status, note, scan_id: scanId }) });
        await loadFixes();
        draw();
        loadWatch();
        toast(status === "fixed" ? "Marked fixed. The next scan will check it."
          : status === "accepted" ? "Risk accepted. The AI will stop pushing this one." : "Mark removed");
      } catch (ex) {
        if (err) { err.textContent = ex.message; err.hidden = false; } else toast(ex.message);
      }
    }
    draw();
    return box;
  }

  function findingCard(f, scanId) {
    const sev = sevNorm(f.severity);
    const card = el("div", { class: "finding" },
      el("div", { class: "finding-top" },
        el("span", { class: `sev sev-${sev}`, text: titleCase(sev) }),
        el("span", { class: "finding-title", text: f.title }),
        el("span", { class: "finding-host mono", text: f.port ? `port ${f.port}` : "" })),
      el("p", { text: f.detail }));
    if (f.recommendation) {
      const fix = el("p", { class: "fix" });
      fix.append(el("strong", { text: "How to fix: " }), document.createTextNode(f.recommendation));
      card.append(fix);
    }
    if (scanId && f.host && f.severity !== "INFO" && fixesEnabled && can("engineer")) card.append(fixBlock(f, scanId));
    return card;
  }

  // ------------------------------------------------------------ roles / users
  const ROLE_RANK = { viewer: 0, engineer: 1, admin: 2 };
  const can = (role) => ROLE_RANK[(meta && meta.role) || "viewer"] >= ROLE_RANK[role];

  // Hide what this role cannot use (the server refuses it anyway).
  function applyRole() {
    const engineer = can("engineer"), admin = can("admin");
    document.body.classList.toggle("role-viewer", !engineer);
    document.body.classList.toggle("role-not-admin", !admin);
    if (!engineer) {
      for (const id of ["scan-form", "capture-form"]) $(id).hidden = true;
      const note = $("scan-disabled");
      note.textContent = "Your account is a viewer: you can see results, reports and the AI, but scans and changes need an engineer.";
      note.hidden = false;
    }
    $("users-card").hidden = !admin;
    if (admin) loadUsers();
  }

  async function loadUsers() {
    let data;
    try { data = await api("/api/users"); } catch (_) { return; }
    $("users-body").replaceChildren(...data.users.map((u) => {
      const del = u.built_in ? el("span", { class: "field-help", text: "built-in" })
        : el("button", { type: "button", class: "linkish", text: "Delete" });
      if (!u.built_in) {
        del.addEventListener("click", async () => {
          if (!window.confirm(`Delete user ${u.name}?`)) return;
          try { await api(`/api/users/${encodeURIComponent(u.name)}/delete`, { method: "POST" }); loadUsers(); } catch (ex) { toast(ex.message); }
        });
      }
      return el("tr", {}, el("td", { text: u.name }), el("td", { text: u.role }), el("td", {}, del));
    }));
    $("user-form").hidden = !data.file;
  }

  async function saveUser(e) {
    e.preventDefault();
    $("user-error").hidden = true;
    try {
      await api("/api/users", { method: "POST", body: JSON.stringify({
        name: $("user-name").value, role: $("user-role").value, password: $("user-pass").value }) });
      $("user-pass").value = "";
      toast("User saved");
      loadUsers();
    } catch (ex) {
      $("user-error").textContent = ex.message;
      $("user-error").hidden = false;
    }
  }

  // ------------------------------------------------------------ audit log
  async function verifyAudit() {
    const box = $("audit-result");
    box.replaceChildren(el("p", { class: "muted", text: "Checking…" }));
    let v;
    try {
      v = await api("/api/audit/verify");
    } catch (ex) {
      box.replaceChildren(el("p", { class: "form-error", text: ex.message }));
      return;
    }
    if (!v.enabled || v.missing) {
      box.replaceChildren(el("p", { class: "muted", text: "No audit log yet: it starts with the first scan." }));
      return;
    }
    const head = v.ok
      ? el("p", {}, el("span", { class: "fix-badge fix-ok", text: "Chain intact" }),
        document.createTextNode(` ${v.chained} chained entr${v.chained === 1 ? "y" : "ies"}`
          + (v.unchained ? `, plus ${v.unchained} older entr${v.unchained === 1 ? "y" : "ies"} from before chaining` : "") + "."))
      : el("p", {}, el("span", { class: "fix-badge fix-bad", text: "Chain broken" }),
        document.createTextNode(` ${v.problems.length} problem(s): the log was changed after it was written.`));
    const items = [head];
    if (v.last_hash) {
      items.push(el("p", { class: "field-help" }, document.createTextNode(`Latest hash (${localTime(v.last_time)}): `),
        el("code", { class: "mono", text: v.last_hash })));
    }
    if (!v.ok) items.push(el("ul", {}, ...v.problems.map((p) => el("li", { text: `Line ${p.line}: ${p.problem}` }))));
    box.replaceChildren(...items);
  }

  // ------------------------------------------------------------ presets
  // Built-in presets fill in what to look for / how thorough / options; your own are kept in this browser.
  const BUILTIN_PRESETS = [
    { name: "PLC audit", target: "controllers", profile: "standard", gentle: true, probe: true },
    { name: "Wi-Fi access point check", target: "access_points", profile: "standard", gentle: true, probe: false },
    { name: "Server sweep", target: "servers", profile: "thorough", gentle: true, probe: false },
    { name: "Network gear", target: "network", profile: "standard", gentle: true, probe: false },
    { name: "Full inventory", target: "all", profile: "standard", gentle: true, probe: true },
    { name: "Deep audit (all ports)", target: "all", profile: "all", gentle: true, probe: true },
  ];
  const PRESET_KEY = "ics-scan-presets";

  function ownPresets() {
    try { return JSON.parse(localStorage.getItem(PRESET_KEY) || "[]").filter((p) => p && p.name); } catch (_) { return []; }
  }

  function applyPreset(p) {
    if (p.scope) $("scope").value = p.scope;
    if (p.target && [...$("target").options].some((o) => o.value === p.target)) $("target").value = p.target;
    $("target").dispatchEvent(new Event("change"));
    const radio = document.querySelector(`input[name="profile"][value="${p.profile}"]`);
    if (radio) radio.checked = true;
    $("gentle").checked = p.gentle !== false;
    $("probe").checked = p.probe !== false;
    validateForm();
    toast(`Preset "${p.name}" applied. Check the addresses and ticket, then scan.`);
  }

  function renderPresets() {
    const own = ownPresets();
    const buttons = [...BUILTIN_PRESETS.map((p) => [p, false]), ...own.map((p) => [p, true])].map(([p, mine]) => {
      const b = el("button", { type: "button", class: `chip${mine ? " mine" : ""}`, text: p.name,
        title: mine ? "Your preset (right-click to delete)" : "Built-in preset" });
      b.addEventListener("click", () => applyPreset(p));
      if (mine) {
        b.addEventListener("contextmenu", (e) => {
          e.preventDefault();
          if (!window.confirm(`Delete your preset "${p.name}"?`)) return;
          localStorage.setItem(PRESET_KEY, JSON.stringify(ownPresets().filter((x) => x.name !== p.name)));
          renderPresets();
        });
      }
      return b;
    });
    $("preset-buttons").replaceChildren(...buttons);
  }

  function savePreset() {
    const name = (window.prompt("Name for this preset (e.g. Line 3 controllers):") || "").trim().slice(0, 40);
    if (!name) return;
    const p = { name, scope: $("scope").value.trim(), target: targetValue(), profile: profileValue(),
      gentle: $("gentle").checked, probe: $("probe").checked };
    const list = ownPresets().filter((x) => x.name !== name).concat([p]).slice(-12);
    try { localStorage.setItem(PRESET_KEY, JSON.stringify(list)); } catch (_) { toast("Could not save in this browser."); return; }
    renderPresets();
    toast(`Preset "${name}" saved in this browser.`);
  }

  // ------------------------------------------------------ desktop notifications
  const canNotify = () => "Notification" in window;
  function notify(title, body) {
    if (canNotify() && Notification.permission === "granted" && document.hidden !== false) {
      try { new Notification(title, { body, tag: title }); } catch (_) { /* some browsers need a service worker */ }
    }
  }

  function renderNotifyState() {
    const btn = $("notify-btn");
    if (!canNotify()) { btn.hidden = true; $("notify-state").textContent = "This browser cannot show notifications."; return; }
    const p = Notification.permission;
    btn.hidden = p === "granted";
    $("notify-state").textContent = p === "granted" ? "Desktop notifications are on: scans finishing and scheduled changes."
      : p === "denied" ? "Notifications are blocked for this page in the browser settings." : "";
  }

  async function enableNotify() {
    if (!canNotify()) return;
    try { await Notification.requestPermission(); } catch (_) { /* old callback-style API */ }
    renderNotifyState();
  }

  let lastChangeSeen = null;
  function notifyChanges(changes) {
    const newest = changes[0];
    if (!newest) return;
    if (lastChangeSeen === null) { lastChangeSeen = newest.id; return; } // first load: nothing is new
    const fresh = [];
    for (const c of changes) { if (c.id === lastChangeSeen) break; fresh.push(c); }
    lastChangeSeen = newest.id;
    for (const c of fresh.reverse()) {
      if (c.rogue_devices) notify(`${c.schedule_name}: possible rogue device`, changeSummary(c));
      else if (c.change_count || c.skipped) notify(`${c.schedule_name}: changes found`, changeSummary(c));
    }
  }

  // ------------------------------------------------------------ reports
  let reportTimer = null;
  async function loadReports() {
    let data;
    try {
      data = await api("/api/reports");
    } catch (_) {
      return;
    }
    $("reports-card").hidden = !data.enabled;
    if (!data.enabled) return;
    const job = data.job || {};
    const running = job.state === "running";
    $("report-btn").disabled = running;
    $("report-status").textContent = running
      ? (data.ai ? "Writing… the AI summary can take a minute or two on this laptop." : "Writing…") : "";
    $("report-error").hidden = job.state !== "failed";
    if (job.state === "failed") $("report-error").textContent = job.error;
    clearTimeout(reportTimer);
    if (running) reportTimer = setTimeout(loadReports, 3000);
    loadWeekly();
    $("report-list").replaceChildren(...(data.reports || []).map((rep) => {
      const id = encodeURIComponent(rep.id);
      const by = rep.by === "rules" ? "rule-based summary" : `AI summary (${rep.by})`;
      return el("div", { class: "report-row" },
        el("div", {},
          el("strong", { text: `${rep.days}-day report` }),
          el("span", { class: "muted", text: `  ${localTime(rep.generated)}  ·  ${by}${rep.author ? `  ·  by ${rep.author}` : ""}` })),
        rep.ai_withheld ? el("div", { class: "field-help", text: `AI summary not used: ${rep.ai_withheld}.` }) : null,
        rep.summary ? el("p", { class: "report-summary", text: rep.summary }) : null,
        el("div", { class: "sched-actions" },
          el("a", { class: "button secondary small", href: `/api/reports/${id}.html`, target: "_blank", rel: "noopener", text: "Open (print to PDF)" }),
          el("a", { class: "button secondary small", href: `/api/reports/${id}.md`, download: "", text: "Download Markdown" })));
    }));
    if (!(data.reports || []).length) $("report-list").replaceChildren(el("p", { class: "muted", text: "No reports yet." }));
  }

  async function loadWeekly() {
    let st;
    try { st = await api("/api/reports/settings"); } catch (_) { return; }
    $("weekly-wrap").hidden = !st.enabled;
    if (!st.enabled) return;
    $("weekly-on").checked = Boolean(st.weekly_report);
    $("weekly-day").value = String(st.report_weekday);
    $("weekly-at").value = st.report_at;
    $("weekly-state").textContent = st.last_weekly_report ? `Last automatic report: ${localTime(st.last_weekly_report)}` : "";
  }

  async function saveWeekly() {
    try {
      await api("/api/reports/settings", { method: "POST", body: JSON.stringify({
        enabled: $("weekly-on").checked, weekday: Number($("weekly-day").value), at: $("weekly-at").value }) });
      toast($("weekly-on").checked ? "Weekly report turned on" : "Weekly report turned off");
      loadWeekly();
    } catch (ex) {
      toast(ex.message);
    }
  }

  async function writeReport() {
    $("report-error").hidden = true;
    try {
      await api("/api/reports", { method: "POST", body: JSON.stringify({ days: Number($("report-days").value) }) });
      loadReports();
    } catch (ex) {
      $("report-error").textContent = ex.message;
      $("report-error").hidden = false;
    }
  }

  // ------------------------------------------------------- watch the network
  let fixesEnabled = true;
  const EVERY_TEXT = { hourly: "every hour", daily: "every day", weekly: "every week" };
  const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

  function whenText(sc) {
    if (sc.every === "hourly") return `every hour at :${sc.at.slice(3)}`;
    if (sc.every === "weekly") return `every ${DAYS[sc.weekday] || "week"} at ${sc.at}`;
    return `every day at ${sc.at}`;
  }

  function changeSummary(c) {
    if (c.skipped) return `Skipped the run due ${c.due ? localTime(c.due) : ""}: ${c.reason}.`;
    if (c.first_run) return `First run: recorded ${c.devices} device(s) and ${c.problems} problem(s) as the starting point.`;
    if (!c.change_count) return `No changes (${c.devices} device(s)).`;
    const parts = [
      [(c.new_devices || []).filter((d) => d.rogue), "possible rogue device"],
      [(c.new_devices || []).filter((d) => !d.rogue), "new device"], [c.missing_devices, "missing device"], [c.new_ports, "device with newly open ports"],
      [c.firmware_changes, "firmware change"],
      [c.new_problems, "new problem"], [c.fixed_problems, "problem fixed"], [c.closed_ports, "device with closed ports"],
    ].filter(([list]) => list && list.length).map(([list, label]) => `${list.length} ${label}${list.length === 1 ? "" : "s"}`);
    return `${parts.join(", ")}.`;
  }

  function changeDetails(c) {
    const items = [];
    for (const d of (c.new_devices || []).filter((x) => x.rogue)) {
      items.push(["rogue", `ROGUE? ${d.ip}${d.name ? ` (${d.name})` : ""}: ${d.rogue.join("; ")}`]);
    }
    for (const d of (c.new_devices || []).filter((x) => !x.rogue)) {
      items.push(["bad", `New device ${d.ip}${d.name ? ` (${d.name})` : ""}: ${[d.type, d.vendor].filter(Boolean).join(", ") || "unknown"}`
        + `${d.open_ports && d.open_ports.length ? `, ports ${d.open_ports.join(", ")}` : ""}`]);
    }
    for (const d of c.missing_devices || []) items.push(["warn", `Missing: ${d.ip}${d.name ? ` (${d.name})` : ""} did not answer this time`]);
    for (const f of c.firmware_changes || []) {
      items.push(["warn", `Firmware changed on ${f.ip}${f.model ? ` (${f.model})` : ""}: ${f.from} → ${f.to}. Was this planned maintenance?`]);
    }
    for (const p of c.new_ports || []) items.push(["bad", `${p.ip}: newly open port${p.ports.length === 1 ? "" : "s"} ${p.ports.join(", ")}`]);
    for (const f of c.new_problems || []) items.push(["bad", `New ${titleCase(sevNorm(f.severity))}: ${f.host}${f.port ? `:${f.port}` : ""} ${f.title}`]);
    for (const f of c.fixed_problems || []) items.push(["ok", `Fixed: ${f.host}${f.port ? `:${f.port}` : ""} ${f.title}`]);
    for (const p of c.closed_ports || []) items.push(["ok", `${p.ip}: port${p.ports.length === 1 ? "" : "s"} ${p.ports.join(", ")} now closed`]);
    return items;
  }

  async function loadWatch() {
    if (!meta || !meta.scan.enabled) return;
    let data;
    try {
      data = await api("/api/schedules");
    } catch (_) {
      return;
    }
    $("watch-card").hidden = !data.enabled;
    if (!data.enabled) return;
    loadWindows();
    const list = $("schedule-list");
    list.replaceChildren(...(data.schedules || []).map((sc) => {
      const state = sc.expired ? "Authorization ended" : sc.enabled ? `Next run ${localTime(sc.next_run)}` : "Paused";
      const buttons = el("div", { class: "sched-actions" });
      const btn = (label, action, cls = "secondary small") => {
        const b = el("button", { type: "button", class: cls, text: label });
        b.addEventListener("click", () => scheduleAction(sc, action));
        buttons.append(b);
      };
      if (!sc.expired && can("engineer")) btn("Run now", "run");
      if (!sc.expired && can("admin")) btn(sc.enabled ? "Pause" : "Resume", sc.enabled ? "pause" : "resume");
      if (can("admin")) btn("Delete", "delete", "danger small");
      return el("div", { class: `schedule${sc.enabled && !sc.expired ? "" : " paused"}` },
        el("div", { class: "schedule-head" },
          el("strong", { text: sc.name }),
          el("span", { class: "muted", text: `  ${whenText(sc)}  ·  ${state}` })),
        el("div", { class: "field-help", text:
          `${sc.target_label || "Every device"} on ${sc.scope}  ·  ${sc.profile}${sc.gentle ? ", gentle" : ""}  ·  ticket ${sc.ticket}`
          + `  ·  authorized until ${sc.until}  ·  set up by ${sc.created_by}` }),
        sc.last_error ? el("p", { class: "form-error", text: sc.last_error }) : null,
        buttons);
    }));
    if (!(data.schedules || []).length) list.replaceChildren(el("p", { class: "muted", text: "No schedules yet." }));

    const changes = data.changes || [];
    notifyChanges(changes);
    $("change-list").replaceChildren(...(changes.length ? changes.slice(0, 15).map((c) => {
      const det = el("details", { class: `change${c.rogue_devices ? " has-rogue" : c.change_count ? " has-changes" : ""}` },
        el("summary", {},
          el("span", { class: "alert-time", text: localTime(c.created) }),
          el("strong", { text: ` ${c.schedule_name}: ` }),
          document.createTextNode(changeSummary(c))));
      const items = changeDetails(c);
      if (items.length) det.append(el("ul", { class: "change-items" }, ...items.map(([k, t]) => el("li", { class: `ci-${k}`, text: t }))));
      if (c.scan_id) {
        const view = el("button", { type: "button", class: "secondary small", text: "View this scan" });
        view.addEventListener("click", () => showResults(c.scan_id));
        det.append(view);
      }
      return det;
    }) : [el("p", { class: "muted", text: "No scheduled runs yet." })]));

    const fx = await loadFixes();
    fixesEnabled = Boolean(fx && fx.enabled);
    const sm = (fx && fx.summary) || {};
    $("fix-summary").replaceChildren(...[
      ["fix-ok", `${sm.verified || 0} verified fixed`], ["fix-bad", `${sm.not_fixed || 0} still present after "fixed"`],
      ["fix-pending", `${sm.pending || 0} waiting for the next scan`], ["fix-accepted", `${sm.accepted || 0} accepted risks`],
    ].map(([cls, t]) => el("span", { class: `fix-badge ${cls}`, text: t })));
    const bad = ((fx && fx.fixes) || []).filter((e) => e.state === "not_fixed" || e.state === "pending").slice(0, 10);
    $("fix-list").replaceChildren(...bad.map((e) => el("div", { class: "field-help" },
      el("span", { class: `fix-badge ${FIX_STATE[e.state][0]}`, text: e.state === "not_fixed" ? "Still there" : "Waiting" }),
      document.createTextNode(` ${e.host}${e.port != null ? `:${e.port}` : ""} ${e.title}`
        + (e.state === "not_fixed" ? ` (found again by the scan of ${localTime(e.checked_at)})` : "")))));
  }

  // ------------------------------------------------- production-critical windows
  let windowsState = [];
  let blockedNow = null;
  const DAY_SHORT = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

  function windowText(w) {
    return `${w.label ? `${w.label}: ` : ""}${w.days.map((d) => DAY_SHORT[d]).join(", ")} ${w.from}-${w.to}`;
  }

  function renderWindows() {
    $("windows-sum").textContent = windowsState.length
      ? `  ${windowsState.map(windowText).join("  ·  ")}${blockedNow ? "  (in one now)" : ""}` : "  none set";
    $("windows-list").replaceChildren(...windowsState.map((w, i) => {
      const row = el("div", { class: "window-row" });
      const days = el("span", { class: "window-days" }, ...DAY_SHORT.map((name, d) => {
        const box = el("input", { type: "checkbox" });
        box.checked = w.days.includes(d);
        box.addEventListener("change", () => {
          w.days = box.checked ? [...new Set([...w.days, d])].sort() : w.days.filter((x) => x !== d);
        });
        return el("label", { class: "check inline" }, box, el("span", { text: name }));
      }));
      const from = el("input", { type: "time", value: w.from });
      const to = el("input", { type: "time", value: w.to });
      const label = el("input", { maxlength: "60", placeholder: "Label (optional)", value: w.label || "" });
      from.addEventListener("change", () => { w.from = from.value; });
      to.addEventListener("change", () => { w.to = to.value; });
      label.addEventListener("input", () => { w.label = label.value; });
      const remove = el("button", { type: "button", class: "linkish", text: "Remove" });
      remove.addEventListener("click", () => { windowsState.splice(i, 1); renderWindows(); });
      row.append(days, from, el("span", { text: "to" }), to, label, remove);
      return row;
    }));
  }

  async function loadWindows() {
    try {
      const data = await api("/api/watch/windows");
      if (!data.enabled) return;
      windowsState = data.windows || [];
      blockedNow = data.blocked_now;
      renderWindows();
    } catch (_) { /* scanning off */ }
  }

  async function saveWindows() {
    $("windows-error").hidden = true;
    try {
      const data = await api("/api/watch/windows", { method: "POST", body: JSON.stringify({ windows: windowsState }) });
      windowsState = data.windows;
      toast("Production-critical windows saved");
      loadWindows();
    } catch (ex) {
      $("windows-error").textContent = ex.message;
      $("windows-error").hidden = false;
    }
  }

  async function scheduleAction(sc, action) {
    if (action === "delete" && !window.confirm(`Delete the schedule "${sc.name}"? Past results are kept.`)) return;
    if (action === "run" && !window.confirm(`Run "${sc.name}" now on ${sc.scope}?`)) return;
    try {
      await api(`/api/schedules/${encodeURIComponent(sc.id)}/${action}`, { method: "POST" });
      if (action === "run") { toast("Scheduled scan started"); pollScan(); }
      loadWatch();
    } catch (ex) {
      toast(ex.message);
    }
  }

  function isoDate(d) {
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }

  function openSchedule() {
    const target = $("target").selectedOptions[0];
    $("schedule-what").textContent = `${target ? target.textContent : "Every device"} on ${$("scope").value.trim()}, `
      + `${profileValue()} profile${$("gentle").checked ? ", gentle mode" : ""}.`;
    $("sched-ticket").textContent = $("ticket").value.trim();
    const today = new Date();
    const max = new Date(today.getTime() + 366 * 864e5);
    $("sched-until").min = isoDate(today);
    $("sched-until").max = isoDate(max);
    if (!$("sched-until").value) $("sched-until").value = isoDate(new Date(today.getTime() + 90 * 864e5));
    $("schedule-error").hidden = true;
    syncEvery();
    $("schedule-dialog").showModal();
    $("sched-name").focus();
  }

  function syncEvery() {
    const every = $("sched-every").value;
    $("sched-weekday-wrap").hidden = every !== "weekly";
    $("sched-at-label").textContent = every === "hourly" ? "Minute past each hour (uses the minutes)" : "Time";
  }

  async function saveSchedule() {
    try {
      await api("/api/schedules", { method: "POST", body: JSON.stringify({
        name: $("sched-name").value, every: $("sched-every").value, at: $("sched-at").value,
        weekday: Number($("sched-weekday").value), until: $("sched-until").value,
        scope: $("scope").value, ticket: $("ticket").value, authorized: $("authorized").checked,
        target: targetValue(), profile: profileValue(), gentle: $("gentle").checked, modbus_probe: $("probe").checked,
      }) });
      $("schedule-dialog").close();
      $("authorized").checked = false;
      validateForm();
      toast("Schedule saved");
      loadWatch();
      $("watch-card").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (ex) {
      $("schedule-error").textContent = ex.message;
      $("schedule-error").hidden = false;
    }
  }

  function setupSchedules() {
    $("schedule-btn").addEventListener("click", openSchedule);
    $("schedule-no").addEventListener("click", () => $("schedule-dialog").close());
    $("schedule-yes").addEventListener("click", saveSchedule);
    $("sched-every").addEventListener("change", syncEvery);
    $("window-add").addEventListener("click", () => {
      windowsState.push({ days: [0, 1, 2, 3, 4], from: "06:00", to: "22:00", label: "" });
      renderWindows();
    });
    $("windows-save").addEventListener("click", saveWindows);
  }

  async function loadHistory() {
    let rows;
    try {
      rows = await api("/api/scan/history");
    } catch (_) {
      return null;
    }
    $("history-body").replaceChildren(...rows.map((s) => {
      const sum = s.summary || {};
      const bs = sum.by_severity || {};
      const urgent = (bs.CRITICAL || 0) + (bs.HIGH || 0);
      const result = s.status === "done"
        ? `${sum.findings || 0} findings${urgent ? `, ${urgent} high/critical` : ""}`
        : statusText(s.status);
      const view = el("button", { class: "secondary", type: "button", text: "View" });
      view.addEventListener("click", () => showResults(s.id));
      return el("tr", {},
        el("td", { text: localTime(s.started) }),
        el("td", { class: "wrap mono", text: s.scope }),
        el("td", { text: s.ticket }),
        el("td", { text: s.operator }),
        el("td", { text: result }),
        el("td", {}, s.status === "running" ? null : view));
    }));
    $("history-empty").hidden = rows.length > 0;
    return rows;
  }

  // ------------------------------------------------------------ AI: live status
  let aiStatus = null;
  let lastAnalystState = null;
  const ANALYST_TEXT = {
    idle: "Watching", reviewing: "Reviewing a scan", summarizing: "Summarizing an incident",
    error: "Error", stopped: "Stopped", unknown: "Starting", off: "Off",
  };

  async function loadAiStatus() {
    let st;
    try { st = await api("/api/ai/status"); } catch (_) { return; }
    aiStatus = st;
    const pill = $("pill-ai");
    const analyst = st.analyst || {};
    pill.hidden = !st.model && analyst.state === "off";
    $("tab-ask").hidden = !st.ask_enabled;
    let text = "AI ready", cls = "ok";
    if (!st.ready) { text = "AI offline"; cls = "bad"; }
    else if (st.answering) { text = "AI answering…"; cls = "warn busy"; }
    else if (analyst.state === "reviewing" || analyst.state === "summarizing") { text = `AI ${ANALYST_TEXT[analyst.state].toLowerCase()}…`; cls = "warn busy"; }
    else if (analyst.state === "error") { text = "AI error"; cls = "bad"; }
    pill.textContent = text;
    pill.className = `pill ai-pill ${cls}`;
    pill.title = [st.model ? `Model ${st.model}` : "", st.ready ? "" : st.reason, analyst.detail || ""].filter(Boolean).join(" · ");

    const live = [["Model", st.model || "none"], ["Model status", st.ready ? "Ready" : st.reason],
      ["Analyst", `${ANALYST_TEXT[analyst.state] || analyst.state || "?"}${analyst.detail ? `: ${analyst.detail}` : ""}`],
      ["Last update", analyst.updated ? timeAgo(analyst.updated) : "—"]];
    if (st.answering) live.splice(2, 0, ["Now", "Answering a question"]);
    $("ai-live").replaceChildren(...live.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: String(v) })]));
    const l = st.learning || {};
    $("ai-learning").replaceChildren(...[
      ["Questions answered", l.answers], ["Rated helpful", l.rated_helpful],
      ["Marked wrong (corrected)", l.rated_wrong], ["Site notes", l.notes],
    ].flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: fmtCount(v) })]));
    const warmText = { warming: " Reading your network data so answers start faster…", warm: " Ready: your network data is loaded." };
    $("ask-model").textContent = st.model
      ? `Local model ${st.model} on this computer${st.ready ? "" : ` (${st.reason})`}. Nothing leaves the machine.`
        + (st.ready ? (warmText[st.warm] || "") : "") : "";

    const rerun = $("review-rerun");
    const busyReview = analyst.state === "reviewing";
    rerun.hidden = !st.model && analyst.state === "off";
    rerun.disabled = busyReview;
    $("review-rerun-status").textContent = busyReview ? `Working: ${analyst.detail || "reviewing"}…` : "";
    // A review just finished: show it straight away.
    if (lastAnalystState === "reviewing" && !busyReview && !$("panel-devices").hidden) {
      shownReview = null;
      loadDevices();
    }
    lastAnalystState = analyst.state;
  }

  function warmAi() {
    api("/api/ai/warm", { method: "POST", body: "{}" }).catch(() => {});
  }

  function timingText(t) {
    if (!t || !t.total_s) return "";
    const parts = [`Answered in ${Math.round(t.total_s)} s`];
    if (t.read_tokens) parts.push(`read ${fmtCount(t.read_tokens)} new tokens in ${Math.round(t.read_s)} s`);
    if (t.wrote_tokens) parts.push(`wrote ${fmtCount(t.wrote_tokens)} in ${Math.round(t.write_s)} s`);
    return parts.join(" · ") + (t.stopped === "length" ? ". Kept short: ask a follow-up for more detail." : "");
  }

  async function rerunReview() {
    try {
      await api("/api/ai/review", { method: "POST", body: "{}" });
      $("review-rerun-status").textContent = "Requested: the AI will review again within a few seconds…";
      $("review-rerun").disabled = true;
    } catch (e) { toast(e.message); }
  }

  // ------------------------------------------------------------ AI: ask
  const SUGGESTIONS = [
    "What should I fix first, and how do I do it safely?",
    "Which devices can reach the internet or be reached from it?",
    "Which devices are unknown, and how do I identify them?",
    "Who can send commands to the controllers?",
    "What changed since the last scan?",
  ];
  const chat = [];   // {question, answer} for follow-up questions
  let askLoaded = false;
  let asking = false;

  function setupAsk() {
    $("ask-suggestions").replaceChildren(...SUGGESTIONS.map((q) => {
      const chip = el("button", { type: "button", class: "chip", text: q });
      chip.addEventListener("click", () => { $("ask-input").value = q; askQuestion(); });
      return chip;
    }));
    $("ask-form").addEventListener("submit", (e) => { e.preventDefault(); askQuestion(); });
    $("ask-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); askQuestion(); }
    });
    $("pill-ai").addEventListener("click", () => showTab("ask"));
    $("review-rerun").addEventListener("click", rerunReview);
    loadAiStatus();
    setInterval(loadAiStatus, 3000);
  }

  // Small models write markdown even when asked not to: show it as plain text (never as HTML).
  const plain = (s) => String(s || "").replace(/\*\*|__|`/g, "").replace(/^#{1,6}\s+/gm, "");

  function bubble(who, text) {
    const node = el("div", { class: `msg ${who}` }, el("div", { class: "msg-text", text: who === "ai" ? plain(text) : text }));
    $("ask-log").append(node);
    $("ask-log").scrollTop = $("ask-log").scrollHeight;
    return node;
  }

  function finishAnswer(node, conv) {
    if ((conv.unverified || []).length) {
      node.append(el("p", { class: "unverified",
        text: `Check before acting: ${conv.unverified.join(", ")} ${conv.unverified.length === 1 ? "is" : "are"} not in your scan or capture data.` }));
    }
    if (conv.rating) {
      node.append(el("p", { class: "muted small", text: conv.rating === "helpful" ? "You rated this helpful." : "You marked this wrong." }));
    } else if (conv.id) {
      node.append(feedbackBlock(`ask:${conv.id}`, conv.question, "What should the answer have been? (the AI learns from this)"));
    }
  }

  async function loadAskHistory() {
    if (askLoaded) return;
    let data;
    try { data = await api("/api/ask/history"); } catch (_) { return; }
    askLoaded = true;
    const convs = (data.conversations || []).slice(0, 10).reverse();
    if (!convs.length && !$("ask-log").children.length) {
      bubble("ai", "Hello. Ask me anything about the devices, scans, captures and alerts on this console. I answer only from that data.");
    }
    for (const c of convs) {
      bubble("me", c.question);
      finishAnswer(bubble("ai", c.answer), c);
    }
  }

  async function askQuestion() {
    const input = $("ask-input");
    const question = input.value.trim();
    if (!question || asking) return;
    asking = true;
    $("ask-send").disabled = true;
    input.value = "";
    bubble("me", question);
    const node = bubble("ai", "");
    const textNode = node.firstElementChild;
    node.classList.add("thinking");
    textNode.textContent = "Reading your network data…";
    let answer = "", started = false;
    try {
      const resp = await fetch("/api/ask", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "text/event-stream", "X-CSRF-Token": CSRF },
        body: JSON.stringify({ question, history: chat.slice(-4) }) });
      if (!resp.ok || !resp.body) {
        let data = null;
        try { data = await resp.json(); } catch (_) { /* not JSON */ }
        throw new Error((data && data.error) || `Request failed (${resp.status})`);
      }
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let cut;
        while ((cut = buffer.indexOf("\n\n")) >= 0) {
          const line = buffer.slice(0, cut).trim();
          buffer = buffer.slice(cut + 2);
          if (!line.startsWith("data:")) continue;
          const ev = JSON.parse(line.slice(5));
          if (ev.type === "start") {
            textNode.textContent = ev.learned_from
              ? `Thinking (using ${ev.learned_from} answer(s) you rated before)…` : "Thinking…";
          } else if (ev.type === "chunk") {
            if (!started) { started = true; textNode.textContent = ""; node.classList.remove("thinking"); }
            answer += ev.text;
            textNode.textContent = plain(answer);
            $("ask-log").scrollTop = $("ask-log").scrollHeight;
          } else if (ev.type === "error") {
            throw new Error(ev.message);
          } else if (ev.type === "done") {
            chat.push({ question, answer });
            const took = timingText(ev.timing);
            if (took) node.append(el("p", { class: "muted small", text: took }));
            finishAnswer(node, { id: ev.id, question, unverified: ev.unverified });
          }
        }
      }
    } catch (e) {
      node.classList.remove("thinking");
      node.classList.add("error");
      textNode.textContent = answer ? `${answer}\n\n(${e.message})` : e.message;
    } finally {
      asking = false;
      $("ask-send").disabled = false;
      loadAiStatus();
    }
  }

  // --------------------------------------------------------------- init
  async function init() {
    document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
    document.querySelectorAll("#sev-cards .stat").forEach((b) => b.addEventListener("click", () => {
      sevFilter = b.dataset.sev;
      document.querySelectorAll("#sev-cards .stat").forEach((x) => x.classList.toggle("active", x === b));
      shown = PAGE;
      renderAlerts();
    }));
    $("search").addEventListener("input", (e) => { query = e.target.value.trim().toLowerCase(); shown = PAGE; renderAlerts(); });
    $("type-filter").addEventListener("change", (e) => { typeFilter = e.target.value; shown = PAGE; renderAlerts(); });
    $("live").addEventListener("change", () => { if ($("live").checked) loadAlerts(); });
    $("more").addEventListener("click", () => { shown += PAGE; renderAlerts(); });
    $("device-search").addEventListener("input", (e) => { deviceQuery = e.target.value.trim().toLowerCase(); renderDevices(); });
    $("map-card").addEventListener("toggle", renderMap);
    $("comp-gaps-only").addEventListener("change", renderCompliance);
    $("comp-framework").addEventListener("change", renderCompliance);
    $("note-form").addEventListener("submit", addNote);

    try {
      meta = await api("/api/meta");
    } catch (err) {
      toast(`Cannot reach the console: ${err.message}`);
      return;
    }
    setupScan();
    applyRole();
    $("user-form").addEventListener("submit", saveUser);
    setupTargets();
    setupSchedules();
    $("report-btn").addEventListener("click", writeReport);
    for (const id of ["weekly-on", "weekly-day", "weekly-at"]) $(id).addEventListener("change", saveWeekly);
    $("preset-save").addEventListener("click", savePreset);
    $("audit-verify").addEventListener("click", verifyAudit);
    $("notify-btn").addEventListener("click", enableNotify);
    renderPresets();
    renderNotifyState();
    setupAsk();
    await Promise.all([loadAlerts(), loadIncidents()]);
    scheduleAlerts();

    let tab = location.hash.slice(1);
    if (!tab) {
      try { tab = localStorage.getItem("ics-tab") || "alerts"; } catch (_) { tab = "alerts"; }
    }
    if (tab === "incidents" && $("tab-incidents").hidden) tab = "alerts";
    showTab(TABS.includes(tab) ? tab : "alerts");
    if (meta.scan.enabled) pollScan(); // resume watching a scan started before a reload
  }

  init();
})();
