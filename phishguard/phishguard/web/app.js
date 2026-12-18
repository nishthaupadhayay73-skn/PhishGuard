(() => {
  "use strict";
  // ═══════════════════════════════════════════════════════════════════════
  // PhishGuard Dashboard – app.js
  //
  // Security note: ALL dynamic text is inserted via textContent, never
  // innerHTML, so attacker-controlled strings from emails/URLs cannot inject
  // script (XSS prevention).  The only exception is building structural DOM
  // nodes via createElement, which is also safe.
  // ═══════════════════════════════════════════════════════════════════════

  // ── Tiny helpers ────────────────────────────────────────────────────────
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  /** Create a DOM element with optional class and textContent. */
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  // ── Application state ────────────────────────────────────────────────────
  const state = {
    mode: "url",          // "url" | "email"
    view: "analyze",      // "analyze" | "dashboard"
    samples: [],
    history: [],
    lastSeenId: 0,
    demoRunning: false,
    analyzeRunning: false,
  };

  // ── API layer ────────────────────────────────────────────────────────────
  async function api(path, body) {
    const opts = body === undefined
      ? {}
      : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
    const res = await fetch(path, opts);
    let data = null;
    try { data = await res.json(); } catch (_) { /* non-JSON */ }
    if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status})`);
    return data;
  }

  // ══════════════════════════════════════════════════════════════════════════
  // ERROR DISPLAY
  // ══════════════════════════════════════════════════════════════════════════
  function showError(msg) {
    const banner = $("#error-banner");
    const txt = $("#error-text");
    txt.textContent = msg || "";
    banner.hidden = !msg;
  }

  // ══════════════════════════════════════════════════════════════════════════
  // STATUS / ML BADGE
  // ══════════════════════════════════════════════════════════════════════════
  function setServerStatus(online) {
    const dot = $("#status-dot");
    const txt = $("#status-text");
    dot.className = "status-dot " + (online ? "online" : "offline");
    txt.textContent = online ? "Online" : "Server unreachable";
  }

  async function refreshMlStatus() {
    try {
      const d = await api("/api/ml_status");
      const dot = $("#ml-dot");
      const lbl = $("#ml-label");
      if (d.is_trained) {
        dot.className = "ml-dot ml-active";
        lbl.textContent = "ML Active";
      } else {
        dot.className = "ml-dot ml-heuristic";
        lbl.textContent = d.has_sklearn ? "Heuristic" : "Heuristic (no sklearn)";
      }
    } catch (_) { /* server not up yet */ }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // VIEW SWITCHING (Analyze / Dashboard)
  // ══════════════════════════════════════════════════════════════════════════
  function switchView(view) {
    state.view = view;
    // Update nav buttons
    $$(".nav-tab").forEach(b => {
      const active = b.dataset.view === view;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    // Show/hide views
    $("#view-analyze").hidden = view !== "analyze";
    $("#view-dashboard").hidden = view !== "dashboard";
    if (view === "dashboard") renderDashboard();
  }

  $$(".nav-tab").forEach(b => b.addEventListener("click", () => switchView(b.dataset.view)));

  // ══════════════════════════════════════════════════════════════════════════
  // INPUT TYPE SWITCHING (URL / Email)
  // ══════════════════════════════════════════════════════════════════════════
  function setMode(mode) {
    state.mode = mode;
    $$(".type-btn").forEach(b => {
      const active = b.dataset.mode === mode;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    const inp = $("#main-input");
    const lbl = $("#input-label");
    if (mode === "url") {
      inp.placeholder = "Paste a URL, e.g.  http://paypal.com@192.0.2.45/login";
      inp.rows = 3;
      lbl.textContent = "URL to analyze";
    } else {
      inp.placeholder = "Paste the full email text (headers + body) or just the body";
      inp.rows = 10;
      lbl.textContent = "Email text to analyze";
    }
    fillSamples();
    showError("");
  }

  $$(".type-btn").forEach(b => b.addEventListener("click", () => setMode(b.dataset.mode)));

  // ══════════════════════════════════════════════════════════════════════════
  // SAMPLES DROPDOWN
  // ══════════════════════════════════════════════════════════════════════════
  function fillSamples() {
    const sel = $("#sample-select");
    sel.length = 1; // keep the placeholder option
    state.samples
      .filter(s => s.kind === state.mode)
      .forEach((s, i) => {
        const o = document.createElement("option");
        o.value = String(i);
        const preview = s.kind === "url" ? ": " + s.content.slice(0, 38) : "";
        o.textContent = s.label + preview;
        sel.appendChild(o);
      });
  }

  $("#sample-select").addEventListener("change", e => {
    const list = state.samples.filter(s => s.kind === state.mode);
    if (e.target.value !== "") {
      $("#main-input").value = list[Number(e.target.value)].content;
    }
  });

  // ══════════════════════════════════════════════════════════════════════════
  // RESULT RENDERING
  // ══════════════════════════════════════════════════════════════════════════

  /** Render the analysis result into #result-area. All text via textContent. */
  function renderResult(r) {
    const area = $("#result-area");
    area.replaceChildren();

    // ── Score header ─────────────────────────────────────────────────────
    const header = el("div", "score-header");

    // Circular gauge
    const gaugeWrap = el("div", "score-gauge");
    const circumference = 2 * Math.PI * 30; // r=30 → ~188.5
    const dashArr = (r.score / 100) * circumference;
    const gaugeSvg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    gaugeSvg.setAttribute("viewBox", "0 0 72 72");
    const bgCircle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    bgCircle.setAttribute("cx", "36"); bgCircle.setAttribute("cy", "36"); bgCircle.setAttribute("r", "30");
    bgCircle.setAttribute("class", "gauge-bg");
    const fillCircle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    fillCircle.setAttribute("cx", "36"); fillCircle.setAttribute("cy", "36"); fillCircle.setAttribute("r", "30");
    fillCircle.setAttribute("class", `gauge-fill ${r.level}`);
    fillCircle.setAttribute("stroke-dasharray", `${dashArr} ${circumference}`);
    gaugeSvg.appendChild(bgCircle);
    gaugeSvg.appendChild(fillCircle);
    gaugeWrap.appendChild(gaugeSvg);
    // Numeric overlay
    const numDiv = el("div", "score-num");
    numDiv.appendChild(el("span", "", String(r.score)));
    numDiv.appendChild(el("small", "", "/100"));
    gaugeWrap.appendChild(numDiv);
    header.appendChild(gaugeWrap);

    // Meta
    const meta = el("div", "score-meta");
    const levelRow = el("div", "score-level-row");
    levelRow.appendChild(el("span", `level-badge ${r.level}`, r.level.toUpperCase()));
    // ML pill if present
    if (r.ml && r.ml.label !== "N/A") {
      const pill = el("span", "ml-pill");
      pill.textContent = `ML: ${r.ml.label} (${r.ml.ml_score}/100)`;
      levelRow.appendChild(pill);
    }
    // Text-label pill — only shown for emails, when a label was computed
    if (r.text_label) {
      const tpill = el("span", `text-label-pill tl-${r.text_label.toLowerCase()}`);
      tpill.textContent = `Text: ${r.text_label}`;
      tpill.title = "Label derived from analysing the email body language";
      levelRow.appendChild(tpill);
    }
    meta.appendChild(levelRow);
    const targetDiv = el("div", "score-target");
    targetDiv.textContent = (r.kind === "url" ? "URL: " : "Subject: ") + (r.target_defanged || r.target);
    meta.appendChild(targetDiv);
    header.appendChild(meta);
    area.appendChild(header);

    // ── Findings ─────────────────────────────────────────────────────────
    const findSection = el("div", "findings-section");
    const findTitle = el("h3", "");
    findTitle.textContent = r.findings.length
      ? `Findings (${r.findings.length})`
      : "Findings";
    findSection.appendChild(findTitle);

    if (!r.findings.length) {
      findSection.appendChild(el("div", "no-findings",
        "No warning signs found by the rules. This does not prove the message is safe."));
    } else {
      const ul = el("ul", "findings-list");
      r.findings.forEach(f => {
        const li = document.createElement("li");
        const btn = el("button", `finding-item ${f.severity}`);
        btn.type = "button";
        btn.appendChild(el("span", "finding-title", f.title));
        btn.appendChild(el("span", `finding-sev ${f.severity}`, f.severity));
        btn.appendChild(el("span", "finding-pts", `+${f.points}`));
        btn.addEventListener("click", () => openDrawer(f, r));
        li.appendChild(btn);
        ul.appendChild(li);
      });
      findSection.appendChild(ul);
    }
    area.appendChild(findSection);

    // ── Embedded links ───────────────────────────────────────────────────
    if (r.links && r.links.length) {
      const linksSection = el("div", "links-section");
      linksSection.appendChild(el("h3", "", `Links found (${r.links.length})`));
      r.links.forEach(link => {
        const btn = el("button", "link-item");
        btn.type = "button";
        const badge = el("span", `finding-sev ${link.level}`, link.level);
        const target = el("span", "link-target", (link.target_defanged || link.target).slice(0, 80));
        const score = el("span", "link-score", `${link.score}/100`);
        btn.append(badge, target, score);
        // Click on a link item shows its own result
        btn.addEventListener("click", () => renderResult(link));
        linksSection.appendChild(btn);
      });
      area.appendChild(linksSection);
    }

    // Notes
    if (r.notes) {
      r.notes.forEach(n => {
        area.appendChild(el("p", "result-note", "Note: " + n));
      });
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // FINDING DRAWER
  // ══════════════════════════════════════════════════════════════════════════
  function openDrawer(f, r) {
    const body = $("#drawer-body");
    body.replaceChildren();

    // Severity row
    const sevRow = el("div", "drawer-sev-row");
    sevRow.appendChild(el("span", `level-badge ${f.severity}`, `${f.severity.toUpperCase()} +${f.points} pts`));
    const ruleEl = el("span", "drawer-rule", f.rule_id);
    sevRow.appendChild(ruleEl);
    body.appendChild(sevRow);

    // Title
    body.appendChild(el("p", "drawer-title", f.title));

    // Why it matters
    const why = el("div", "drawer-field");
    why.appendChild(el("span", "drawer-field-label", "Why it matters"));
    why.appendChild(el("p", "drawer-field-value", f.explanation));
    body.appendChild(why);

    // Advice
    const advDiv = el("div", "drawer-advice");
    advDiv.appendChild(el("span", "advice-icon", "⚡"));
    advDiv.appendChild(el("span", "", f.advice));
    body.appendChild(advDiv);

    // Evidence
    if (f.evidence) {
      const ev = el("div", "drawer-field");
      ev.appendChild(el("span", "drawer-field-label", `Evidence in ${r.kind}`));
      const evPre = el("pre", "drawer-evidence");
      // Defang URLs in evidence for display safety
      evPre.textContent = r.kind === "url"
        ? f.evidence.replace(/http/g, "hxxp")
        : f.evidence;
      ev.appendChild(evPre);
      body.appendChild(ev);
    }

    $("#drawer").hidden = false;
    $("#drawer-close").focus();
  }

  function closeDrawer() { $("#drawer").hidden = true; }

  $("#drawer-close").addEventListener("click", closeDrawer);
  $("#drawer-backdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

  // ══════════════════════════════════════════════════════════════════════════
  // ANALYZE ACTION
  // ══════════════════════════════════════════════════════════════════════════
  async function analyze() {
    if (state.analyzeRunning) return;
    const value = $("#main-input").value.trim();
    if (!value) { showError("Please enter a URL or email text first."); return; }

    state.analyzeRunning = true;
    const btn = $("#btn-analyze");
    btn.disabled = true;
    showError("");

    // Show loading state
    const area = $("#result-area");
    area.replaceChildren();
    const loading = el("div", "loading-state");
    loading.appendChild(el("span", "spinner"));
    loading.appendChild(el("span", "", "Analyzing…"));
    area.appendChild(loading);

    try {
      const path = state.mode === "url" ? "/api/analyze/url" : "/api/analyze/email";
      const payload = state.mode === "url" ? { url: value } : { text: value };
      const entry = await api(path, payload);
      renderResult(entry.result);
      await refresh();
    } catch (err) {
      showError(err.message);
      area.replaceChildren(el("div", "empty-state"));
    } finally {
      state.analyzeRunning = false;
      btn.disabled = false;
    }
  }

  $("#btn-analyze").addEventListener("click", analyze);
  // Also allow pressing Enter in URL mode (single-line feel)
  $("#main-input").addEventListener("keydown", e => {
    if (e.key === "Enter" && state.mode === "url" && !e.shiftKey) {
      e.preventDefault();
      analyze();
    }
  });

  // ══════════════════════════════════════════════════════════════════════════
  // DEMO RUN
  // ══════════════════════════════════════════════════════════════════════════
  async function runDemo() {
    if (state.demoRunning) return;
    state.demoRunning = true;
    const btn = $("#btn-demo");
    btn.disabled = true;
    showError("");

    // Switch to analyze view if needed
    if (state.view !== "analyze") switchView("analyze");

    try {
      for (const s of state.samples) {
        const entry = await api("/api/demo", { name: s.name });
        renderResult(entry.result);
        await refresh();
        await sleep(850);
      }
    } catch (err) {
      showError(err.message);
    } finally {
      state.demoRunning = false;
      btn.disabled = false;
    }
  }

  $("#btn-demo").addEventListener("click", runDemo);

  // ══════════════════════════════════════════════════════════════════════════
  // RESET
  // ══════════════════════════════════════════════════════════════════════════
  $("#btn-reset").addEventListener("click", async () => {
    await api("/api/reset", {});
    // Clear result panel
    const area = $("#result-area");
    area.replaceChildren();
    const es = el("div", "empty-state");
    es.appendChild(el("p", "empty-title", "Cleared"));
    es.appendChild(el("p", "empty-sub", "History reset. Paste a URL or email and press Analyze."));
    area.appendChild(es);
    await refresh();
  });

  // ══════════════════════════════════════════════════════════════════════════
  // HISTORY POLLING & KPIs
  // ══════════════════════════════════════════════════════════════════════════
  async function refresh() {
    try {
      const data = await api("/api/history");
      state.history = data.history;
      setServerStatus(true);
      if (state.view === "dashboard") renderDashboard();
      // Also update feed if on dashboard
    } catch (_) {
      setServerStatus(false);
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // DASHBOARD RENDERING
  // ══════════════════════════════════════════════════════════════════════════
  function renderDashboard() {
    renderKpis();
    renderDonut();
    renderBarChart();
    renderTypeSplit();
    renderFeed();
  }

  function renderKpis() {
    const hs = state.history;
    const n = hs.length;
    const c = { High: 0, Medium: 0, Low: 0 };
    let scoreSum = 0, mlSum = 0, mlCount = 0;
    hs.forEach(e => {
      c[e.level] = (c[e.level] || 0) + 1;
      scoreSum += e.score;
      if (e.ml_score !== undefined) { mlSum += e.ml_score; mlCount++; }
    });
    $("#kpi-total").textContent = n;
    $("#kpi-high").textContent = c.High || 0;
    $("#kpi-med").textContent = c.Medium || 0;
    $("#kpi-low").textContent = c.Low || 0;
    $("#kpi-avg").textContent = n ? Math.round(scoreSum / n) : 0;
    $("#kpi-ml-avg").textContent = mlCount ? Math.round(mlSum / mlCount) : 0;
  }

  function renderDonut() {
    const hs = state.history;
    const n = hs.length;
    const c = { High: 0, Medium: 0, Low: 0 };
    hs.forEach(e => { c[e.level] = (c[e.level] || 0) + 1; });

    const circumference = 2 * Math.PI * 45; // r=45 → ~283
    let offset = 0;

    function setArc(id, count) {
      const seg = document.getElementById(id);
      if (!seg) return;
      const pct = n ? count / n : 0;
      const dash = pct * circumference;
      seg.setAttribute("stroke-dasharray", `${dash} ${circumference - dash}`);
      seg.setAttribute("stroke-dashoffset", String(-offset));
      offset += dash;
    }
    // Order: Low → Medium → High (most critical on top)
    setArc("donut-low", c.Low || 0);
    setArc("donut-med", c.Medium || 0);
    setArc("donut-hi",  c.High  || 0);

    const centerNum = $("#donut-center-num");
    if (centerNum) centerNum.textContent = String(n);
  }

  function renderBarChart() {
    const chart = $("#bar-chart");
    chart.replaceChildren();
    const last10 = state.history.slice(0, 10).reverse();
    if (!last10.length) {
      chart.appendChild(el("div", "bar-empty", "No data yet"));
      return;
    }
    last10.forEach(e => {
      const row = el("div", "bar-row");
      const id = el("div", "bar-id", e.target.slice(0, 10));
      const ruleTrack = el("div", "bar-track");
      const ruleFill = el("div", "bar-fill bar-fill-rule");
      ruleFill.style.width = e.score + "%";
      ruleTrack.appendChild(ruleFill);
      const mlTrack = el("div", "bar-track");
      const mlFill = el("div", "bar-fill bar-fill-ml");
      mlFill.style.width = (e.ml_score || 0) + "%";
      mlTrack.appendChild(mlFill);
      const scoreEl = el("div", "bar-score", String(e.score));
      row.append(id, ruleTrack, mlTrack, scoreEl);
      chart.appendChild(row);
    });
  }

  function renderTypeSplit() {
    const hs = state.history;
    const n = hs.length;
    const urls   = hs.filter(e => e.kind === "url").length;
    const emails = hs.filter(e => e.kind === "email").length;
    const urlPct   = n ? Math.round(100 * urls / n) : 0;
    const emailPct = n ? Math.round(100 * emails / n) : 0;
    const segUrl   = $("#seg-url");
    const segEmail = $("#seg-email");
    if (segUrl)   segUrl.style.width   = urlPct + "%";
    if (segEmail) segEmail.style.width = emailPct + "%";
    const urlEl   = $("#url-pct");
    const emailEl = $("#email-pct");
    if (urlEl)   urlEl.textContent   = urlPct + "%";
    if (emailEl) emailEl.textContent = emailPct + "%";
  }

  function renderFeed() {
    const q   = ($("#feed-search") ? $("#feed-search").value.trim().toLowerCase() : "");
    const lvl = ($("#feed-level-filter") ? $("#feed-level-filter").value : "all");
    const knd = ($("#feed-kind-filter") ? $("#feed-kind-filter").value : "all");

    const tbody = $("#feed-tbody");
    tbody.replaceChildren();

    const shown = state.history.filter(e =>
      (lvl === "all" || e.level === lvl) &&
      (knd === "all" || e.kind === knd) &&
      (!q || e.target.toLowerCase().includes(q))
    );

    const feedEmpty = $("#feed-empty");
    feedEmpty.hidden = shown.length > 0;
    if (feedEmpty && state.history.length > 0 && shown.length === 0) {
      feedEmpty.querySelector("p").textContent = "No rows match the current filter.";
    }

    const maxId = state.lastSeenId;
    shown.forEach(e => {
      const tr = document.createElement("tr");
      if (e.id > maxId) tr.className = "row-new";

      const timeEl = el("td", "", e.time.slice(11, 19));
      const typeEl = document.createElement("td");
      typeEl.appendChild(el("span", `type-tag ${e.kind}`, e.kind.toUpperCase()));
      const targetEl = el("td", "td-target", e.target);
      const scoreEl  = el("td", "td-score", String(e.score));
      const mlScoreEl = el("td", "", String(e.ml_score || 0));
      const mlLabelEl = el("td", "", e.ml_label || "N/A");
      // Text-label cell: only populated for emails
      const tlEl = document.createElement("td");
      if (e.text_label) {
        tlEl.appendChild(el("span", `text-label-pill tl-${e.text_label.toLowerCase()}`, e.text_label));
      } else {
        tlEl.textContent = "—";
        tlEl.style.color = "var(--muted)";
      }
      const levelEl  = document.createElement("td");
      levelEl.appendChild(el("span", `level-badge ${e.level}`, e.level));

      tr.append(timeEl, typeEl, targetEl, scoreEl, mlScoreEl, mlLabelEl, tlEl, levelEl);

      // Click to open result in analyze view
      tr.addEventListener("click", () => {
        switchView("analyze");
        renderResult(e.result);
      });
      tr.tabIndex = 0;
      tr.addEventListener("keydown", ev => {
        if (ev.key === "Enter") { switchView("analyze"); renderResult(e.result); }
      });
      tr.setAttribute("role", "row");
      tbody.appendChild(tr);
    });

    // Update lastSeenId so only genuinely new rows get the flash class next cycle
    if (state.history.length) {
      state.lastSeenId = Math.max(...state.history.map(e => e.id));
    }
  }

  // ── Dashboard filter listeners ───────────────────────────────────────────
  const feedSearch = $("#feed-search");
  if (feedSearch) feedSearch.addEventListener("input", () => { if (state.view === "dashboard") renderFeed(); });
  const feedLevel = $("#feed-level-filter");
  if (feedLevel) feedLevel.addEventListener("change", () => { if (state.view === "dashboard") renderFeed(); });
  const feedKind = $("#feed-kind-filter");
  if (feedKind) feedKind.addEventListener("change", () => { if (state.view === "dashboard") renderFeed(); });

  // ══════════════════════════════════════════════════════════════════════════
  // BOOTSTRAP
  // ══════════════════════════════════════════════════════════════════════════
  async function init() {
    // Load samples for the dropdown
    try {
      const d = await api("/api/samples");
      state.samples = d.samples;
      fillSamples();
    } catch (_) { /* will retry on next poll */ }

    // Initial history fetch
    await refresh();

    // Check ML status once
    await refreshMlStatus();
  }

  init();

  // Poll history every 2 seconds so the demo simulator updates the UI live
  setInterval(refresh, 2000);

})();
