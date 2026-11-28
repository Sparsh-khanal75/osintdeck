// OSINTdeck portal — vanilla JS, no external dependencies (CSP: script-src 'self').
"use strict";

const CATEGORY_COLORS = {
  Domain: "#36f1cd",
  Network: "#5aa9ff",
  Email: "#ff8ad8",
  Web: "#7c5cff",
  "Threat Intel": "#ff4d6d",
  Brand: "#ffcc4d",
  Identity: "#3ddc84",
  Forensics: "#ff8a3d",
  Analysis: "#9ad0ff",
};
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const MODE_INPUT = { text: "text", file: "file", password: "password" };

const state = {
  modules: [],
  selected: new Set(),
  mode: "target",
  detected: null,
  filter: "All",
  last: null,
};

const $ = (sel) => document.querySelector(sel);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  for (const child of [].concat(children)) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: options.body instanceof FormData ? {} : { "Content-Type": "application/json" },
    ...options,
  });
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch (_) { /* not JSON */ }
    throw new Error(detail);
  }
  return response.json();
}

/* ---------- modules ---------- */

function activeInputType() {
  return state.mode === "target" ? state.detected : MODE_INPUT[state.mode];
}

function isCompatible(mod) {
  const type = activeInputType();
  if (!type) return state.mode === "target";
  if (mod.input_types.includes(type)) return true;
  return type === "domain" && mod.input_types.includes("url");
}

function renderFilters() {
  const categories = ["All", ...new Set(state.modules.map((m) => m.category))];
  $("#filters").replaceChildren(
    ...categories.map((cat) =>
      el("button", {
        class: `filter${state.filter === cat ? " active" : ""}`,
        type: "button",
        text: cat,
        onclick: () => { state.filter = cat; renderFilters(); renderModules(); },
      }),
    ),
  );
}

function renderModules() {
  const tpl = $("#tpl-card");
  const cards = state.modules
    .filter((m) => state.filter === "All" || m.category === state.filter)
    .map((mod) => {
      const card = tpl.content.firstElementChild.cloneNode(true);
      card.style.setProperty("--cat", CATEGORY_COLORS[mod.category] || "#36f1cd");
      card.querySelector(".cat").textContent = mod.category;
      card.querySelector(".card-title").textContent = mod.title;
      card.querySelector(".card-desc").textContent = mod.available
        ? mod.description
        : `${mod.description} — set OSINTDECK_${mod.requires_key.toUpperCase()} to enable.`;
      card.querySelector(".card-inputs").append(
        ...mod.input_types.map((t) => el("span", { class: "chip ghost", text: t })),
      );
      card.classList.toggle("selected", state.selected.has(mod.name));
      card.classList.toggle("unavailable", !mod.available);
      card.classList.toggle("incompatible", mod.available && !isCompatible(mod));
      card.title = mod.available ? mod.name : `Requires API key: ${mod.requires_key}`;
      card.addEventListener("click", () => {
        if (!mod.available) return;
        state.selected.has(mod.name) ? state.selected.delete(mod.name) : state.selected.add(mod.name);
        renderModules();
      });
      return card;
    });
  $("#modules").replaceChildren(...cards);
  const n = state.selected.size;
  $("#run-count").textContent = n ? `(${n})` : "";
}

function autoSelect() {
  state.selected = new Set(
    state.modules.filter((m) => m.available && isCompatible(m) && activeInputType()).map((m) => m.name),
  );
  renderModules();
}

/* ---------- input modes ---------- */

function setMode(mode) {
  state.mode = mode;
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.mode === mode));
  document.querySelectorAll(".mode").forEach((m) => m.classList.toggle("active", m.classList.contains(`mode-${mode}`)));
  autoSelect();
}

let detectTimer;
function onTargetInput() {
  clearTimeout(detectTimer);
  const value = $("#target").value.trim();
  if (!value) {
    state.detected = null;
    $("#detected").textContent = "type";
    $("#detected").className = "chip ghost";
    autoSelect();
    return;
  }
  detectTimer = setTimeout(async () => {
    try {
      const res = await api("/api/detect", { method: "POST", body: JSON.stringify({ target: value }) });
      const changed = res.type !== state.detected;
      state.detected = res.type;
      $("#detected").textContent = res.type;
      $("#detected").className = "chip";
      if (changed) autoSelect();
    } catch (_) { /* ignore transient errors while typing */ }
  }, 250);
}

/* ---------- running ---------- */

function setBusy(busy, message = "") {
  $("#run").disabled = busy;
  $("#status").textContent = message;
  $("#status").classList.toggle("busy", busy);
}

async function run(event) {
  event.preventDefault();
  const modules = [...state.selected];
  try {
    let report;
    let target;
    if (state.mode === "file") {
      const file = $("#file").files[0];
      if (!file) throw new Error("choose a file first");
      const form = new FormData();
      form.append("file", file);
      setBusy(true, `analysing ${file.name}…`);
      report = await api("/api/file", { method: "POST", body: form });
      target = file.name;
    } else if (state.mode === "text" || state.mode === "password") {
      const value = state.mode === "text" ? $("#text").value : $("#password").value;
      if (!value.trim()) throw new Error("nothing to analyse");
      const module = state.mode === "text" ? "ioc-extract" : "pwned-password";
      setBusy(true, "running…");
      const result = await api("/api/run", { method: "POST", body: JSON.stringify({ module, target: value }) });
      report = { results: [result], summary: summarise([result]) };
      target = state.mode === "text" ? "pasted text" : "password";
      if (state.mode === "password") $("#password").value = "";
    } else {
      target = $("#target").value.trim();
      if (!target) throw new Error("enter a target");
      if (!modules.length) throw new Error("select at least one module");
      setBusy(true, `running ${modules.length} module(s)…`);
      report = await api("/api/scan", { method: "POST", body: JSON.stringify({ target, modules }) });
    }
    state.last = { target, ...report };
    renderResults();
    setBusy(false, `done · ${report.results.length} module(s)`);
    $("#results-section").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    setBusy(false, `error: ${err.message}`);
  }
}

function summarise(results) {
  const weights = { info: 0, low: 2, medium: 6, high: 15, critical: 30 };
  const findings = Object.fromEntries(Object.keys(weights).map((k) => [k, 0]));
  results.forEach((r) => r.findings.forEach((f) => { findings[f.severity] += 1; }));
  const risk = Math.min(100, Object.entries(findings).reduce((s, [k, v]) => s + weights[k] * v, 0));
  const level = risk >= 60 ? "critical" : risk >= 35 ? "high" : risk >= 15 ? "medium" : "low";
  return { findings, risk_score: risk, risk_level: level };
}

/* ---------- rendering ---------- */

function renderValue(value, depth = 0) {
  if (value === null || value === undefined || value === "") return el("span", { class: "dim", text: "—" });
  if (typeof value === "boolean") return el("span", { class: value ? "st-ok" : "st-error", text: value ? "✓ yes" : "✗ no" });
  if (Array.isArray(value)) {
    if (!value.length) return el("span", { class: "dim", text: "none" });
    if (value.every((v) => typeof v !== "object" || v === null)) {
      return el("div", { class: "list" }, value.map((v) => el("span", { class: "chip", text: String(v) })));
    }
    return el("pre", { class: "json", text: JSON.stringify(value, null, 2) });
  }
  if (typeof value === "object") {
    if (depth >= 1) return el("pre", { class: "json", text: JSON.stringify(value, null, 2) });
    return kvTable(value, depth + 1);
  }
  return document.createTextNode(String(value));
}

function kvTable(obj, depth = 0) {
  return el(
    "table",
    { class: "kv" },
    Object.entries(obj).map(([k, v]) => el("tr", {}, [el("th", { text: k.replaceAll("_", " ") }), el("td", {}, renderValue(v, depth))])),
  );
}

function maxSeverity(result) {
  for (const s of SEVERITIES) if (result.findings.some((f) => f.severity === s)) return s;
  return null;
}

function renderResults() {
  const { target, results } = state.last;
  const summary = state.last.summary || summarise(results);
  $("#results-section").classList.remove("hidden");
  $("#results-target").textContent = `· ${target}`;

  const levelColor = { low: "var(--low)", medium: "var(--medium)", high: "var(--high)", critical: "var(--critical)" }[summary.risk_level];
  const gauge = el("div", { class: "gauge" }, [
    el("div", { class: "score", text: summary.risk_score }),
    el("div", { class: "level", text: `${summary.risk_level} risk` }),
  ]);
  gauge.querySelector(".score").style.color = levelColor;
  gauge.querySelector(".level").style.color = levelColor;
  $("#summary").replaceChildren(
    gauge,
    el("div", { class: "counts" }, SEVERITIES.map((s) => el("div", { class: "count" }, [
      el("b", { class: `sev-${s}`, text: summary.findings[s] || 0 }), el("span", { text: s }),
    ]))),
  );

  const titleOf = (name) => (state.modules.find((m) => m.name === name) || {}).title || name;
  const rank = (r) => SEVERITIES.indexOf(maxSeverity(r) || "info") + (r.status === "ok" ? 0 : 10);
  const sorted = [...results].sort((a, b) => rank(a) - rank(b));

  $("#results").replaceChildren(...sorted.map((r) => {
    const sev = maxSeverity(r);
    const body = el("div", { class: "result-body" });
    if (r.error) body.append(el("p", { class: "error-text", text: r.error }));
    if (r.findings.length) {
      body.append(el("ul", { class: "findings" }, r.findings.map((f) => el("li", { class: "finding" }, [
        el("span", { class: `sev sev-${f.severity}`, text: f.severity }),
        el("div", {}, [el("strong", { text: f.title }), f.detail ? el("span", { class: "detail", text: f.detail }) : null]),
      ]))));
    }
    if (r.data && Object.keys(r.data).length) {
      body.append(kvTable(r.data));
      body.append(el("details", { class: "raw" }, [el("summary", { text: "raw JSON" }), el("pre", { class: "json", text: JSON.stringify(r.data, null, 2) })]));
    }
    return el("details", { class: "result", open: r.status === "ok" && !!sev && sev !== "info" }, [
      el("summary", {}, [
        el("span", { class: "result-title", text: titleOf(r.module) }),
        el("span", { class: "chip ghost", text: r.module }),
        el("span", { class: "result-meta" }, [
          sev ? el("span", { class: `sev sev-${sev}`, text: sev }) : null,
          el("span", { class: `mono st-${r.status}`, text: r.status }),
          el("span", { class: "dim mono", text: `${r.duration_ms} ms${r.cached ? " · cached" : ""}` }),
        ]),
      ]),
      body,
    ]);
  }));
}

/* ---------- export ---------- */

function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = el("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function slug(value) {
  return String(value).replace(/[^a-z0-9.-]+/gi, "_").slice(0, 60);
}

function toMarkdown({ target, results }) {
  const s = summarise(results);
  const lines = [`# OSINTdeck report — \`${target}\``, "", `Generated ${new Date().toISOString()}`, "",
    `**Risk:** ${s.risk_level.toUpperCase()} (${s.risk_score}/100)`, ""];
  for (const r of results) {
    lines.push(`## ${r.module}`, "");
    if (r.status !== "ok") { lines.push(`_${r.status}: ${r.error}_`, ""); continue; }
    if (r.findings.length) {
      lines.push("| Severity | Finding | Detail |", "|---|---|---|");
      r.findings.forEach((f) => lines.push(`| ${f.severity} | ${f.title} | ${(f.detail || "").replaceAll("|", "\\|")} |`));
      lines.push("");
    }
    lines.push("```json", JSON.stringify(r.data, null, 2), "```", "");
  }
  return lines.join("\n");
}

/* ---------- boot ---------- */

async function boot() {
  try {
    state.modules = await api("/api/modules");
  } catch (err) {
    $("#module-count").textContent = "API unreachable";
    return;
  }
  const ready = state.modules.filter((m) => m.available).length;
  $("#module-count").textContent = `${state.modules.length} modules · ${ready} ready`;
  renderFilters();
  renderModules();

  document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => setMode(t.dataset.mode)));
  $("#target").addEventListener("input", onTargetInput);
  $("#query-form").addEventListener("submit", run);
  $("#text").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run(e); });
  $("#select-all").addEventListener("click", () => {
    state.modules.filter((m) => m.available && isCompatible(m)).forEach((m) => state.selected.add(m.name));
    renderModules();
  });
  $("#select-none").addEventListener("click", () => { state.selected.clear(); renderModules(); });

  const drop = $("#dropzone");
  const showFile = () => {
    const f = $("#file").files[0];
    $("#file-name").textContent = f ? `${f.name} · ${(f.size / 1024).toFixed(1)} KB` : "";
    $("#file-name").classList.toggle("hidden", !f);
  };
  $("#file").addEventListener("change", showFile);
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, () => drop.classList.remove("over")));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    if (e.dataTransfer.files.length) { $("#file").files = e.dataTransfer.files; showFile(); }
  });

  $("#export-json").addEventListener("click", () => state.last && download(`osintdeck-${slug(state.last.target)}.json`, JSON.stringify(state.last, null, 2), "application/json"));
  $("#export-md").addEventListener("click", () => state.last && download(`osintdeck-${slug(state.last.target)}.md`, toMarkdown(state.last), "text/markdown"));

  // "/" focuses the active input, like most search UIs.
  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || ["INPUT", "TEXTAREA"].includes(document.activeElement.tagName)) return;
    e.preventDefault();
    ({ target: $("#target"), text: $("#text"), password: $("#password") })[state.mode]?.focus();
  });

  const preset = new URLSearchParams(location.search).get("q");
  if (preset) { $("#target").value = preset; onTargetInput(); }
}

boot();
