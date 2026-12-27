"use strict";

// Everything that comes back from the API is shown as plain text (textContent), never parsed as markup:
// the text of a scam message is attacker-controlled.

const EXAMPLES = {
  bank: "ALERT: Your Chase account is locked. Verify now at https://chase-secure-login.top/verify or call +1 (415) 555-0132 immediately.",
  boss: "Hi, I am in a meeting and cannot talk. I need you to buy 5 Apple gift cards of $100 each and send me the codes. Reply to ceo.office@gmail.com. Keep this between us. Thanks.",
  parcel: "USPS: your package is held. Pay the $1.99 redelivery fee at usps-redelivery.info/pay within 24 hours or it will be returned.",
  short: "FedEx: your parcel is held at customs. Pay the $2.99 release fee within 24 hours to avoid return: https://bit.ly/3",
  order: "Your order #12345 shipped. Track it at https://www.amazon.com/progress-tracker. Questions? support@amazon.com.",
};

const VERDICTS = {
  scam: { label: "Likely a scam", title: "This looks like a scam", cls: "scam" },
  suspicious: { label: "Be careful", title: "This message looks suspicious", cls: "suspicious" },
  likely_safe: { label: "Nothing alarming found", title: "No clear signs of a scam", cls: "likely_safe" },
};
const TOOL_NAMES = { ai_tactics: "Manipulation tactics", qr: "QR code", redirects: "Where the link goes", domain_age: "How old the website is", tls: "Security certificate", lookalike: "Fake brand check", message_rules: "Scam wording" };
const ERROR_TEXT = {
  dns_failed: "the website name does not exist",
  no_rdap_data: "no registration data is available for it",
  timeout: "it took too long to answer",
  ConnectError: "a connection could not be made",
  ConnectTimeout: "the connection timed out",
  not_a_domain: "it is a raw number address, not a website name",
  private_target: "it points to a private address",
};
const errorText = (code) => ERROR_TEXT[code] || "the check did not complete";
const SEV_LABEL = { high: "High", medium: "Medium", low: "Low", info: "Info" };

const $ = (id) => document.getElementById(id);
const state = { mode: "text", file: null, busy: false, live: new Map() };

function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else node.setAttribute(k, v);
  }
  for (const kid of kids) node.append(kid);
  return node;
}

/* ---------- input ---------- */
function setMode(mode) {
  state.mode = mode;
  for (const m of ["text", "image"]) {
    const on = m === mode;
    $("tab-" + m).classList.toggle("active", on);
    $("tab-" + m).setAttribute("aria-selected", String(on));
    $("tab-" + m).tabIndex = on ? 0 : -1;
    $("panel-" + m).hidden = !on;
  }
}

function setFile(file) {
  hideError();
  if (!file) return;
  if (!["image/png", "image/jpeg", "image/webp"].includes(file.type)) return showError("Upload a PNG, JPEG or WebP screenshot.");
  if (file.size > 5 * 1024 * 1024) return showError("The screenshot is too large (limit 5 MB).");
  state.file = file;
  const url = URL.createObjectURL(file);
  $("preview").src = url;
  $("preview").hidden = false;
  $("drop-text").textContent = file.name + " (choose another to replace it)";
  setMode("image");
}

function clearAll() {
  $("text").value = "";
  $("count").textContent = "0";
  $("file").value = "";
  state.file = null;
  $("preview").hidden = true;
  $("preview").removeAttribute("src");
  $("drop-text").replaceChildren(el("strong", {}, "Choose a screenshot"), " or drop it here. You can also paste an image with Ctrl+V.");
  hideError();
}

function showError(msg) {
  const box = $("error");
  box.textContent = msg;
  box.hidden = false;
}
function hideError() { $("error").hidden = true; }

/* ---------- live investigation ---------- */
const LIVE_TITLES = {
  ai_tactics: "Looking for manipulation tactics",
  qr: "Reading QR codes in the screenshot",
  redirects: "Following the link",
  domain_age: "Checking how old the website is",
  tls: "Checking the security certificate",
  lookalike: "Comparing with real brands",
  message_rules: "Reading the wording for scam tricks",
};

function shortTarget(t) {
  try { const u = new URL(t); return u.hostname + (u.pathname.length > 1 ? "/…" : ""); } catch { return String(t).slice(0, 60); }
}

function liveItem(key, title, detail) {
  let item = state.live.get(key);
  if (!item) {
    item = el("li", { class: "tl running" }, el("h4", {}), el("p", { class: "finding" }));
    $("live").append(item);
    state.live.set(key, item);
  }
  item.querySelector("h4").textContent = title;
  if (detail !== undefined) item.querySelector(".finding").textContent = detail;
  return item;
}

function liveFinish(item, state_, pill, detail) {
  item.className = "tl" + (state_ === "ok" ? "" : " " + state_);
  const h = item.querySelector("h4");
  h.querySelector(".pill")?.remove();
  h.append(el("span", { class: "pill" }, pill));
  if (detail !== undefined) item.querySelector(".finding").textContent = detail;
}

function startLoading() {
  $("loading").hidden = false;
  $("landing").hidden = true;
  state.live.clear();
  $("live").replaceChildren();
}
function stopLoading() { $("loading").hidden = true; }

function summarize(e) {
  const d = e.data || {};
  const sigs = (e.signals || []).filter((s) => s.severity !== "info");
  const first = sigs.length ? sigs[0].message : null;
  switch (e.tool) {
    case "redirects":
      if (first && sigs[0].severity !== "low") return first;
      return d.hops > 0 ? `Redirects ${d.hops} time${d.hops > 1 ? "s" : ""} to ${shortTarget(d.final_url)}` : `Goes straight to ${shortTarget(d.final_url || e.target)}`;
    case "domain_age":
      return d.age_days !== undefined ? `Registered ${formatAge(d.age_days)} ago${d.registrar ? " (" + d.registrar + ")" : ""}` : "No registration data is available for this website name.";
    case "tls":
      if (d.verify_error) return "Certificate problem: " + d.verify_error;
      return d.issuer ? `Certificate issued by ${d.issuer}` : "Could not make a secure connection.";
    case "lookalike":
      if (first) return first;
      return d.official_brand ? `This is a real ${d.official_brand} website name.` : "No imitation of a known brand found.";
    case "ai_tactics": {
      const n = (d.tactics || []).length;
      return n ? `${n} manipulation tactic${n > 1 ? "s" : ""} noticed in how the message is written.` : "No manipulation tactics noticed.";
    }
    case "qr":
      if (d.urls && d.urls.length) return `Found ${d.urls.length} QR code link${d.urls.length > 1 ? "s" : ""}: ${d.urls.map(shortTarget).join(", ")}`;
      return d.count ? "The QR code does not contain a web link." : "No QR code found.";
    case "message_rules": {
      const n = (d.matches || []).length;
      return n ? `${n} scam pattern${n > 1 ? "s" : ""} found in the wording.` : "No scam patterns found in the wording.";
    }
    default:
      return "";
  }
}

function onLiveEvent(ev) {
  if (ev.type === "stage") {
    if (ev.stage === "reading") liveItem("reading", "Reading the message", "Pulling out links, phone numbers and who it claims to be…");
    if (ev.stage === "scoring") {
      liveItem("scoring", "Weighing the evidence", "Combining every finding into one risk score…");
    }
    if (ev.stage === "analyst") {
      const s = state.live.get("scoring");
      if (s) liveFinish(s, "ok", "Done", "Risk score calculated from the findings above.");
      liveItem("analyst", "Asking the AI analyst to weigh the message and the evidence", "It can raise the risk but never lower it…");
    }
    if (ev.stage === "explaining") {
      for (const k of ["scoring", "analyst"]) {
        const s = state.live.get(k);
        if (s && s.classList.contains("running")) liveFinish(s, "ok", "Done", k === "analyst" ? "The analyst has weighed in." : "Risk score calculated from the findings above.");
      }
      liveItem("explaining", "Writing the explanation", "Putting it in plain words…");
    }
  } else if (ev.type === "claims") {
    const r = state.live.get("reading");
    const bits = [];
    if (ev.links) bits.push(`${ev.links} link${ev.links > 1 ? "s" : ""}`);
    if (ev.phones) bits.push(`${ev.phones} phone number${ev.phones > 1 ? "s" : ""}`);
    if (ev.emails) bits.push(`${ev.emails} email address${ev.emails > 1 ? "es" : ""}`);
    const found = bits.length ? "Found " + bits.join(", ") + "." : "No links or phone numbers found.";
    if (r) liveFinish(r, ev.degraded ? "unknown" : "ok", ev.degraded ? "Partly" : "Done", found + (ev.sender ? ` Claims to be from ${ev.sender}.` : ""));
  } else if (ev.type === "check") {
    const key = `check:${ev.tool}:${ev.target}`;
    const title = (LIVE_TITLES[ev.tool] || ev.tool) + (["message_rules", "qr", "ai_tactics"].includes(ev.tool) ? "" : ": " + shortTarget(ev.target));
    if (ev.status === "running") {
      liveItem(key, title, "Checking…");
    } else {
      const e = ev.evidence;
      const item = liveItem(key, title);
      const unknown = !e.ok && e.tool !== "message_rules";
      const flagged = (e.signals || []).some((s) => s.severity === "high" || s.severity === "medium");
      liveFinish(item, unknown ? "unknown" : flagged ? "flag" : "ok", unknown ? "Could not check" : flagged ? "Warning" : "Looks fine",
        unknown ? ((e.signals && e.signals[0] && e.signals[0].message) || "Could not be checked: " + errorText(e.error) + ". Unknown is never treated as safe.") : summarize(e));
    }
  }
}

async function readStream(res, onEvent) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (line) onEvent(JSON.parse(line));
    }
  }
  if (buf.trim()) onEvent(JSON.parse(buf));
}

/* ---------- submit ---------- */
async function investigate() {
  if (state.busy) return;
  hideError();
  const form = new FormData();
  if (state.mode === "text") {
    const text = $("text").value.trim();
    if (!text) return showError("Paste the message you want checked.");
    form.append("text", text);
  } else {
    if (!state.file) return showError("Choose a screenshot first.");
    form.append("image", state.file, state.file.name);
  }

  state.busy = true;
  $("go").disabled = true;
  startLoading();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 100000);
  let result = null;
  try {
    const res = await fetch("/api/analyze/stream", { method: "POST", body: form, signal: ctl.signal });
    if (!res.ok) {
      let data = null;
      try { data = await res.json(); } catch { /* not json */ }
      const wait = res.headers.get("Retry-After");
      throw new Error((data && data.error) || "Something went wrong." + (wait ? ` Try again in ${wait} seconds.` : ""));
    }
    await readStream(res, (ev) => {
      if (ev.type === "result") result = ev.verdict;
      else if (ev.type === "error") throw new Error(ev.message);
      else onLiveEvent(ev);
    });
    if (!result) throw new Error("The check ended early. Please try again.");
    stopLoading();
    renderResult(result);
  } catch (err) {
    stopLoading();
    $("landing").hidden = false;
    showError(err.name === "AbortError" ? "This took too long. Please try again." : err.message || "Could not reach Tripwire. Check your connection and try again.");
  } finally {
    clearTimeout(timer);
    state.busy = false;
    $("go").disabled = false;
  }
}

/* ---------- result ---------- */
function renderResult(v) {
  const meta = VERDICTS[v.verdict] || VERDICTS.suspicious;
  const card = $("verdict-card");
  card.className = "case " + meta.cls;
  $("verdict-label").textContent = meta.label;
  $("score-num").textContent = String(v.score);
  $("verdict-title").textContent = (v.explanation && v.explanation.headline) || meta.title;
  const conf = { high: "High", medium: "Medium", low: "Low" }[v.confidence] || "";
  $("verdict-sub").textContent = `Risk score. Confidence: ${conf}.`;
  $("meter-fill").style.left = Math.min(Math.max(v.score, 2), 98) + "%";
  $("summary").textContent = v.explanation ? v.explanation.summary : "";

  const notes = $("notes");
  notes.replaceChildren();
  for (const c of v.caveats || []) notes.append(el("div", { class: "note" }, c));
  if (v.claims && v.claims.fallback_model_used) notes.append(el("div", { class: "note" }, "A backup AI model read this message because the main one was busy. Results can differ slightly between models."));
  if (v.explanation && v.explanation.source === "template") notes.append(el("div", { class: "note" }, "This explanation uses standard wording because the AI writer was unavailable. The verdict itself is not affected."));

  const todo = $("steps-list");
  todo.replaceChildren(...((v.explanation && v.explanation.steps) || []).map((s) => el("li", {}, s)));

  const reasons = $("reasons");
  reasons.replaceChildren(...(v.reasons || []).map((r) =>
    el("li", {}, el("span", { class: "sev " + r.severity }, SEV_LABEL[r.severity] || r.severity), el("span", {}, r.message))));
  $("no-reasons").hidden = (v.reasons || []).length > 0;

  renderAnalyst(v);
  renderScamType(v.scam_type);
  renderEvidence(v.evidence || []);
  $("report").value = v.explanation ? v.explanation.report_draft : "";
  $("copied").hidden = true;

  $("result").hidden = false;
  $("verdict-title").focus();
  $("verdict-card").scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderAnalyst(v) {
  const card = $("analyst-card");
  card.hidden = !v.analyst;
  if (!v.analyst) return;
  $("sc-evidence").textContent = String(v.evidence_score ?? v.score);
  $("sc-analyst").textContent = String(v.analyst.risk);
  $("sc-final").textContent = String(v.score);
  $("analyst-reasons").replaceChildren(...v.analyst.reasons.map((r) => el("li", {}, el("span", {}, r))));
}

function renderScamType(t) {
  const box = $("scam-type");
  box.hidden = !t;
  if (!t) return;
  $("scam-type-name").textContent = t.name;
  $("scam-how").replaceChildren(...t.how_it_works.map((line) => el("li", {}, line)));
  const art = $("scam-art");
  art.replaceChildren();
  const tpl = document.getElementById("art-" + t.id);  // our own static drawing, chosen by a known id
  if (tpl instanceof HTMLTemplateElement) art.append(tpl.content.cloneNode(true));
  art.hidden = !(tpl instanceof HTMLTemplateElement);
}

function kv(rows) {
  const dl = el("dl", { class: "kv" });
  for (const [k, v] of rows) {
    if (v === null || v === undefined || v === "") continue;
    dl.append(el("dt", {}, k), el("dd", {}, ...(Array.isArray(v) ? v : [v])));
  }
  return dl;
}
const code = (t) => el("code", {}, t);
function formatAge(days) {
  if (days >= 730) return `${Math.floor(days / 365)} years`;
  if (days >= 60) return `${Math.floor(days / 30)} months (${days} days)`;
  return `${days} days`;
}

function evidenceDetails(e) {
  const d = e.data || {};
  switch (e.tool) {
    case "redirects":
      return kv([
        ["Starts at", code(e.target)],
        ["Ends at", d.final_url ? code(d.final_url) : null],
        ["Redirects", d.hops !== undefined ? String(d.hops) : null],
        ["Steps", d.chain && d.chain.length > 1 ? d.chain.map((h) => `${h.status ?? "blocked"}`).join(" → ") : null],
      ]);
    case "domain_age":
      return kv([
        ["Website name", code(d.domain || e.target)],
        ["Registered", d.registered ? d.registered.slice(0, 10) : null],
        ["Age", d.age_days !== undefined ? formatAge(d.age_days) : null],
        ["Registrar", d.registrar],
      ]);
    case "tls":
      return kv([
        ["Site", code(e.target)],
        ["Issued by", d.issuer],
        ["Valid until", d.expires ? d.expires.slice(0, 10) : null],
        ["Problem", d.verify_error],
      ]);
    case "lookalike":
      return kv([
        ["Website name", code(d.registered_domain || e.target)],
        ["Looks like", d.brands_imitated && d.brands_imitated.length ? d.brands_imitated.join(", ") : null],
        ["Official site of", d.official_brand],
      ]);
    case "ai_tactics":
      return kv([["Noticed", (d.tactics || []).length ? (d.tactics || []).map((t) => t.replaceAll("_", " ")).join(", ") : null]]);
    case "qr":
      return kv([["QR codes found", String(d.count ?? 0)], ["Links inside", d.urls && d.urls.length ? d.urls.map((u) => code(u)) : null]]);
    case "message_rules":
      return kv((d.matches || []).map((m) => [m.code.replaceAll("_", " "), code("…" + m.excerpt + "…")]));
    default:
      return kv([]);
  }
}

function renderEvidence(list) {
  const box = $("evidence");
  box.replaceChildren();
  for (const e of list) {
    const unknown = !e.ok && e.tool !== "message_rules";
    const flagged = (e.signals || []).some((s) => s.severity === "high" || s.severity === "medium");
    const state = unknown ? "unknown" : flagged ? "flag" : "ok";
    const pill = unknown ? "Could not check" : flagged ? "Warning" : "Looks fine";
    const item = el("li", { class: "tl " + (state === "ok" ? "" : state) },
      el("h4", {}, TOOL_NAMES[e.tool] || e.tool, el("span", { class: "pill" }, pill)));
    if (unknown) item.append(el("p", { class: "finding" }, "Could not be checked: " + errorText(e.error) + ". Unknown is never treated as safe."));
    item.append(evidenceDetails(e));
    for (const s of e.signals || []) item.append(el("p", { class: "finding" }, (SEV_LABEL[s.severity] || s.severity) + ": " + s.message));
    box.append(item);
  }
}

function say(msg) {
  const note = $("copied");
  note.textContent = msg;
  note.hidden = false;
}

/* ---------- wiring ---------- */
function init() {
  $("tab-text").addEventListener("click", () => setMode("text"));
  $("tab-image").addEventListener("click", () => setMode("image"));
  $("text").addEventListener("input", () => { $("count").textContent = $("text").value.length.toLocaleString("en-US"); });
  $("file").addEventListener("change", (e) => setFile(e.target.files[0]));
  $("go").addEventListener("click", investigate);
  $("clear").addEventListener("click", clearAll);
  $("again").addEventListener("click", () => {
    $("result").hidden = true;
    $("landing").hidden = false;
    clearAll();
    setMode("text");
    window.scrollTo({ top: 0, behavior: "smooth" });
    $("text").focus();
  });

  for (const chip of document.querySelectorAll("[data-example]")) {
    chip.addEventListener("click", () => {
      clearAll();
      setMode("text");
      $("text").value = EXAMPLES[chip.dataset.example];
      $("count").textContent = $("text").value.length.toLocaleString("en-US");
      $("text").focus();
    });
  }

  const drop = $("drop");
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("file").click(); } });
  for (const ev of ["dragenter", "dragover"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); });
  for (const ev of ["dragleave", "drop"]) drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); });
  drop.addEventListener("drop", (e) => setFile(e.dataTransfer.files[0]));
  document.addEventListener("paste", (e) => {
    const item = [...(e.clipboardData ? e.clipboardData.items : [])].find((i) => i.type.startsWith("image/"));
    if (item) setFile(item.getAsFile());
  });

  $("copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("report").value); }
    catch { $("report").select(); document.execCommand("copy"); }
    say("Copied");
  });
  $("download").addEventListener("click", () => {
    // built in the browser from text already on the page; nothing is sent anywhere
    const url = URL.createObjectURL(new Blob([$("report").value], { type: "text/plain;charset=utf-8" }));
    const a = el("a", { href: url, download: `tripwire-report-${new Date().toISOString().slice(0, 10)}.txt` });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    say("Downloaded");
  });
  $("print").addEventListener("click", () => window.print());
  window.addEventListener("beforeprint", () => document.querySelectorAll("#result details").forEach((d) => { d.open = true; }));
  $("tab-text").addEventListener("keydown", (e) => { if (e.key === "ArrowRight") { setMode("image"); $("tab-image").focus(); } });
  $("tab-image").addEventListener("keydown", (e) => { if (e.key === "ArrowLeft") { setMode("text"); $("tab-text").focus(); } });
}

init();
