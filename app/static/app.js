"use strict";

// Everything that comes back from the API is shown as plain text (textContent), never parsed as markup:
// the text of a scam message is attacker-controlled.

const EXAMPLES = {
  bank: "ALERT: Your Chase account is locked. Verify now at https://chase-secure-login.top/verify or call +1 (415) 555-0132 immediately.",
  boss: "Hi, I am in a meeting and cannot talk. I need you to buy 5 Apple gift cards of $100 each and send me the codes. Reply to ceo.office@gmail.com. Keep this between us. Thanks.",
  parcel: "USPS: your package is held. Pay the $1.99 redelivery fee at usps-redelivery.info/pay within 24 hours or it will be returned.",
  order: "Your order #12345 shipped. Track it at https://www.amazon.com/progress-tracker. Questions? support@amazon.com.",
};

const VERDICTS = {
  scam: { label: "Likely a scam", title: "This looks like a scam", cls: "scam" },
  suspicious: { label: "Be careful", title: "This message looks suspicious", cls: "suspicious" },
  likely_safe: { label: "Nothing alarming found", title: "No clear signs of a scam", cls: "likely_safe" },
};
const TOOL_NAMES = { redirects: "Where the link goes", domain_age: "How old the website is", tls: "Security certificate", lookalike: "Fake brand check", message_rules: "Scam wording" };
const SEV_LABEL = { high: "High", medium: "Medium", low: "Low", info: "Info" };

const $ = (id) => document.getElementById(id);
const state = { mode: "text", file: null, busy: false, stepTimer: null };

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

/* ---------- loading ---------- */
function startLoading() {
  $("loading").hidden = false;
  $("landing").hidden = true;
  const items = [...document.querySelectorAll("#steps li")];
  let i = 0;
  const paint = () => items.forEach((li, idx) => li.className = idx < i ? "done" : idx === i ? "active" : "");
  paint();
  state.stepTimer = setInterval(() => { if (i < items.length - 1) { i += 1; paint(); } }, 3500);
}
function stopLoading() {
  clearInterval(state.stepTimer);
  $("loading").hidden = true;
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
  try {
    const res = await fetch("/api/analyze", { method: "POST", body: form, signal: ctl.signal });
    let data = null;
    try { data = await res.json(); } catch { /* not json */ }
    if (!res.ok) {
      const wait = res.headers.get("Retry-After");
      throw new Error((data && data.error) || "Something went wrong." + (wait ? ` Try again in ${wait} seconds.` : ""));
    }
    stopLoading();
    renderResult(data);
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

  renderEvidence(v.evidence || []);
  $("report").value = v.explanation ? v.explanation.report_draft : "";
  $("copied").hidden = true;

  $("result").hidden = false;
  $("verdict-title").focus();
  $("verdict-card").scrollIntoView({ behavior: "smooth", block: "start" });
}

function kv(rows) {
  const dl = el("dl", { class: "kv" });
  for (const [k, v] of rows) {
    if (v === null || v === undefined || v === "") continue;
    dl.append(el("dt", {}, k), el("dd", {}, v));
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
    if (unknown) item.append(el("p", { class: "finding" }, "Could not be checked (" + (e.error || "unknown reason") + "). Unknown is never treated as safe."));
    item.append(evidenceDetails(e));
    for (const s of e.signals || []) item.append(el("p", { class: "finding" }, (SEV_LABEL[s.severity] || s.severity) + ": " + s.message));
    box.append(item);
  }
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
    $("copied").hidden = false;
  });
  $("tab-text").addEventListener("keydown", (e) => { if (e.key === "ArrowRight") { setMode("image"); $("tab-image").focus(); } });
  $("tab-image").addEventListener("keydown", (e) => { if (e.key === "ArrowLeft") { setMode("text"); $("tab-text").focus(); } });
}

init();
