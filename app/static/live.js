"use strict";

// Live call guard. Everything the server sends is shown as plain text (textContent), never as markup.

const $ = (id) => document.getElementById(id);
const SEV_LABEL = { high: "High", medium: "Medium", low: "Low", info: "Info" };

const DEMOS = {
  tech: [
    "Hello, this is Mike from Microsoft Windows technical support.",
    "We have detected a serious virus on your computer and hackers are accessing your bank account.",
    "Please do not turn off your computer, this is very urgent.",
    "I need you to install AnyDesk so I can remove the virus remotely.",
    "It will cost 299 dollars for the security license.",
    "You can pay with Google Play gift cards, go to the store and buy three cards.",
    "Then read me the numbers on the back of the cards.",
    "Please do not tell your bank or your family, they might interfere with the fix.",
  ],
  bank: [
    "Good afternoon, this is the fraud department at your bank.",
    "We detected a suspicious transfer of 2000 dollars from your account.",
    "To cancel it I need to verify that it is really you.",
    "Please read me the six digit code we just sent to your phone.",
    "Do not tell anyone at the branch, some of our staff are under investigation.",
    "Hurry, we only have a few minutes before the money leaves the account.",
  ],
  irs: [
    "This is Officer Daniels calling from the IRS.",
    "You owe 2800 dollars in back taxes and there is a warrant for your arrest.",
    "You must pay today to avoid prosecution.",
    "The fastest way is to send the money by Western Union, or buy Apple gift cards.",
    "Do not hang up and do not tell anyone, or the police will come to your door.",
  ],
  friend: [
    "Hey, it's me. Are you coming to dinner on Friday?",
    "I booked the ramen place for seven, the one near the station.",
    "Can you bring the board games? Mum said she'd come too.",
    "Great, let me know if you need a ride. See you then.",
  ],
};

const SIGNAL_WORDS = /gift cards?|anydesk|virus|western union|arrest|warrant|six digit code|do not tell|don't tell|do not turn off|turn off your computer|bitcoin|crypto/i;

const state = { ws: null, rec: null, listening: false, demoTimers: [], ended: false, interimEl: null, alerts: 0 };

function el(tag, props = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "class" ? (node.className = v) : node.setAttribute(k, v);
  for (const kid of kids) node.append(kid);
  return node;
}

function setStatus(text, on = false) {
  const s = $("status");
  s.textContent = text;
  s.classList.toggle("on", on);
}
function showError(msg) { const e = $("error"); e.textContent = msg; e.hidden = false; }
function hideError() { $("error").hidden = true; }

/* ---------- transcript ---------- */
function addLine(text) {
  clearInterim();
  const p = el("p");
  let last = 0;
  for (const m of text.matchAll(new RegExp(SIGNAL_WORDS, "gi"))) {  // highlight the words that matter
    if (m.index > last) p.append(text.slice(last, m.index));
    p.append(el("mark", {}, m[0]));
    last = m.index + m[0].length;
  }
  p.append(text.slice(last));
  $("transcript").append(p);
  scrollTranscript();
}
function setInterim(text) {
  if (!state.interimEl) { state.interimEl = el("p", { class: "interim" }); $("transcript").append(state.interimEl); }
  state.interimEl.textContent = text;
  scrollTranscript();
}
function clearInterim() { if (state.interimEl) { state.interimEl.remove(); state.interimEl = null; } }
function scrollTranscript() { const t = $("transcript"); t.scrollTop = t.scrollHeight; }

/* ---------- live risk panel ---------- */
const VERDICT_TEXT = { likely_safe: "Nothing alarming so far", suspicious: "Be careful", scam: "This looks like a scam call" };
const VERDICT_CLASS = { likely_safe: "safe", suspicious: "suspicious", scam: "scam" };

function onUpdate(u) {
  $("score").textContent = String(u.score);
  $("meter-fill").style.left = Math.min(Math.max(u.score, 2), 98) + "%";
  $("verdict-now").textContent = VERDICT_TEXT[u.verdict] || "";
  $("risk-card").className = "card risk " + (VERDICT_CLASS[u.verdict] || "");
  const t = $("scam-type");
  t.hidden = !u.scam_type;
  if (u.scam_type) t.textContent = "Looks like: " + u.scam_type;
  const list = $("signals");
  list.replaceChildren(...u.reasons.map((r) => el("li", {}, el("span", { class: "sev " + r.severity }, SEV_LABEL[r.severity] || r.severity), el("span", {}, r.message))));
  $("no-signals").hidden = u.reasons.length > 0;
  $("tactics").replaceChildren(...(u.tactics || []).map((x) => el("span", { class: "tag" }, x.replaceAll("_", " "))));
}

function beep() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.frequency.value = 880;
    gain.gain.value = 0.08;
    osc.connect(gain); gain.connect(ctx.destination);
    osc.start(); osc.stop(ctx.currentTime + 0.18);
    setTimeout(() => ctx.close(), 400);
  } catch { /* sound is optional */ }
  if (navigator.vibrate) navigator.vibrate(200);
}

function onAlert(a) {
  $("alert-title").textContent = a.title;
  $("alert-advice").textContent = a.advice;
  const banner = $("alert");
  banner.hidden = false;
  banner.style.animation = "none"; void banner.offsetWidth; banner.style.animation = "";  // replay the flash
  state.alerts += 1;
  $("alert-log-card").hidden = false;
  $("alert-log").append(el("li", {}, el("strong", {}, a.title + ". "), a.advice));
  beep();
}

/* ---------- connection ---------- */
function connect() {
  return new Promise((resolve, reject) => {
    const url = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/live";
    const ws = new WebSocket(url);
    state.ws = ws;
    ws.onopen = () => resolve(ws);
    ws.onerror = () => reject(new Error("Could not open the live connection."));
    ws.onmessage = (e) => {
      let msg; try { msg = JSON.parse(e.data); } catch { return; }
      if (msg.type === "update") onUpdate(msg);
      else if (msg.type === "alert") onAlert(msg);
      else if (msg.type === "notice") setStatus(msg.message);
      else if (msg.type === "ended") { state.ended = true; showSummary(msg.verdict); }
    };
    ws.onclose = (e) => {
      if (!state.ended && state.ws === ws) {
        stopAll();
        if (e.code === 1013 || e.code === 1008) showError("Live call guard is busy, or a session is already running in another tab. Please try again in a minute.");
        else setStatus("The live connection closed.");
      }
    };
  });
}

function send(obj) { if (state.ws && state.ws.readyState === WebSocket.OPEN) state.ws.send(JSON.stringify(obj)); }

/* ---------- starting and stopping ---------- */
function prepareUI() {
  hideError();
  state.ended = false;
  state.alerts = 0;
  $("transcript").replaceChildren();
  $("signals").replaceChildren();
  $("no-signals").hidden = false;
  $("tactics").replaceChildren();
  $("alert").hidden = true;
  $("alert-log").replaceChildren();
  $("alert-log-card").hidden = true;
  $("summary").hidden = true;
  onUpdate({ score: 0, verdict: "likely_safe", reasons: [], tactics: [], scam_type: null });
  $("verdict-now").textContent = "Listening…";
  $("live").hidden = false;
  $("intro").hidden = true;  // the call is the focus now
  $("start").disabled = true; $("demo").disabled = true; $("demo-kind").disabled = true;
  $("stop").hidden = false;
}

function stopAll() {
  state.listening = false;
  for (const t of state.demoTimers) clearTimeout(t);
  state.demoTimers = [];
  if (state.rec) { try { state.rec.onend = null; state.rec.stop(); } catch { /* already stopped */ } state.rec = null; }
  clearInterim();
  $("start").disabled = false; $("demo").disabled = false; $("demo-kind").disabled = false;
  $("stop").hidden = true;
}

async function startMic() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SR) {
    showError("This browser cannot turn speech into text. Try Chrome or Edge, or play the demo call.");
    return;
  }
  try { prepareUI(); await connect(); } catch (err) { stopAll(); return showError(err.message); }
  const rec = new SR();
  rec.continuous = true; rec.interimResults = true; rec.lang = "en-US";
  state.rec = rec; state.listening = true;
  rec.onresult = (e) => {
    let interim = "";
    for (let i = e.resultIndex; i < e.results.length; i++) {
      const text = e.results[i][0].transcript.trim();
      if (e.results[i].isFinal) { if (text) { addLine(text); send({ type: "text", text }); } }
      else interim += text + " ";
    }
    if (interim.trim()) setInterim(interim.trim()); else clearInterim();
  };
  rec.onerror = (e) => {
    if (e.error === "not-allowed" || e.error === "service-not-allowed") { stopAll(); showError("Microphone access was blocked. Allow it in your browser, or play the demo call."); }
  };
  rec.onend = () => { if (state.listening) { try { rec.start(); } catch { /* restarting too fast */ } } };  // browsers stop after silence
  try { rec.start(); } catch { /* already started */ }
  setStatus("Listening to the call through your microphone…", true);
}

async function startDemo() {
  const lines = DEMOS[$("demo-kind").value];
  try { prepareUI(); await connect(); } catch (err) { stopAll(); return showError(err.message); }
  state.listening = true;
  setStatus("Playing a demo call (no microphone used)…", true);
  let t = 600;
  for (const line of lines) {
    const words = line.split(" ");
    words.forEach((_, i) => {  // words appear one by one, like live speech
      state.demoTimers.push(setTimeout(() => setInterim(words.slice(0, i + 1).join(" ")), t + i * 120));
    });
    t += words.length * 120 + 150;
    state.demoTimers.push(setTimeout(() => { addLine(line); send({ type: "text", text: line }); }, t));
    t += 1300;
  }
  state.demoTimers.push(setTimeout(() => { setStatus("Demo call finished."); send({ type: "stop" }); stopAll(); }, t + 2500));
}

function endCall() {
  setStatus("Ending the call…");
  send({ type: "stop" });
  stopAll();
}

/* ---------- summary ---------- */
function showSummary(v) {
  stopAll();
  setStatus("Call ended.");
  const e = v.explanation || {};
  $("summary-label").textContent = v.verdict === "scam" ? "Likely a scam call" : v.verdict === "suspicious" ? "Be careful" : "Nothing alarming found";
  $("summary-title").textContent = e.headline || "";
  $("summary-text").textContent = (v.scam_type ? v.scam_type.name + ". " : "") + (e.summary || "");
  $("summary-steps").replaceChildren(...(e.steps || []).map((s) => el("li", {}, s)));
  $("report").value = e.report_draft || "";
  $("summary").hidden = false;
  $("summary-title").focus();
  $("summary").scrollIntoView({ behavior: "smooth", block: "start" });
}

function init() {
  $("start").addEventListener("click", startMic);
  $("demo").addEventListener("click", startDemo);
  $("stop").addEventListener("click", endCall);
  $("again").addEventListener("click", () => { $("summary").hidden = true; $("live").hidden = true; $("intro").hidden = false; setStatus("Not listening."); window.scrollTo({ top: 0, behavior: "smooth" }); });
  $("copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("report").value); } catch { $("report").select(); document.execCommand("copy"); }
    const c = $("copied"); c.textContent = "Copied"; c.hidden = false;
  });
  window.addEventListener("pagehide", () => { send({ type: "stop" }); });
}
init();
