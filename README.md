# Tripwire

**An AI agent that investigates a suspicious message the way a security analyst would, then tells you in plain words what it found and what to do.**

ForgeHacks December 2026 · Track: AI + Cybersecurity · Built December 26 to 27, 2026

![Tripwire home page](docs/screenshots/home.png)

**Live demo:** _add the deployed link here_

Two ways to use it: **check a message** (paste text or upload a screenshot), or **Live call guard**, which listens to a suspicious phone call on speaker and warns you in real time. Tripwire does not just ask a chatbot "is this a scam?". It reads the message, opens the links in a locked-down browser on its own server, checks how old the website is and who vouches for it, compares names against real brands, and scans the wording. Fixed scoring rules turn those findings into an evidence score. Then an **AI analyst** reads the message together with that evidence and gives its own judgement. The analyst can only raise the risk, never lower it, so a message cannot talk its way to "safe". The AI also reads the message at the start and writes the explanation at the end.

## Why it exists

Scam messages are written to be believed. People who are tired, rushed or less used to technology get hurt most. Most checkers either give a bare score or a chatbot's opinion. Tripwire shows its work, so a person can see why a message is risky, and gets steps to protect themselves.

## What you get

| | |
|---|---|
| **Live call guard** | Real time, over a WebSocket: the browser turns the call into text, and after every sentence the whole conversation is scored again. The risk climbs as the caller reveals what they want, and an alert fires at once ("They asked for gift cards. Hang up."). Demo calls included, no microphone needed. |
| **Live investigation** | Each check appears as it finishes: links followed, website age, certificate, look-alike names, scam wording. |
| **Verdict with reasons** | Likely safe, suspicious or scam, a 0 to 100 score, and the specific findings behind it. |
| **Real checks, not guesses** | Redirect tracing, registry (RDAP) website age, TLS certificate checks and brand look-alike detection (`paypa1`, mixed alphabets, brand hidden in the address). |
| **Screenshots and QR codes** | Text is read from the image, and links inside QR codes get the same checks as typed links. |
| **Scam type** | Names the family (gift card, parcel fee, tech support, fake job, romance and so on) and explains how that scam works. |
| **What to do now** | Safety steps that follow from the findings, with where to report. |
| **Report draft** | A copyable, downloadable or printable report for a complaint. Built in the browser, nothing stored. |
| **Honest about unknowns** | A check that could not run is shown as unknown, never as safe. If links cannot be checked, the verdict is never "likely safe". |

| Live call guard | Live investigation | Result |
|---|---|---|
| ![live call](docs/screenshots/live-call-alert.png) | ![live](docs/screenshots/live-investigation.png) | ![result](docs/screenshots/result-scam.png) |

## How it works

![architecture](docs/architecture.png)

1. **AI reading step** (Gemini): who the message claims to be, brands, payment requests, and which of 10 fixed manipulation tactics it uses. Links, phone numbers and emails come from pattern matching instead, so the AI can neither drop nor invent them.
2. **Evidence tools**, in parallel, each isolated with a timeout: redirect tracer, website age, certificate, look-alike brands, message rules, QR codes, AI tactics.
3. **Scoring engine**: every signal has a weight and weights combine as independent evidence. Scam from 70, suspicious from 35. Every point traces back to a named signal.
4. **AI analyst** (Gemini): reads the message (as untrusted data) together with the findings of the real checks and returns its own risk figure and reasons. Its opinion counts only above the midpoint and only adds to the evidence score. Both numbers and the combined score are shown on the result page.
5. **Scam type**: fixed rules pick the family from the signals.
6. **Explainer** (Gemini): it never sees the message text, cannot change the verdict, and its output is checked (no links, no "this is safe" for a scam). If anything is off, a fixed template is used.

### Live call guard

`/live` opens a WebSocket (`/ws/live`). The browser's built-in speech recognition (Chrome and Edge) turns the call into text and sends **only text**: no audio reaches our server and nothing is stored. After each sentence the server re-scores the whole conversation with the same fixed rules and scoring table as the message checker, so the score climbs as the caller reveals more. A slower AI pass, at most every 7 seconds while the conversation grows, adds the manipulation tactics it notices. A new high-risk finding raises an alert once, with plain advice. At the end you get a summary, steps and a report draft. Safety limits: same-origin check, one live session per person, 15 minute and idle limits, rate limit and daily cap.

In a scripted tech-support demo the score goes 0, 76 (a fake virus alert, 8 seconds in), 89 (remote access), 98 (gift cards) and 99, with six alerts raised on the way, while a normal friend call raises none. The live mode was checked on scripted calls only; it has not been tested on real recorded calls, and speech recognition accuracy depends on the browser and the audio.

## How it is tested, and what the results say

485 automated tests, plus a benchmark of 120 hand-written messages in three sets (scams, and tricky legitimate ones such as bank alerts, 2FA codes and invoices) compared with a plain "ask the same model" baseline. Full tables, errors and limits are in [`benchmark/RESULTS.md`](benchmark/RESULTS.md).

| Fresh set (36 messages, written after the design was fixed) | Scams caught | Legitimate wrongly flagged |
|---|---|---|
| Tripwire (checks + AI analyst) | 18 of 18 | 1 of 18 |
| Tripwire, fixed checks alone | 16 of 18 | 1 of 18 |
| Tripwire with no AI at all | 10 of 18 | 1 of 18 |
| Plain LLM prompt, same model | 18 of 18 | 1 of 14 answered |

**What this means, honestly:** a plain prompt to a modern model is a strong detector, and so is Tripwire once its AI analyst weighs the real evidence: they are level on the fresh set. The honest story is how we got there. The fixed checks alone caught 16 of 18 on this set, 10 of 12 on the held-out set, and missed the scams that rely on persuasion alone. Adding the analyst fixed those, and because it can only add to the score, it did not make the system easier to fool. The analyst's design was chosen while looking at the first two sets, so only the fresh set is a fair test, and it is small: one message moves a number by 3 to 6 points. On the fresh set the free model quota ran out near the end, so the baseline failed on 4 messages and the analyst was unavailable for 2. Tripwire's extra value over a plain prompt is evidence you can check (real link, website-age and certificate checks), an explanation for every point, a verdict a message cannot talk down, and graceful behavior when the model is unavailable.

## Privacy and security

- Your message is sent to Google's Gemini API to be read, and its links are opened from the server. This is stated on the page. Do not submit personal details; use the built-in examples to try it.
- Tripwire stores no messages. Rate-limit counters and domain-age lookups live in memory only. An optional response cache for development is off by default.
- Links are fetched through an SSRF guard: the address is checked at connect time and private, loopback, cloud-metadata and tunnelled addresses are refused, so a scam link cannot aim the server at an internal network.
- Everything from the server is written to the page as plain text (never as HTML), links are shown as text, and a strict Content-Security-Policy blocks inline code.
- Uploads are checked by their bytes, with size limits. Abuse limits: per-client rate, daily cap, concurrency and time limits.

## AI assistance disclosure

Tripwire was built with the help of an AI coding assistant (Kiro), as the hackathon rules allow. The project is original work started on December 26, 2026. The idea, scope and decisions were directed by the author, and the AI assistant wrote and tested most of the code under that direction. The product uses Google's Gemini models at run time (the AI reading and explanation steps only).

## Run it yourself

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env        # then put your Gemini API key in .env
uvicorn app.main:app --reload
# open http://localhost:8000
pytest                      # 485 tests, no network or key needed
python -m benchmark.run --set heldout   # needs the key
```

Settings (environment variables): `GEMINI_API_KEY`, `GROQ_API_KEY` (optional second provider, used when Gemini is rate limited), `TRIPWIRE_RATE_PER_MINUTE`, `TRIPWIRE_DAILY_CAP`, `TRIPWIRE_MAX_CONCURRENT`, `TRIPWIRE_TRUST_PROXY` (set to 1 behind a proxy you control), `TRIPWIRE_CACHE` (development only).

Deploy: a `Dockerfile` and a Render blueprint (`render.yaml`) are included. Set `GEMINI_API_KEY` in the host's dashboard, never in the repo.

## Stack

Python 3.11, FastAPI (HTTP, NDJSON streaming and WebSockets), Uvicorn, httpx, Pydantic. Plain HTML, CSS and JavaScript for the page (no framework, no build step). Google Gemini API (Flash-Lite), with Groq-hosted models (Qwen, gpt-oss) and Gemma as fallbacks. zxing-cpp and Pillow for QR codes. No database. pytest for tests.

## Project layout

```
app/main.py            API, streaming endpoint, limits, security headers
app/llm/               Gemini client: rate limit, retry, fallback, timeout
app/net/safe_http.py   SSRF-safe HTTP client
app/live.py            live call guard (WebSocket session, alerts)
app/pipeline/          extractor, evidence tools, scoring, scam types, explainer, analyze
app/static/            the web page
benchmark/             messages, runner, results, report
tests/                 485 tests
```

## Limits

English only. Live call guard needs a browser with speech recognition (Chrome or Edge) and is only tested on scripted calls. Brand list covers about 45 well-known brands. Cannot analyze voice calls or voice notes. A new real business can look "young" on website age, so age is only one signal among many. Tripwire gives a risk assessment, not a guarantee.
