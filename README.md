# Tripwire

**An AI agent that investigates a suspicious message or phone call the way a security analyst would, then tells you in plain words what it found and what to do.**

ForgeHacks December 2026 · Track: AI + Cybersecurity · Built December 26 to 27, 2026

![Tripwire home page](docs/screenshots/home.png)

**Live demo:** _add the deployed link here_

## What it does

- **Check a message.** Paste text or upload a screenshot. Tripwire opens the links in a locked-down browser, follows every redirect, checks how old the website is and its certificate, catches look-alike brand names (`paypa1`), reads QR codes, and scans the wording. Each check appears live as it finishes.
- **Live call guard.** Put a suspicious call on speaker. Over a WebSocket, the conversation is re-scored after every sentence and an alert fires the moment the caller asks for gift cards, a code or remote access. Demo calls are built in, no microphone needed.
- **A verdict you can check.** Score, reasons, scam type with a short "how this scam works", what to do now, and a report you can copy, download or print.
- **Honest about unknowns.** A check that could not run is shown as unknown, never as safe.

| Live call guard | Live investigation | Result |
|---|---|---|
| ![live call](docs/screenshots/live-call-alert.png) | ![live](docs/screenshots/live-investigation.png) | ![result](docs/screenshots/result-scam.png) |

## How it works

![architecture](docs/architecture.png)

1. An AI step (Gemini) reads the message: claimed sender, brands, payment asks, and which of 10 fixed manipulation tactics it uses. Links, numbers and emails come from pattern matching, so the AI cannot invent or drop them.
2. Evidence tools run in parallel, each isolated with a timeout: redirect tracer (SSRF-safe), website age (RDAP), certificate, look-alike brands, wording rules, QR codes.
3. A scoring engine turns signals into a 0 to 100 evidence score. Every point traces to a named finding.
4. An AI analyst reads the message together with that evidence and gives its own risk. It can only raise the score, never lower it, so a message cannot talk its way to "safe".
5. Fixed rules name the scam type. An explainer writes the summary, never sees the message text, and is checked or replaced by a template.

## Results, honestly

120 hand-written messages in three sets, compared with a plain "ask the same model" prompt (details in [`benchmark/RESULTS.md`](benchmark/RESULTS.md)). On the fresh set, written after the design was fixed:

| Fresh set (36 messages) | Scams caught | Legitimate wrongly flagged |
|---|---|---|
| Tripwire (checks + AI analyst) | 18 of 18 | 1 of 18 |
| Tripwire, fixed checks alone | 16 of 18 | 1 of 18 |
| Tripwire with no AI | 10 of 18 | 1 of 18 |
| Plain LLM prompt | 18 of 18 | 1 of 14 answered |

A plain prompt is a strong detector, and Tripwire ends level with it, not ahead. What Tripwire adds is evidence you can check, an explanation for every point, a verdict a message cannot talk down, and graceful behaviour when the AI is down. Limits: small hand-written sets; the analyst's weighting was chosen while looking at the first two sets; the free model quota ran out near the end of the fresh run. The live call guard was tested only on scripted calls.

## Privacy and security

- Message text goes to Google's Gemini (and Groq as a fallback) to be read, and links are opened from the server. The page says so. Nothing from users is stored.
- Links go through an SSRF guard: private, loopback and cloud-metadata addresses are refused at connect time.
- Server output is shown as plain text, never HTML, under a strict Content-Security-Policy. Uploads are checked by their bytes. Rate, daily and concurrency limits apply.

## AI assistance disclosure

Built with an AI coding assistant (Kiro), as the rules allow. Started on December 26, 2026. The author directed the idea, scope and decisions. Gemini and Groq models run inside the product (reading, analyst and explanation steps only).

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env        # add GEMINI_API_KEY (and optionally GROQ_API_KEY)
uvicorn app.main:app --reload    # http://localhost:8000
pytest                           # 487 tests, no network or key needed
```

Docker and Render files are included. Set the keys in the host's dashboard, never in the repo. Set `TRIPWIRE_TRUST_PROXY=1` behind a proxy you control.

**Stack:** Python 3.11, FastAPI (HTTP, streaming, WebSockets), httpx, Pydantic; plain HTML, CSS and JavaScript; Gemini, with Groq-hosted models and Gemma as fallbacks; zxing-cpp and Pillow for QR codes; no database.

**Limits:** English only; about 45 known brands; live call guard needs Chrome or Edge speech recognition; a new real business can look "young" on website age. Tripwire gives a risk assessment, not a guarantee.
