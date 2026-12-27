# Devpost submission text (copy and paste)

**Project title:** Tripwire

**Tagline (short description):** An AI agent that investigates a suspicious message like a security analyst: it follows the links, checks the website and the wording, and tells you in plain words what it found.

**Track:** AI + Cybersecurity

**Links to add:** live demo (deployed link), GitHub repository https://github.com/mhd-Hammad/tripwire , demo video (YouTube, 3 minutes or less)

---

## Problem statement and target users

Scam messages are written to be believed: a bank alert, a parcel fee, a boss who needs gift cards, a QR code on a parking notice. The people who get hurt most are rushed, tired or less comfortable with technology, such as older relatives, students, new migrants and anyone who is simply having a bad day. Existing checkers mostly give a bare score or a chatbot's opinion, so a person cannot tell why a message is risky or what to do next.

Tripwire is for anyone holding a message or a phone call they are unsure about. They paste a message, upload a screenshot, or put a call on speaker and get an answer they can understand and check. Voice scams are the case where there is no time to paste anything.

## Technical approach and how we used AI

Tripwire is a pipeline where AI is used for what it is good at and kept out of the decision.

1. **AI reading step (Gemini).** The model extracts who the message claims to be, brands, payment requests and key claims, and ticks boxes from a fixed list of 10 manipulation tactics. Links, phone numbers and emails come from pattern matching, so the model can neither drop nor invent them. The message is treated as untrusted data.
2. **Real investigation, in parallel and shown live.** A redirect tracer follows every hop through an SSRF-safe HTTP client that refuses private and internal addresses. A registry (RDAP) lookup finds website age. A TLS check inspects the certificate. A look-alike detector catches `paypa1`, mixed alphabets and brands hidden in the address, and compares the link with who the message claims to be. Fixed rules scan the wording. QR codes in screenshots are decoded and their links get the same checks.
3. **Scoring engine, no AI.** Each signal has a weight, weights combine as independent evidence into a 0 to 100 evidence score, and every point traces back to a named finding. If links cannot be checked, the verdict is never "likely safe": unknown is not treated as safe.
3b. **AI analyst (Gemini).** A model reads the message, as untrusted data, together with the findings of the real checks (website age, certificate, where the link really goes, brand mismatch) and returns its own risk judgement and reasons. It is a second witness: its opinion counts only above the midpoint and can only add to the evidence score, never lower it, so a hidden instruction in a message cannot talk the result down. The result page shows the fixed score, the analyst's score and the combined score.
4. **Scam type**, chosen by fixed rules, with a short explanation of how that scam works.
5. **Live call guard (real time).** A WebSocket streams the conversation, as text from the browser's speech recognition, to the server. After every sentence the whole call is re-scored with the same fixed rules and scoring table, so the risk climbs as the caller reveals what they want, and a new high-risk finding raises an alert at once ("They asked for gift cards. Hang up."). An AI pass every few seconds adds manipulation tactics. No audio reaches our server and nothing is stored. Checked on scripted calls and a mocked microphone only.
6. **Explainer (Gemini).** It never sees the message text, cannot change the verdict, and its output is validated (no links, no "this is safe" for a scam). If anything fails, a fixed template is used, so an explanation always exists.

Engineering: Python and FastAPI, a streaming endpoint that shows each check as it finishes, a Gemini client with rate limiting, retry and model fallback, strict input checks, abuse limits, a strict content-security policy, and 472 automated tests.

**Benchmark, with honest results.** We wrote 120 messages in three sets (scams, and tricky legitimate ones such as bank alerts, 2FA codes and invoices) and compared Tripwire with a plain "ask the same model" prompt. The fixed checks alone were not enough: on our held-out set they caught 10 of 12 scams and missed the ones that rely on persuasion alone (romance, fake renewals), while a plain prompt caught all of them. So we added the AI analyst that reads the message together with the real evidence. On a **fresh set of 36 messages written after the design was fixed**, Tripwire caught 18 of 18 scams with 1 false alarm in 18, level with the plain prompt (18 of 18, 1 false alarm). Honest limits: the analyst's weighting was chosen while looking at the first two sets, the sets are small and hand-written, and the free model quota ran out near the end of the fresh run (the baseline failed on 4 messages, the analyst on 2). So Tripwire does not beat a plain prompt on score. What it adds is evidence you can check, an explanation for every point, a verdict a message cannot talk down, and graceful behavior when the AI is unavailable. Full tables and limits are in benchmark/RESULTS.md.

## How the solution creates real-world impact

- A person gets a clear verdict, the reasons in plain language, and specific safety steps, for example "do not pay, contact your bank, report to 7726".
- The evidence shows how scammers work (new website, look-alike name, hidden QR link), which teaches people to spot the next one.
- A copyable, downloadable, printable report makes it easier to file a complaint.
- Privacy by design: no messages are stored, the page says plainly that text goes to Google's Gemini API, and built-in examples let people try it without sharing anything real.

## What was built during the hackathon

Everything. The project was started on December 26, 2026 and built entirely during the hackathon period. It was built with the help of an AI coding assistant (Kiro), as the rules allow, and uses Google Gemini models at run time.

## Built with

Python, FastAPI, WebSockets, Web Speech API, Uvicorn, httpx, Pydantic, Google Gemini API, Gemma, zxing-cpp, Pillow, HTML, CSS, JavaScript, pytest, Docker, Render.

## Known limits

English only. About 45 well-known brands. Live call guard depends on browser speech recognition (Chrome or Edge), works on text only, and has been tested on scripted calls, not real recordings. No voice notes. Small, hand-written benchmark. A new real business can look young on website age, so age is one signal among many. Tripwire gives a risk assessment, not a guarantee.
