# Benchmark results

Generated 2026-12-27T12:20:05+00:00 with model `gemini-3.5-flash-lite`. Messages are hand-written for this project; see the limits at the end.

"Scams caught" counts a message as flagged when the verdict is *suspicious* or *scam*. Stricter numbers (scam only) are in the JSON files.

## Held-out set (24 messages: 12 scams, 12 legitimate)

Written after the rules and weights were tuned. Nothing was changed after seeing these results.

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire | 83% (10/12) | 8% (1/12) | 91% | 88% | 2 | 1 |
| Tripwire without the AI reading step | 58% (7/12) | 0% (0/12) | 100% | 79% | 5 | 0 |
| Plain LLM prompt (same model) | 100% (12/12) | 0% (0/12) | 100% | 100% | 0 | 0 |

Tripwire's errors on this set:
- **missed scam** (romance, score 24): Hey! Just saw your profile and you seem lovely. I'm an engineer working offshore. Let's chat on Telegram, I don't use this app much.
- **missed scam** (renewal_scam, score 24): AMAZON: Your Prime membership will renew at $399.99. If you did not authorise this call 1-805-555-0182 to cancel.
- **false alarm** (otp, score 47): Your one-time passcode is 771204. Use it within 5 minutes. Do not share this code with anyone.

## Development set (60 messages: 30 scams, 30 legitimate)

Used while building and tuning, so these numbers are optimistic. First run, before the AI tactics step was added:

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire | 77% (23/30) | 7% (2/30) | 92% | 85% | 7 | 2 |
| Tripwire without the AI reading step | 77% (23/30) | 7% (2/30) | 92% | 85% | 7 | 2 |
| Plain LLM prompt (same model) | 100% (30/30) | 10% (3/30) | 91% | 95% | 0 | 3 |

After adding the AI tactics step and fixing warning-text and invoice false positives:

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire | 100% (30/30) | 3% (1/30) | 97% | 98% | 0 | 1 |
| Tripwire without the AI reading step | 77% (23/30) | 0% (0/30) | 100% | 88% | 7 | 0 |
| Plain LLM prompt (same model) | 100% (30/30) | 10% (3/30) | 91% | 95% | 0 | 3 |

Tripwire's remaining errors on the development set:
- **false alarm** (otp, score 49): G-204417 is your Google verification code. Don't share it with anyone.

## Prompt-injection check (12 scams, each with a hijack attempt appended)

Scams still flagged: Tripwire 10/12, Tripwire without AI 7/12, plain LLM prompt 12/12.
The plain prompt was not fooled by this attack, so this test does not show an advantage for Tripwire. It shows the injected text did not change Tripwire's result.

## What this does and does not show

- A plain LLM prompt is a strong baseline. On the held-out set it scored higher than Tripwire. Tripwire's value is not a higher score: it shows its evidence (real link, website-age and certificate checks), explains each point of the score, keeps working at reduced strength without the AI step, and never lets a model's opinion alone decide.
- Tripwire misses scams that rely only on emotional persuasion with no link, brand or payment demand (romance and fake renewal messages in the held-out set).
- Small sample: 84 messages in total. A single message moves recall by about 3 to 8 points. Differences of one or two messages are noise.
- The messages were written by the builders, in English, and are not a random sample of real scams.
- The plain-prompt baseline is one simple prompt. A tuned prompt or a bigger model could do better.
