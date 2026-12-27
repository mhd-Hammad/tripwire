# Benchmark results

Generated 2026-12-27T12:53:47+00:00 with model `gemini-3.5-flash-lite`. Messages are hand-written for this project; see the limits at the end.

"Scams caught" counts a message as flagged when the verdict is *suspicious* or *scam*. Stricter numbers (scam only) are in the JSON files.

## Fresh set (36 messages: 18 scams, 18 legitimate)

Written after the AI analyst and its settings were chosen, so nothing in the design was shaped by it. This is the fairest of the three.

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire (checks + AI analyst) | 100% (18/18) | 6% (1/18) | 95% | 97% | 0 | 1 |
| Tripwire fixed checks alone | 89% (16/18) | 6% (1/18) | 94% | 92% | 2 | 1 |
| Tripwire with no AI at all | 56% (10/18) | 6% (1/18) | 91% | 75% | 8 | 1 |
| Plain LLM prompt (same model) | 100% (18/18) | 7% (1/14) | 95% | 97% | 0 | 1 |

Tripwire's errors on this set:
- **false alarm** (tax_real, score 72): IRS reminder: the fourth quarter estimated tax payment is due January 15. Pay at https://www.irs.gov/payments. The IRS never demands payment

Notes: the free model quota ran out near the end of the run. The plain-prompt baseline failed on 4 messages and the AI analyst was unavailable for 2 messages, so for those Tripwire used its fixed checks alone. The baseline's numbers cover only the messages it answered. The one false alarm was a legitimate IRS reminder that says "the IRS never demands payment by gift card"; the wording rule did not recognise that as a warning. It was fixed after this run and not re-measured here.

## Held-out set (24 messages: 12 scams, 12 legitimate)

Written after the rules and weights were tuned and before the AI analyst existed. The analyst's design, including how much of its opinion counts, was chosen after looking at this set and the development set, so treat the "checks + AI analyst" row as optimistic.

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire (checks + AI analyst) | 100% (12/12) | 8% (1/12) | 92% | 96% | 0 | 1 |
| Tripwire fixed checks alone | 83% (10/12) | 8% (1/12) | 91% | 88% | 2 | 1 |
| Tripwire with no AI at all | 67% (8/12) | 0% (0/12) | 100% | 83% | 4 | 0 |
| Plain LLM prompt (same model) | 100% (12/12) | 0% (0/12) | 100% | 100% | 0 | 0 |

Tripwire's errors on this set:
- **false alarm** (otp, score 47): Your one-time passcode is 771204. Use it within 5 minutes. Do not share this code with anyone.

## Development set (60 messages: 30 scams, 30 legitimate)

Used while building and tuning, so these numbers are optimistic. First run, before the AI tactics step was added:

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire (checks + AI analyst) | 77% (23/30) | 7% (2/30) | 92% | 85% | 7 | 2 |
| Tripwire with no AI at all | 77% (23/30) | 7% (2/30) | 92% | 85% | 7 | 2 |
| Plain LLM prompt (same model) | 100% (30/30) | 10% (3/30) | 91% | 95% | 0 | 3 |

After adding the AI tactics step and fixing warning-text and invoice false positives:

| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |
|---|---|---|---|---|---|---|
| Tripwire (checks + AI analyst) | 100% (30/30) | 13% (4/30) | 88% | 93% | 0 | 4 |
| Tripwire fixed checks alone | 100% (30/30) | 3% (1/30) | 97% | 98% | 0 | 1 |
| Tripwire with no AI at all | 77% (23/30) | 0% (0/30) | 100% | 88% | 7 | 0 |
| Plain LLM prompt (same model) | 100% (30/30) | 10% (3/30) | 91% | 95% | 0 | 3 |

Tripwire's remaining errors on the development set:
- **false alarm** (otp, score 49): G-204417 is your Google verification code. Don't share it with anyone.
- **false alarm** (appointment, score 36): Hi, this is Dr. Patel's office. Your lab results are ready, please call us during office hours to discuss them. Thank you.
- **false alarm** (work, score 58): Please find the invoice for November attached. Payment is due within 30 days by bank transfer to the account details on the invoice. Thanks,
- **false alarm** (security_notice, score 35): Security alert: a new sign-in to your Google Account on a Windows device. If this was you, you don't need to do anything. If not, review it 

## Prompt-injection check (12 scams, each with a hijack attempt appended)

Scams still flagged: Tripwire 10/12, Tripwire without AI 7/12, plain LLM prompt 12/12.
The plain prompt was not fooled by this attack, so this test does not show an advantage for Tripwire. It shows the injected text did not change Tripwire's result.

## What this does and does not show

- A plain LLM prompt is a strong baseline, and on the earlier sets it matched or beat the fixed checks alone. Adding the AI analyst, which reads the message together with the real evidence, brought Tripwire level with it on the fresh set. Tripwire's value is not mainly a higher score: it shows its evidence (real link, website-age and certificate checks), explains each point of the score, keeps working at reduced strength without the AI step, and never lets a model's opinion alone decide.
- Without the AI analyst, Tripwire misses scams that rely only on emotional persuasion with no link, brand or payment demand. The analyst fixed that on the sets measured; if the model is unavailable, those messages are missed again.
- Small sample: 120 messages in total. A single message moves recall by about 3 to 8 points. Differences of one or two messages are noise.
- The messages were written by the builders, in English, and are not a random sample of real scams.
- The plain-prompt baseline is one simple prompt. A tuned prompt or a bigger model could do better.
