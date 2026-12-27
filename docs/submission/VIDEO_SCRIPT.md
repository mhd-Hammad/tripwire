# Demo video script (target 3:00 or a little under, hard limit 3:00)

Record your screen with your voice (Loom, OBS, QuickTime or Windows Game Bar). 1080p, browser zoom 110 to 125 percent so text is readable. Upload to YouTube as Public or Unlisted and paste the link on Devpost. Open the live site 5 minutes before recording so the free server is awake.

Have these ready in tabs: the live site (/ and /live), `docs/architecture.png`, `benchmark/RESULTS.md` on GitHub, and `docs/submission/parking-notice-qr.png` (a fake parking notice with a QR code).

## 0:00 to 0:20 Hook (face the home page, then click Live call guard)
"Everyone has had a message or a call that felt off. Scammers write them to be believed, and when it is a phone call you have no time to paste anything. This is Tripwire. It investigates the way a security analyst would, and it can do it live, during the call."

## 0:20 to 1:05 Live call guard (the highlight)
On /live choose **Tech support scam** and click **Play demo**. Talk over it, slowly:
"I put a suspicious call on speaker. Your browser turns the speech into text, and only the text is sent to Tripwire over a live connection. After every sentence it scores the whole call again. Watch the number. A fake virus alert, and it jumps. Now they want remote access. Now gift cards, and there is the alert: hang up. No audio leaves your browser and nothing is stored."
Point at: the transcript with highlighted words, the score rising, the red banner.

## 1:05 to 1:20 Summary
When the demo ends: "At the end I get a summary, what to do now, and a report draft."

## 1:20 to 2:00 Checking a message
Go to **Check a message**. Click **Short link**, then **Investigate**:
"For a message, it opens the link in a locked-down browser on our server and follows every redirect. This short link really redirects. It checks how old the website is and the certificate, looks for fake brand names, and compares the link with who the message claims to be. Each check shows up as it finishes. If something can't be checked it says so: unknown is never treated as safe."
Scroll the result: the verdict, the score, the reasons, the scam type card, what to do.

## 2:00 to 2:15 Screenshots with QR codes
Upload `docs/submission/parking-notice-qr.png`:
"Screenshots too. This fake parking fine hides its link in a QR code. Tripwire decodes it and investigates the link like any other."

## 2:15 to 2:35 Not just a wrapper (show docs/architecture.png)
"Real checks and fixed rules produce an evidence score. Then an AI analyst reads the message together with that evidence and gives its own opinion. It can raise the risk but never lower it, so a message can't talk its way to safe. Links and numbers come from pattern matching, so the AI can't invent them."

## 2:35 to 2:55 Honest results (show benchmark/RESULTS.md, held-out table)
"We tested 120 hand-written messages. The fixed checks alone missed scams that rely on persuasion, so we added the AI analyst. On a fresh set written after the design was fixed it caught 18 of 18 scams with one false alarm, level with a plain prompt to the same model. So we are not claiming a higher score. What Tripwire adds is evidence you can check and an explainable verdict."

## 2:55 to 3:00 Close
"Tripwire: check it before you click, and before you pay."

## Tips
- Do not use your real microphone in the video unless you have tried it first. The demo call is reliable, and it uses the same live connection and analysis.
- If a step shows "Could not check" on the example links, that is expected: the example websites are made up, so the names do not exist. Say so in one sentence if you want.
- Do one practice run first. Keep the pace calm. Cut the video if it goes over 3:00.
