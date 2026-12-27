# Demo video script (target 2:45, hard limit 3:00)

Record your screen with your voice (Loom, OBS, QuickTime or Windows Game Bar). 1080p, browser zoom 110 to 125 percent so text is readable. Upload to YouTube as Public or Unlisted and paste the link on Devpost. Open the live site 5 minutes before recording so the free server is awake.

Have these ready in tabs: the live site, `docs/architecture.png`, `benchmark/RESULTS.md` on GitHub, and the file `shots/parking.png` (a fake parking notice with a QR code; ask me to give you a copy if you need it, or use any screenshot).

## 0:00 to 0:20 Hook (face the home page)
"Everyone has had a message that felt off. A bank alert, a parcel fee, a boss who needs gift cards. Scam messages are written to be believed, and most checkers just give you a score or a chatbot's opinion. This is Tripwire. It investigates the message the way a security analyst would, and shows its work."

## 0:20 to 0:55 Live investigation
Click **Bank alert**, then **Investigate**. While the steps appear:
"It reads the message, then opens the link in a locked-down browser on our server, follows every redirect, checks how old the website is, checks the security certificate, and compares the name with real brands. Each check shows up here as it finishes. If something can't be checked, it says so. Unknown is never treated as safe."

## 0:55 to 1:25 The result
Scroll the result slowly.
"Here is the verdict and the score, and underneath, exactly why. It claims to be Chase, but the link is a look-alike name on a cheap domain. It names the kind of scam this resembles and how that scam works, then gives steps for what to do now, including where to report it. There is a report draft I can copy, download or print."

## 1:25 to 1:50 Screenshot with a QR code
Click **Check another message**, open **Upload screenshot**, choose the parking notice.
"It also reads screenshots. This fake parking fine hides its link inside a QR code. Tripwire decodes the code, follows the link like any other, and flags the scan-to-pay prompt."

## 1:50 to 2:20 Why it is not just a wrapper (show docs/architecture.png)
"The AI reads the message and writes the explanation, but it does not decide. Links, numbers and emails come from pattern matching, so the AI can't invent or drop them. The verdict comes from fixed scoring rules over real evidence, and every point traces to a finding. The explainer never even sees the message text, and its output is checked."

## 2:20 to 2:50 Honest results (show benchmark/RESULTS.md, the held-out table)
"We tested it on 84 hand-written messages, including tricky legitimate ones like two-factor codes and invoices. On our held-out set it caught 10 of 12 scams with one false alarm. A plain prompt to the same model scored higher, 12 of 12. So we are not claiming a better score. What Tripwire adds is evidence you can check, explanations, and a verdict that does not rest on a model's opinion alone. The first run also showed a real weakness, scams that rely on wording alone, and that is what led us to add the tactics step."

## 2:50 to 3:00 Close
"Nothing you submit is stored, and the page says plainly what is sent to Google. Tripwire: check it before you click. Thanks for watching."

## Tips
- If a step shows "Could not check" on the example links, that is expected: the example websites are made up, so the names do not exist. Say so in one sentence if you want.
- Do one practice run first. Keep the pace calm. Cut the video if it goes over 3:00.
