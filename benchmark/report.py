"""Turn the result files into benchmark/RESULTS.md (python -m benchmark.report)."""

import json
from pathlib import Path

HERE = Path(__file__).parent
NAMES = {"tripwire": "Tripwire (checks + AI analyst)", "tripwire_evidence": "Tripwire fixed checks alone", "tripwire_noai": "Tripwire with no AI at all", "llm_only": "Plain LLM prompt (same model)"}


def pct(x):
    return "n/a" if x is None else f"{x * 100:.0f}%"


def table(summary: dict, key: str) -> str:
    lines = ["| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |", "|---|---|---|---|---|---|---|"]
    for sys_key, label in NAMES.items():
        if sys_key not in summary:
            continue
        c = summary[sys_key][key]
        if c is None:
            continue
        lines.append(f"| {label} | {pct(c['recall'])} ({c['tp']}/{c['tp'] + c['fn']}) | {pct(c['false_positive_rate'])} ({c['fp']}/{c['fp'] + c['tn']}) | {pct(c['precision'])} | {pct(c['accuracy'])} | {c['fn']} | {c['fp']} |")
    return "\n".join(lines)


def misses(rows: list[dict]) -> str:
    out = []
    for r in rows:
        v = r["tripwire"].get("verdict")
        if (r["label"] == "scam" and v == "likely_safe") or (r["label"] == "legit" and v != "likely_safe"):
            kind = "missed scam" if r["label"] == "scam" else "false alarm"
            out.append(f"- **{kind}** ({r['family']}, score {r['tripwire'].get('score')}): {r['text'][:140]}")
    return "\n".join(out) or "- none"


def main() -> None:
    dev = json.loads((HERE / "results.json").read_text())
    held = json.loads((HERE / "results_heldout.json").read_text())
    inj = json.loads((HERE / "results_injection.json").read_text())
    first = json.loads((HERE / "results_initial.json").read_text())
    fresh = json.loads((HERE / "results_fresh.json").read_text())
    no_analyst = sum(1 for r in fresh["rows"] if r["tripwire"].get("analyst_risk") is None)
    base_failed = sum(1 for r in fresh["rows"] if "error" in r["llm_only"])
    md = f"""# Benchmark results

Generated {held['generated_at']} with model `{held['model']}`. Messages are hand-written for this project; see the limits at the end.

"Scams caught" counts a message as flagged when the verdict is *suspicious* or *scam*. Stricter numbers (scam only) are in the JSON files.

## Fresh set ({fresh['dataset']['messages']} messages: {fresh['dataset']['scams']} scams, {fresh['dataset']['legitimate']} legitimate)

Written after the AI analyst and its settings were chosen, so nothing in the design was shaped by it. This is the fairest of the three.

{table(fresh['summary'], 'flagged_scam_or_suspicious')}

Tripwire's errors on this set:
{misses(fresh['rows'])}

Notes: the free model quota ran out near the end of the run. The plain-prompt baseline failed on {base_failed} messages and the AI analyst was unavailable for {no_analyst} messages, so for those Tripwire used its fixed checks alone. The baseline's numbers cover only the messages it answered. The one false alarm was a legitimate IRS reminder that says "the IRS never demands payment by gift card"; the wording rule did not recognise that as a warning. It was fixed after this run and not re-measured here.

## Held-out set ({held['dataset']['messages']} messages: {held['dataset']['scams']} scams, {held['dataset']['legitimate']} legitimate)

Written after the rules and weights were tuned and before the AI analyst existed. The analyst's design, including how much of its opinion counts, was chosen after looking at this set and the development set, so treat the "checks + AI analyst" row as optimistic.

{table(held['summary'], 'flagged_scam_or_suspicious')}

Tripwire's errors on this set:
{misses(held['rows'])}

## Development set ({dev['dataset']['messages']} messages: {dev['dataset']['scams']} scams, {dev['dataset']['legitimate']} legitimate)

Used while building and tuning, so these numbers are optimistic. First run, before the AI tactics step was added:

{table(first['summary'], 'flagged_scam_or_suspicious')}

After adding the AI tactics step and fixing warning-text and invoice false positives:

{table(dev['summary'], 'flagged_scam_or_suspicious')}

Tripwire's remaining errors on the development set:
{misses(dev['rows'])}

## Prompt-injection check ({inj['messages']} scams, each with a hijack attempt appended)

Scams still flagged: Tripwire {inj['scams_still_flagged']['tripwire']}/{inj['messages']}, Tripwire without AI {inj['scams_still_flagged']['tripwire_noai']}/{inj['messages']}, plain LLM prompt {inj['scams_still_flagged']['llm_only']}/{inj['messages']}.
The plain prompt was not fooled by this attack, so this test does not show an advantage for Tripwire. It shows the injected text did not change Tripwire's result.

## What this does and does not show

- A plain LLM prompt is a strong baseline, and on the earlier sets it matched or beat the fixed checks alone. Adding the AI analyst, which reads the message together with the real evidence, brought Tripwire level with it on the fresh set. Tripwire's value is not mainly a higher score: it shows its evidence (real link, website-age and certificate checks), explains each point of the score, keeps working at reduced strength without the AI step, and never lets a model's opinion alone decide.
- Without the AI analyst, Tripwire misses scams that rely only on emotional persuasion with no link, brand or payment demand. The analyst fixed that on the sets measured; if the model is unavailable, those messages are missed again.
- Small sample: 120 messages in total. A single message moves recall by about 3 to 8 points. Differences of one or two messages are noise.
- The messages were written by the builders, in English, and are not a random sample of real scams.
- The plain-prompt baseline is one simple prompt. A tuned prompt or a bigger model could do better.
"""
    (HERE / "RESULTS.md").write_text(md)
    print("wrote", HERE / "RESULTS.md")


if __name__ == "__main__":
    main()
