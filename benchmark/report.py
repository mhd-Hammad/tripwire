"""Turn the result files into benchmark/RESULTS.md (python -m benchmark.report)."""

import json
from pathlib import Path

HERE = Path(__file__).parent
NAMES = {"tripwire": "Tripwire", "tripwire_noai": "Tripwire without the AI reading step", "llm_only": "Plain LLM prompt (same model)"}


def pct(x):
    return "n/a" if x is None else f"{x * 100:.0f}%"


def table(summary: dict, key: str) -> str:
    lines = ["| System | Scams caught | Legitimate wrongly flagged | Precision | Accuracy | Missed scams | False alarms |", "|---|---|---|---|---|---|---|"]
    for sys_key, label in NAMES.items():
        c = summary[sys_key][key]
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
    md = f"""# Benchmark results

Generated {held['generated_at']} with model `{held['model']}`. Messages are hand-written for this project; see the limits at the end.

"Scams caught" counts a message as flagged when the verdict is *suspicious* or *scam*. Stricter numbers (scam only) are in the JSON files.

## Held-out set ({held['dataset']['messages']} messages: {held['dataset']['scams']} scams, {held['dataset']['legitimate']} legitimate)

Written after the rules and weights were tuned. Nothing was changed after seeing these results.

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

- A plain LLM prompt is a strong baseline. On the held-out set it scored higher than Tripwire. Tripwire's value is not a higher score: it shows its evidence (real link, website-age and certificate checks), explains each point of the score, keeps working at reduced strength without the AI step, and never lets a model's opinion alone decide.
- Tripwire misses scams that rely only on emotional persuasion with no link, brand or payment demand (romance and fake renewal messages in the held-out set).
- Small sample: 84 messages in total. A single message moves recall by about 3 to 8 points. Differences of one or two messages are noise.
- The messages were written by the builders, in English, and are not a random sample of real scams.
- The plain-prompt baseline is one simple prompt. A tuned prompt or a bigger model could do better.
"""
    (HERE / "RESULTS.md").write_text(md)
    print("wrote", HERE / "RESULTS.md")


if __name__ == "__main__":
    main()
