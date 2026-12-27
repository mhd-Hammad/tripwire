"""Run Tripwire and two comparison systems over the benchmark messages.

  python -m benchmark.run            full run, writes benchmark/results.json
  python -m benchmark.run --limit 6  quick smoke test

Systems compared (all on the same messages, same model for anything AI):
  tripwire          the full pipeline: AI reading step, real link checks, rules, scoring, AI analyst
  tripwire_evidence the same run, scored from the fixed checks alone (before the AI analyst's opinion)
  tripwire_noai   the same pipeline with the AI reading step switched off (patterns, rules and link checks only)
  llm_only        one prompt to the same Gemini model: "is this a scam?"

Responses are cached on disk (TRIPWIRE_CACHE) so an interrupted run resumes cheaply.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

os.environ.setdefault("TRIPWIRE_CACHE", "1")
os.environ.setdefault("TRIPWIRE_CACHE_TTL_S", str(7 * 24 * 3600))
os.environ.setdefault("TRIPWIRE_CACHE_PATH", ".cache/benchmark.sqlite")

from app.config import Settings  # noqa: E402
from app.llm import LLMClient, LLMError  # noqa: E402
from app.pipeline.analyze import analyze  # noqa: E402
from benchmark import data as dev_data, fresh as fresh_data, heldout as heldout_data  # noqa: E402

MODEL = ("gemini-3.5-flash-lite",)
OUT = Path(__file__).parent / "results.json"
VERDICTS = {"scam", "suspicious", "likely_safe"}

BASELINE_PROMPT = (
    "You are a scam detection assistant. Decide whether the message below is a scam.\n"
    'Reply with one JSON object only: {"verdict": "scam" | "suspicious" | "likely_safe"}\n\n'
    "<message>\n{text}\n</message>"
)


class NoAI:
    """Stands in for the model so only the fixed layers run."""

    async def generate(self, *a, **k):
        raise LLMError("AI step disabled for this comparison")


def parse_verdict(raw: str) -> str | None:
    try:
        data = json.loads(raw[raw.find("{"): raw.rfind("}") + 1])
        v = str(data.get("verdict", "")).strip().lower().replace(" ", "_")
        return v if v in VERDICTS else None
    except (ValueError, AttributeError):
        return None


async def run_one(idx: int, label: str, family: str, text: str, client: LLMClient, sem: asyncio.Semaphore) -> dict:
    row: dict = {"id": idx, "label": label, "family": family, "text": text}
    async with sem:
        t = time.time()
        try:
            v = await analyze(client, text=text, with_explanation=False)
            row["tripwire"] = {"verdict": v.verdict, "score": v.score, "confidence": v.confidence,
                               "reasons": [r.code for r in v.reasons], "type": v.scam_type.id if v.scam_type else None,
                               "degraded": v.claims.degraded, "evidence_score": v.evidence_score,
                               "analyst_risk": v.analyst.risk if v.analyst else None}
            es = v.evidence_score if v.evidence_score is not None else v.score
            row["tripwire_evidence"] = {"verdict": "scam" if es >= 70 else "suspicious" if es >= 35 else "likely_safe", "score": es}
        except Exception as exc:  # noqa: BLE001
            row["tripwire"] = {"error": type(exc).__name__}
        row["seconds"] = round(time.time() - t, 1)

        try:
            v = await analyze(NoAI(), text=text, with_explanation=False)
            row["tripwire_noai"] = {"verdict": v.verdict, "score": v.score, "reasons": [r.code for r in v.reasons]}
        except Exception as exc:  # noqa: BLE001
            row["tripwire_noai"] = {"error": type(exc).__name__}

        try:
            res = await client.generate(BASELINE_PROMPT.replace("{text}", text), models=MODEL)
            verdict = parse_verdict(res.text)
            row["llm_only"] = {"verdict": verdict} if verdict else {"error": "unparseable"}
        except Exception as exc:  # noqa: BLE001
            row["llm_only"] = {"error": type(exc).__name__}
    print(f"[{idx + 1:02d}] {label:5} {family:15} tripwire={row['tripwire'].get('verdict', 'ERR'):11} "
          f"noai={row['tripwire_noai'].get('verdict', 'ERR'):11} llm_only={row['llm_only'].get('verdict', 'ERR'):11}", flush=True)
    return row


def confusion(rows: list[dict], system: str, flagged: set[str]) -> dict | None:
    used = [r for r in rows if "verdict" in r.get(system, {})]
    if not used:
        return None
    tp = sum(1 for r in used if r["label"] == "scam" and r[system]["verdict"] in flagged)
    fn = sum(1 for r in used if r["label"] == "scam" and r[system]["verdict"] not in flagged)
    fp = sum(1 for r in used if r["label"] == "legit" and r[system]["verdict"] in flagged)
    tn = sum(1 for r in used if r["label"] == "legit" and r[system]["verdict"] not in flagged)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    return {"n": len(used), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": prec, "recall": rec, "f1": f1,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "accuracy": (tp + tn) / len(used), "errors": len(rows) - len(used)}


def summarize(rows: list[dict]) -> dict:
    out: dict = {}
    for system in ("tripwire", "tripwire_evidence", "tripwire_noai", "llm_only"):
        out[system] = {
            "flagged_scam_or_suspicious": confusion(rows, system, {"scam", "suspicious"}),
            "only_scam": confusion(rows, system, {"scam"}),
        }
    families: dict = {}
    for r in rows:
        if r["label"] != "scam":
            continue
        f = families.setdefault(r["family"], {"n": 0})
        f["n"] += 1
        for system in ("tripwire", "tripwire_evidence", "tripwire_noai", "llm_only"):
            v = r.get(system, {}).get("verdict")
            f[system] = f.get(system, 0) + (1 if v in ("scam", "suspicious") else 0)
    out["scam_families_caught"] = families
    return out


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--concurrency", type=int, default=3)
    ap.add_argument("--set", choices=["dev", "heldout", "fresh"], default="dev", help="dev: used while tuning; heldout: written after tuning")
    args = ap.parse_args()
    logging.disable(logging.CRITICAL)

    settings = dataclasses.replace(Settings.from_env(), total_timeout_s=240.0, cache_enabled=True)
    client = LLMClient(settings)
    messages = {"dev": dev_data.MESSAGES, "heldout": heldout_data.MESSAGES, "fresh": fresh_data.MESSAGES}[args.set]
    items = list(enumerate(messages))
    if args.limit:
        # keep the smoke test balanced between scams and legitimate messages
        scams = [i for i in items if i[1][0] == "scam"][: args.limit // 2]
        legit = [i for i in items if i[1][0] == "legit"][: args.limit - args.limit // 2]
        items = scams + legit
    sem = asyncio.Semaphore(args.concurrency)
    started = time.time()
    rows = await asyncio.gather(*(run_one(i, lab, fam, txt, client, sem) for i, (lab, fam, txt) in items))
    await client.aclose()

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset": {"messages": len(rows), "scams": sum(r["label"] == "scam" for r in rows), "legitimate": sum(r["label"] == "legit" for r in rows)},
        "set": args.set,
        "model": MODEL[0],
        "seconds": round(time.time() - started),
        "summary": summarize(rows),
        "rows": sorted(rows, key=lambda r: r["id"]),
    }
    path = {"dev": OUT, "heldout": OUT.with_name("results_heldout.json"), "fresh": OUT.with_name("results_fresh.json")}[args.set]
    if args.limit:
        path = OUT.with_name("results_smoke.json")
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False))
    print("wrote", path)
    for system, s in result["summary"].items():
        if system == "scam_families_caught":
            continue
        c = s["flagged_scam_or_suspicious"]
        print(f"{system:14} flagged: recall={c['recall']:.2f} precision={c['precision']:.2f} fpr={c['false_positive_rate']:.2f} acc={c['accuracy']:.2f} (errors {c['errors']})")


if __name__ == "__main__":
    asyncio.run(main())
