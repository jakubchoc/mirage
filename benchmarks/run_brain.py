"""Benchmark the analyst brain on a fixed incident set, for one backend.

Same incidents for every backend, so the comparison is apples to apples. Point
MIRAGE_LLM_BASE / MIRAGE_LLM_MODEL (and MIRAGE_LLM_KEY for a hosted API) at a
backend, or leave them unset for the deterministic heuristic baseline, then label
the run:

    python benchmarks/run_brain.py heuristic
    MIRAGE_LLM_BASE=http://127.0.0.1:1234/v1 MIRAGE_LLM_MODEL=qwen3.6-35b-a3b \
        python benchmarks/run_brain.py qwen-local

It writes benchmarks/results/<label>.json; benchmarks/compare.py turns all of
them into the comparison guide.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mirage import Engine, Responder, assess, learn, load_or_create
from mirage.ingest import read_all
from mirage.llm import from_env

ROOT = Path(__file__).resolve().parent.parent
CAPTURE = ROOT / "experiments" / "layer0" / "capture_real.jsonl"
RESULTS = Path(__file__).resolve().parent / "results"
SAMPLE = 4  # how many flagged incidents to assess, fixed across backends


def sample_incidents(borderline: bool):
    records = read_all(str(CAPTURE))
    engine = Engine(responder=Responder(learn(records), load_or_create()))
    for record in records:
        engine.add(record)
    flagged = [incident for incident in engine.incidents() if incident.detection.verdict.is_attacker]
    # Strongest: clear-cut attacks every model agrees on. Borderline: the weakest
    # signals near the decision thresholds, where judgment (and divergence) shows.
    flagged.sort(key=lambda incident: incident.detection.verdict.score, reverse=not borderline)
    return flagged[:SAMPLE]


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: python benchmarks/run_brain.py <label> [--borderline]")
    label = sys.argv[1]
    borderline = "--borderline" in sys.argv[2:]
    llm = from_env()
    rows = []
    for incident in sample_incidents(borderline):
        start = time.time()
        assessment = assess(incident, llm)
        rows.append({
            "actor": incident.detection.actor,
            "mode": incident.detection.verdict.mode,
            "rule_stance": incident.response.label,
            "latency_s": round(time.time() - start, 1),
            "source": assessment.source,
            "stance": assessment.stance,
            "diverged": assessment.stance != incident.response.label,
            "confidence": assessment.confidence,
            "summary": assessment.summary,
            "intent": assessment.intent,
            "recommendation": assessment.recommendation,
        })
    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"{label}.json"
    out.write_text(json.dumps({"label": label, "model": llm.model if llm else "heuristic",
                               "sample": "borderline" if borderline else "strongest",
                               "rows": rows}, indent=2), encoding="utf-8")
    fell_back = sum(row["source"] == "heuristic" for row in rows)
    average = sum(row["latency_s"] for row in rows) / len(rows)
    print(f"{label}: {len(rows)} incidents, {fell_back} fell back, avg {average:.1f}s -> {out}")


if __name__ == "__main__":
    main()
