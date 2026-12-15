"""Turn benchmarks/results/*.json into RESULTS.md — the model-choice guide.

Objective metrics only (latency, fallback rate, stance decisions, divergence from
the rule); the written assessments are kept verbatim in an appendix so a human can
judge quality, which no number captures.
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
DOC = HERE / "RESULTS.md"


def main() -> None:
    runs = [json.loads(path.read_text(encoding="utf-8")) for path in sorted(RESULTS.glob("*.json"))]
    if not runs:
        raise SystemExit("no results yet — run benchmarks/run_brain.py first")
    lines = [
        "# Brain model comparison",
        "",
        "Which model to point MIRAGE's analyst brain at. Every backend assessed the "
        "**same** fixed incidents (`benchmarks/run_brain.py`), so this is apples to "
        "apples. Numbers are objective; the written assessments in the appendix are "
        "where quality shows — read them.",
        "",
        "| model | assessments | avg latency | fell back | diverged from rule |",
        "| --- | --- | --- | --- | --- |",
    ]
    for run in runs:
        rows = run["rows"]
        fell = sum(row["source"] == "heuristic" for row in rows)
        diverged = sum(row["diverged"] for row in rows)
        avg = sum(row["latency_s"] for row in rows) / len(rows)
        lines.append(f"| {run['model']} | {len(rows)} | {avg:.1f}s | {fell}/{len(rows)} | {diverged}/{len(rows)} |")

    lines += ["", "**fell back** = replies MIRAGE could not parse as valid JSON, so it used the "
              "deterministic heuristic (lower is better). **diverged** = the model chose a "
              "different response than the rule — not wrong, but worth reading its reasoning.", ""]

    lines += ["## Assessments", ""]
    for run in runs:
        lines.append(f"### {run['model']}")
        for row in run["rows"]:
            arrow = f" · rule {row['rule_stance']} → **{row['stance']}**" if row["diverged"] else f" · {row['stance']}"
            lines += [
                f"- **{row['actor']}** ({row['mode']}, {row['confidence']} confidence{arrow})",
                f"  - {row['summary']}",
                f"  - *Intent:* {row['intent']}",
                f"  - *Recommends:* {row['recommendation']}",
            ]
        lines.append("")

    DOC.write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {DOC} from {len(runs)} runs")


if __name__ == "__main__":
    main()
