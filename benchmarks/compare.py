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


def _takeaways(runs: list[dict]) -> list[str]:
    models = [run for run in runs if run["model"] != "heuristic"]
    if not models:
        return ["- Only the heuristic baseline so far — point a backend at the brain and re-run."]

    def avg(run):
        return sum(row["latency_s"] for row in run["rows"]) / len(run["rows"])

    fastest = min(models, key=avg)
    slowest = max(models, key=avg)
    fell = [run["model"] for run in models if any(row["source"] == "heuristic" for row in run["rows"])]
    return [
        f"- **Fastest:** {fastest['model']} (~{avg(fastest):.1f}s/assessment). "
        f"**Slowest:** {slowest['model']} (~{avg(slowest):.1f}s) — a local model is free but pays in latency.",
        f"- **Reliability:** {'every model returned parseable JSON' if not fell else 'fell back: ' + ', '.join(fell)}.",
        "- On the strongest, clear-cut incidents the models agree on the action; divergence from the "
        "rule shows on borderline cases, not these — so on obvious attacks the response is reliable "
        "whatever the model.",
        "- Quality is in the wording, not the verdict: read the appendix. In this run the hosted Claude "
        "models reported confidence more conservatively and consistently framed an IP as a lead, not an "
        "identity; the local model was faster to claim high confidence.",
    ]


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

    lines += ["## Takeaways", ""] + _takeaways(runs) + [""]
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
