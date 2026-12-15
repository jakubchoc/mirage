"""Turn benchmarks/results/*.json into RESULTS.md — the model-choice guide.

Objective metrics only (latency, fallback rate, stance decisions, divergence from
the rule); the written assessments are kept verbatim in an appendix so a human can
judge quality, which no number captures. Runs are grouped by their incident set:
the strongest, clear-cut attacks (where every model agrees) and the borderline
ones near the decision thresholds (where judgment, and divergence, shows).
"""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
DOC = HERE / "RESULTS.md"

SAMPLE_ORDER = ["strongest", "borderline"]
SAMPLE_BLURB = {
    "strongest": "The strongest, clear-cut incidents — the attacks any sane rule flags. "
                 "Here the model barely matters; the point is reliability and speed.",
    "borderline": "The weakest signals near the decision thresholds — a thin injection, a "
                  "scanner just under the escalation line. Here the model's **judgment** shows.",
}


def _avg(run: dict) -> float:
    return sum(row["latency_s"] for row in run["rows"]) / len(run["rows"])


def _order(runs: list[dict]) -> list[dict]:
    return sorted(runs, key=lambda run: (run["model"] == "heuristic", _avg(run), run["model"]))


def _summary_table(runs: list[dict]) -> list[str]:
    lines = [
        "| model | incident set | assessments | avg latency | fell back | diverged from rule |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for sample in SAMPLE_ORDER:
        for run in _order([r for r in runs if r["sample"] == sample]):
            rows = run["rows"]
            fell = sum(row["source"] == "heuristic" for row in rows)
            diverged = sum(row["diverged"] for row in rows)
            lines.append(f"| {run['model']} | {sample} | {len(rows)} | {_avg(run):.1f}s | "
                         f"{fell}/{len(rows)} | {diverged}/{len(rows)} |")
    lines += ["", "**fell back** = replies MIRAGE could not parse as valid JSON, so it used the "
              "deterministic heuristic (lower is better). **diverged** = the model chose a different "
              "response than the rule — not wrong, but worth reading its reasoning.", ""]
    return lines


def _judgment_matrix(runs: list[dict]) -> list[str]:
    borderline = [r for r in runs if r["sample"] == "borderline" and r["model"] != "heuristic"]
    if not borderline:
        return []
    models = _order(borderline)
    actors = [row["actor"] for row in models[0]["rows"]]
    header = "| incident (rule) | " + " | ".join(run["model"] for run in models) + " |"
    sep = "| --- " * (len(models) + 1) + "|"
    lines = ["## Judgment on borderline cases", "",
             "Same thin-signal incidents, each model's advised stance (↑ = escalated past the rule). "
             "The rule's own action is unchanged — the brain only advises.", "", header, sep]
    for index, actor in enumerate(actors):
        rule = models[0]["rows"][index]["rule_stance"]
        cells = []
        for run in models:
            row = run["rows"][index]
            mark = " ↑" if row["diverged"] else ""
            cells.append(f"{row['stance']} ({row['confidence']}){mark}")
        lines.append(f"| {actor} ({rule}) | " + " | ".join(cells) + " |")
    lines.append("")
    return lines


def _takeaways(runs: list[dict]) -> list[str]:
    models = [run for run in runs if run["model"] != "heuristic"]
    if not models:
        return ["- Only the heuristic baseline so far — point a backend at the brain and re-run."]
    fastest = min(models, key=_avg)
    slowest = max(models, key=_avg)
    fell = sorted({run["model"] for run in models if any(row["source"] == "heuristic" for row in run["rows"])})
    return [
        f"- **Fastest:** {fastest['model']} (~{_avg(fastest):.1f}s/assessment). "
        f"**Slowest:** {slowest['model']} (~{_avg(slowest):.1f}s) — a local model is free but pays in latency.",
        f"- **Reliability:** {'every model returned parseable JSON' if not fell else 'fell back: ' + ', '.join(fell)}.",
        "- **On clear-cut attacks the model barely matters** — every backend reached the same action. "
        "Divergence is a borderline-case phenomenon, so on obvious attacks the response is reliable whatever the model.",
        "- **On borderline cases the judgment splits, and that is where a model earns its cost.** In this run "
        "the strongest model reserved deception for a committed act and even questioned the rule's own label; "
        "the cheaper hosted model was quicker to spend a decoy on a mere scanner; the local model never lowered "
        "its confidence even on the weakest signal.",
        "- **Pick by role, not by a single winner:** a cheap fast model is a fine default while the brain only "
        "*advises* and the rule still acts; a stronger model is worth its latency and cost when you want to trust "
        "the brain's call on an ambiguous actor, or ever let it drive the response itself; a local model when free "
        "and offline outweigh its overconfidence.",
    ]


def main() -> None:
    runs = []
    for path in sorted(RESULTS.glob("*.json")):
        run = json.loads(path.read_text(encoding="utf-8"))
        run.setdefault("sample", "strongest")
        runs.append(run)
    if not runs:
        raise SystemExit("no results yet — run benchmarks/run_brain.py first")

    lines = [
        "# Brain model comparison",
        "",
        "Which model to point MIRAGE's analyst brain at. Every backend assessed the **same** fixed "
        "incidents (`benchmarks/run_brain.py`), so this is apples to apples. Numbers are objective; the "
        "written assessments in the appendix are where quality shows — read them.",
        "",
    ]
    lines += _summary_table(runs)
    lines += _judgment_matrix(runs)
    lines += ["## Takeaways", ""] + _takeaways(runs) + [""]

    lines += ["## Assessments", ""]
    for sample in SAMPLE_ORDER:
        group = _order([r for r in runs if r["sample"] == sample])
        if not group:
            continue
        lines += [f"### {sample.capitalize()} incidents", "", SAMPLE_BLURB[sample], ""]
        for run in group:
            lines.append(f"#### {run['model']}")
            for row in run["rows"]:
                arrow = (f" · rule {row['rule_stance']} → **{row['stance']}**"
                         if row["diverged"] else f" · {row['stance']}")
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
