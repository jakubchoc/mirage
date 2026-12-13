"""Measure behavioral clustering against the idle-gap baseline on blended traffic.

Gate 7 left one failure standing: six Layer-0 actors, seconds apart, collapsed by
the idle-gap sessionizer into a single blob. Here we feed the same flat stream to
the behavioral clusterer and score both against ground truth — which the
clusterer never sees; the labels exist only to grade the result.

Metrics:
  purity  — weighted over segments, the fraction of each segment that belongs to
            its majority true actor (1.0 = no segment mixes actors).
  recall  — fraction of true actors that own the majority of at least one segment
            (1.0 = every actor was isolated somewhere).
A perfect run splits the stream into exactly one pure segment per actor.
"""
from __future__ import annotations

import csv
from collections import Counter

from artex_compare import REAL_CAPTURE, REAL_LABELS, actor_name, load_jsonl
from cluster import DIVERGENCE_THRESHOLD, cluster, merge_segments, segment
from sessionize import sessionize


def ground_truth() -> dict[float, str]:
    windows = []
    with open(REAL_LABELS, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            windows.append((float(row["start"]), actor_name(row["actor"])))
    windows.sort()

    records = load_jsonl(REAL_CAPTURE)
    truth = {}
    for record in records:
        active = windows[0][1]
        for start, actor in windows:
            if start <= record["ts"]:
                active = actor
        truth[record["ts"]] = active
    return truth


def score(segments: list[list[object]], truth: dict[float, str]) -> dict:
    owners = Counter()
    pure = 0
    total = 0
    for group in segments:
        actors = Counter(truth[request.timestamp] for request in group)
        majority, count = actors.most_common(1)[0]
        owners[majority] += count
        pure += count
        total += len(group)
    recalled = sum(1 for actor in set(truth.values()) if owners[actor] > 0)
    return {
        "segments": len(segments),
        "purity": pure / total if total else 0.0,
        "recall": recalled / len(set(truth.values())),
    }


def describe(group: list[object], truth: dict[float, str]) -> str:
    actors = Counter(truth[request.timestamp] for request in group)
    return ", ".join(f"{actor}:{count}" for actor, count in actors.most_common())


def main() -> None:
    truth = ground_truth()
    stream = load_jsonl(REAL_CAPTURE)
    actors = len(set(truth.values()))
    print(f"stream: {len(stream)} requests, {actors} true actors\n")

    baseline = sessionize(stream)
    clustered = cluster(stream)
    merged = merge_segments(clustered)

    print(f"{'method':24s} {'segments':>8} {'purity':>7} {'recall':>7}")
    print("-" * 50)
    for name, result in (
        ("idle-gap baseline", score(baseline, truth)),
        ("behavioral clustering", score(clustered, truth)),
        ("+ merge (experimental)", score(merged, truth)),
    ):
        print(f"{name:24s} {result['segments']:>8} {result['purity']:>7.0%} {result['recall']:>7.0%}")

    print(f"\nbehavioral clustering (threshold {DIVERGENCE_THRESHOLD}) — composition:")
    for index, group in enumerate(clustered):
        print(f"  {index}  n={len(group):<3} {describe(group, truth)}")

    print("\nthreshold sweep (segments / purity / recall):")
    for threshold in (1.0, 1.5, 2.0, 2.5, 3.0):
        result = score(segment(stream, threshold=threshold), truth)
        print(f"  t={threshold:<4} segments={result['segments']:<3} "
              f"purity={result['purity']:.0%} recall={result['recall']:.0%}")


if __name__ == "__main__":
    main()
