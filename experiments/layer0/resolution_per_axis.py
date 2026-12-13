"""Per-feature resolution: holding one operator fixed, how large a difference on
a single behavioral axis is needed before the fingerprint reliably separates two
operators? The smallest separating gap is that axis's resolution.

Every point is averaged over many seeds, because a single run is too noisy to
trust (Gate 2b showed the numbers bounce).
"""
from __future__ import annotations

import random
import statistics
from dataclasses import replace

from fingerprint import extract_features, reidentification
from operators import Operator, generate_session

BASELINE = Operator(request_count=12, pace_seconds=0.30, sensitive_ratio=0.40, missing_ratio=0.40)

AXIS_SWEEPS = {
    "request_count": (0, 2, 4, 8, 16),
    "pace_seconds": (0.0, 0.05, 0.10, 0.20, 0.40),
    "sensitive_ratio": (0.0, 0.10, 0.20, 0.30, 0.50),
    "missing_ratio": (0.0, 0.10, 0.20, 0.30, 0.50),
}
RATIO_AXES = {"sensitive_ratio", "missing_ratio"}

SESSIONS_PER_OPERATOR = 12
JITTER = 0.6
SEPARABLE_AT = 0.90
SEEDS = tuple(range(40))


def with_gap(axis: str, gap: float) -> Operator:
    value = getattr(BASELINE, axis) + gap
    if axis in RATIO_AXES:
        value = min(1.0, value)
    return replace(BASELINE, **{axis: value})


def accuracy_once(axis: str, gap: float, rng: random.Random) -> float:
    other = with_gap(axis, gap)
    labels, vectors = [], []
    for label, operator in (("baseline", BASELINE), ("other", other)):
        for _ in range(SESSIONS_PER_OPERATOR):
            labels.append(label)
            vectors.append(extract_features(generate_session(operator, rng, JITTER)))
    return reidentification(labels, vectors)["accuracy"]


def mean_accuracy(axis: str, gap: float) -> tuple[float, float, float]:
    scores = [accuracy_once(axis, gap, random.Random(seed)) for seed in SEEDS]
    return statistics.mean(scores), min(scores), max(scores)


def run() -> None:
    for axis, gaps in AXIS_SWEEPS.items():
        print(f"\n{axis}  (baseline {getattr(BASELINE, axis)}, jitter {JITTER}, {len(SEEDS)} seeds)")
        resolution = None
        for gap in gaps:
            mean, low, high = mean_accuracy(axis, gap)
            separable = resolution is None and gap > 0 and mean >= SEPARABLE_AT
            if separable:
                resolution = gap
            print(f"    gap +{gap:<5} accuracy {mean:>4.0%}  [{low:.0%}-{high:.0%}]"
                  f"{'   <- separable' if separable else ''}")
        if resolution is None:
            print("    never reliably separable within the swept range")
        else:
            print(f"    resolution: a gap of >= {resolution} on this axis is detectable")


if __name__ == "__main__":
    run()
