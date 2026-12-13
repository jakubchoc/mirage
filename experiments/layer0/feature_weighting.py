"""Does feature weighting recover the signal that equal-weighted distance dilutes?

Gate 2b showed a lone discriminative feature gets drowned by noisy ones under
equal weights. Here we estimate per-feature weights from a calibration pool
(inverse within-actor noise), then compare equal vs weighted re-identification
across the per-axis sweep.

The weights use only within-actor noise -- how much a feature wobbles between
sessions of the same actor -- never which axis the test varies. In production
that noise is measured from repeat benign visitors, not ground-truth labels;
here a dedicated calibration pool stands in for that.
"""
from __future__ import annotations

import random
import statistics
from dataclasses import replace

from fingerprint import extract_features, feature_weights, reidentification
from operators import AGGRESSIVE_SCANNER, CAUTIOUS_PROBER, Operator, generate_session

BASELINE = Operator(request_count=12, pace_seconds=0.30, sensitive_ratio=0.40, missing_ratio=0.40)

CALIBRATION_POOL = (
    AGGRESSIVE_SCANNER,
    CAUTIOUS_PROBER,
    BASELINE,
    Operator(request_count=8, pace_seconds=0.50, sensitive_ratio=0.60, missing_ratio=0.20),
    Operator(request_count=18, pace_seconds=0.15, sensitive_ratio=0.30, missing_ratio=0.60),
)
CALIBRATION_SESSIONS = 20
CALIBRATION_SEED = 101

AXIS_SWEEPS = {
    "request_count": (0, 2, 4, 8, 16),
    "pace_seconds": (0.0, 0.05, 0.10, 0.20, 0.40),
    "sensitive_ratio": (0.0, 0.10, 0.20, 0.30, 0.50),
    "missing_ratio": (0.0, 0.10, 0.20, 0.30, 0.50),
}
RATIO_AXES = {"sensitive_ratio", "missing_ratio"}

SESSIONS_PER_OPERATOR = 12
JITTER = 0.6
SEEDS = tuple(range(40))


def estimate_weights() -> dict:
    rng = random.Random(CALIBRATION_SEED)
    labels, vectors = [], []
    for index, operator in enumerate(CALIBRATION_POOL):
        for _ in range(CALIBRATION_SESSIONS):
            labels.append(str(index))
            vectors.append(extract_features(generate_session(operator, rng, JITTER)))
    return feature_weights(labels, vectors)


def with_gap(axis: str, gap: float) -> Operator:
    value = getattr(BASELINE, axis) + gap
    if axis in RATIO_AXES:
        value = min(1.0, value)
    return replace(BASELINE, **{axis: value})


def accuracy(axis: str, gap: float, rng: random.Random, weights: dict | None) -> float:
    other = with_gap(axis, gap)
    labels, vectors = [], []
    for label, operator in (("baseline", BASELINE), ("other", other)):
        for _ in range(SESSIONS_PER_OPERATOR):
            labels.append(label)
            vectors.append(extract_features(generate_session(operator, rng, JITTER)))
    return reidentification(labels, vectors, weights)["accuracy"]


def mean_accuracy(axis: str, gap: float, weights: dict | None) -> float:
    return statistics.mean(accuracy(axis, gap, random.Random(seed), weights) for seed in SEEDS)


def run() -> None:
    weights = estimate_weights()
    print("calibrated feature weights (higher = more trusted):")
    for name, weight in sorted(weights.items(), key=lambda item: -item[1]):
        print(f"    {name:16s} {weight:6.2f}")

    for axis, gaps in AXIS_SWEEPS.items():
        print(f"\n{axis}")
        print(f"    {'gap':>6} {'equal':>7} {'weighted':>9} {'delta':>7}")
        for gap in gaps:
            equal = mean_accuracy(axis, gap, None)
            weighted = mean_accuracy(axis, gap, weights)
            print(f"    {gap:>6} {equal:>6.0%} {weighted:>8.0%} {weighted - equal:>+7.0%}")


if __name__ == "__main__":
    run()
