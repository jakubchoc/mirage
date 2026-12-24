"""Behavioral fingerprint primitives shared across experiments.

A fingerprint is built from how a client behaves, not who it claims to be:
request volume, how often it probes missing or sensitive paths, its pacing and
burstiness, how deep it reaches. Distances between these vectors tell us whether
two sessions plausibly came from the same operator.

Features are standardized before comparison, and distance can be weighted so
that features which stay stable within one actor count for more than features
that wobble from session to session (see feature_weights).
"""
from __future__ import annotations

import math
import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field

from .answers import Answer

SENSITIVE_PATH = re.compile(
    r"admin|login|\.git|\.env|backup|wp-|phpmyadmin|secret|config|api|hidden|server-status"
)

FEATURE_NAMES = (
    "request_count",
    "sensitive_ratio",
    "not_found_ratio",
    "median_gap",
    "burstiness",
    "mean_depth",
)

Vector = dict[str, float]
Weights = dict[str, float]

# Features are standardized to unit variance, so within-actor noise lands in
# [0, ~1]. A feature that looks noise-free from a handful of sessions would
# otherwise earn a near-infinite weight; this prior keeps weights in a sane band
# (roughly 0.8..4) and stops one feature from dominating on thin evidence.
NOISE_PRIOR = 0.25

# Fixed per-feature scales for population-independent comparison. Standardizing
# against the current set of actors makes a distance depend on how many actors are
# being compared: with one known actor the z-scores collapse to ±1 and a returning
# attacker always looks new. These scales are constant — one "unit" of difference
# per feature — so a distance means the same thing whether memory holds one actor
# or ten thousand. Ratio features span [0, 1] (a quarter-range step); request count,
# pacing and depth take a nominal typical spread. Provisional, sanity-checked on the
# Layer-0 captures; wants retuning on real repeat traffic.
FEATURE_SCALE = {
    "request_count": 15.0,
    "sensitive_ratio": 0.25,
    "not_found_ratio": 0.25,
    "median_gap": 0.5,
    "burstiness": 0.4,
    "mean_depth": 0.5,
}


def rescale(vector: Vector) -> Vector:
    """Map a raw fingerprint onto fixed per-feature scales, so distances between
    two vectors never depend on the population they are compared within."""
    return {name: vector[name] / FEATURE_SCALE[name] for name in FEATURE_NAMES}


@dataclass(frozen=True)
class Request:
    path: str
    status: int
    timestamp: float
    src: str = ""        # client address, carried for display/grouping only — never read by any feature below (the fingerprint stays identity-blind)
    event_id: int | None = field(default=None, compare=False, repr=False)
    # The edge's own mark on a request it acted on (directives.MARKS): held or
    # refused on a slow directive, or blocked on a closed path — so its timing or
    # status is partly our doing. No feature reads it; the actuator and the
    # console do, so that MIRAGE never mistakes its own effect for the client's
    # behavior, and can count what a closure turned away.
    enforced: str = field(default="", compare=False, repr=False)
    # What the app answered, when the log says (mirage.answers): body size, time
    # taken, names of tell-tale patterns. No feature reads it — the fingerprint
    # describes how a client behaves, not how the app copes.
    answer: Answer | None = field(default=None, compare=False, repr=False)
    # The HTTP method, when the log says. No feature reads it; it tells whether a
    # request's whole input is in its path (GET) or partly in a body the log does not show.
    method: str = field(default="", compare=False, repr=False)


def extract_features(requests: list[Request]) -> Vector:
    paths = [request.path.split("?", 1)[0] for request in requests]
    gaps = _inter_arrival_gaps(requests)
    mean_gap = statistics.mean(gaps) if gaps else 0.0
    return {
        "request_count": float(len(requests)),
        "sensitive_ratio": _fraction(bool(SENSITIVE_PATH.search(path)) for path in paths),
        "not_found_ratio": _fraction(request.status == 404 for request in requests),
        "median_gap": statistics.median(gaps) if gaps else 0.0,
        "burstiness": statistics.pstdev(gaps) / mean_gap if mean_gap else 0.0,
        "mean_depth": statistics.mean(path.count("/") for path in paths) if paths else 0.0,
    }


def feature_weights(labels: list[str], vectors: list[Vector]) -> Weights:
    """Weight each feature by the inverse of its within-actor noise.

    A feature that barely moves between sessions of the same actor is a reliable
    signal and earns a high weight; a feature that wobbles regardless of who the
    actor is earns a low one. Estimated from repeated sessions per actor.
    """
    standardized = standardize(vectors)
    grouped = _group_by_label(labels, standardized)
    weights = {}
    for name in FEATURE_NAMES:
        within_actor = [statistics.pvariance([vector[name] for vector in group])
                        for group in grouped.values() if len(group) > 1]
        noise = statistics.mean(within_actor) if within_actor else 1.0
        weights[name] = 1.0 / (noise + NOISE_PRIOR)
    return weights


def reidentification(labels: list[str], vectors: list[Vector], weights: Weights | None = None) -> dict:
    scaled = standardize(vectors)
    correct = sum(
        labels[index] == labels[_nearest_other(index, scaled, weights)]
        for index in range(len(scaled))
    )
    within, between = _grouped_distances(labels, scaled, weights)
    return {
        "accuracy": correct / len(scaled),
        "within": statistics.mean(within) if within else math.nan,
        "between": statistics.mean(between) if between else math.nan,
    }


def distance(left: Vector, right: Vector, weights: Weights | None = None) -> float:
    if weights is None:
        return math.sqrt(sum((left[name] - right[name]) ** 2 for name in FEATURE_NAMES))
    return math.sqrt(sum(weights[name] * (left[name] - right[name]) ** 2 for name in FEATURE_NAMES))


def _inter_arrival_gaps(requests: list[Request]) -> list[float]:
    moments = sorted(request.timestamp for request in requests)
    return [later - earlier for earlier, later in zip(moments, moments[1:])]


def _fraction(flags) -> float:
    flags = list(flags)
    return sum(flags) / len(flags) if flags else 0.0


def standardize(vectors: list[Vector]) -> list[Vector]:
    """Z-score each feature across the batch, so unlike scales compare fairly."""
    moments = {}
    for name in FEATURE_NAMES:
        values = [vector[name] for vector in vectors]
        moments[name] = (statistics.mean(values), statistics.pstdev(values))

    def to_z_scores(vector: Vector) -> Vector:
        scored = {}
        for name in FEATURE_NAMES:
            mean, spread = moments[name]
            scored[name] = (vector[name] - mean) / spread if spread else 0.0
        return scored

    return [to_z_scores(vector) for vector in vectors]


def _group_by_label(labels: list[str], vectors: list[Vector]) -> dict[str, list[Vector]]:
    grouped = defaultdict(list)
    for label, vector in zip(labels, vectors):
        grouped[label].append(vector)
    return grouped


def _nearest_other(index: int, vectors: list[Vector], weights: Weights | None) -> int:
    candidates = (other for other in range(len(vectors)) if other != index)
    return min(candidates, key=lambda other: distance(vectors[index], vectors[other], weights))


def _grouped_distances(labels: list[str], vectors: list[Vector], weights: Weights | None):
    within, between = [], []
    for i in range(len(vectors)):
        for j in range(i + 1, len(vectors)):
            bucket = within if labels[i] == labels[j] else between
            bucket.append(distance(vectors[i], vectors[j], weights))
    return within, between
