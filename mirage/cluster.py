"""Recover individual actors from a time-blended request stream — by behavior.

Idle-gap sessionization (sessionize.py) breaks the moment two actors are close in
time: it drops them into one session. Gate 7 showed exactly that — six distinct
Layer-0 tools, seconds apart, collapsed into a single blob. This module is the
answer: cut the stream where *behavior* shifts, not where the clock pauses.

The signal is per-request and identity-free, true to MIRAGE's thesis: whether a
request missed (404), whether it reached for a sensitive path, how deep it went,
and how fast it followed the previous one. A new actor tends to move all of these
at once. We walk the stream holding a running profile of the current segment and
cut a boundary when the behavior ahead diverges from that profile beyond a
threshold. Segments that share a fingerprint are then merged, so one actor
returning later folds back together instead of counting twice.

What this does NOT yet do: untangle requests that are genuinely interleaved
instant-by-instant (two actors alternating within the same moments). That needs
per-request assignment, not segmentation, and waits for interleaved test data.
"""
from __future__ import annotations

import math
import re
import statistics
from urllib.parse import unquote

from .answers import answer_of
from .directives import mark_of
from .fingerprint import FEATURE_NAMES, SENSITIVE_PATH, Request, distance, extract_features, standardize

# Payload shape, split by kind so two injection actors do not read as one: an SQL
# prober and an XSS prober differ sharply here even though both look "deep" and
# "parameterized" to the coarse features. Paths are URL-decoded first, so an
# attacker encoding '< as %3C gains nothing.
SQL_MARKER = re.compile(r"'|\bunion\b|\bselect\b|\bdrop\s+table\b|\bor\b\s+\d|--|/\*", re.IGNORECASE)
XSS_MARKER = re.compile(r"<script|<img|<svg|onerror\s*=|onload\s*=|javascript:|alert\(", re.IGNORECASE)

POINT_FEATURES = ("not_found", "sensitive", "depth", "pace", "sql_marker", "xss_marker")

# Split pieces of one actor differ by construction in request_count, so volume is
# the wrong axis for deciding whether two segments are the same actor resumed.
VOLUME_BLIND = {name: 0.0 if name == "request_count" else 1.0 for name in FEATURE_NAMES}

DIVERGENCE_THRESHOLD = 2.0
LOOKAHEAD = 3
MIN_SEGMENT_REQUESTS = 3
MERGE_RADIUS = 0.75

Point = dict[str, float]


def cluster(records: list[dict]) -> list[list[Request]]:
    """Group a flat request stream into candidate actor sessions, by behavior.

    This is behavioral segmentation only. Re-stitching over-cut pieces
    (merge_segments) is left off by default: on short segments the within-actor
    and between-actor fingerprint distances overlap, so no merge radius both folds
    one actor's pieces and keeps distinct actors apart. Over-segmentation is the
    safe failure mode for a defender — it never hides an attacker inside a larger
    group; at worst it raises the same actor as a few separate alerts.
    """
    return segment(records)


def segment(
    records: list[dict],
    threshold: float = DIVERGENCE_THRESHOLD,
    lookahead: int = LOOKAHEAD,
    min_requests: int = MIN_SEGMENT_REQUESTS,
) -> list[list[Request]]:
    requests = _ordered_requests(records)
    if len(requests) < 2 * min_requests:
        return [requests] if requests else []

    points = _standardize_points(_point_features(requests))
    boundaries = [0]
    profile = dict(points[0])
    filled = 1
    for index in range(1, len(points)):
        ahead = _mean_point(points[index:index + lookahead])
        if _point_distance(ahead, profile) > threshold and index - boundaries[-1] >= min_requests:
            boundaries.append(index)
            profile = dict(points[index])
            filled = 1
        else:
            filled += 1
            for name in POINT_FEATURES:
                profile[name] += (points[index][name] - profile[name]) / filled
    boundaries.append(len(requests))
    return [requests[start:end] for start, end in zip(boundaries, boundaries[1:])]


def merge_segments(segments: list[list[Request]], radius: float = MERGE_RADIUS) -> list[list[Request]]:
    """Experimental: fold *adjacent* segments with near-identical fingerprints.

    Behavioral segmentation tends to over-cut: one scanner's long run drifts and
    splits into several pieces, and in principle this stitches consecutive pieces
    of the same actor back together. In practice it is unreliable on short
    segments — the within-actor and between-actor fingerprint distances overlap,
    so a radius loose enough to merge a split actor also fuses distinct actors of
    the same family (an API prober and a path fuzzer both read as 404-heavy). Kept
    for transparency and future work; not used by cluster() by default. A real fix
    needs either less over-cutting at the source or a weak non-behavioral stitch
    hint (header set/order, TCP/TLS), never behavior alone.
    """
    if len(segments) < 2:
        return segments

    vectors = standardize([extract_features(segment) for segment in segments])
    clustered = [list(segments[0])]
    for index in range(1, len(segments)):
        if distance(vectors[index - 1], vectors[index], VOLUME_BLIND) < radius:
            clustered[-1].extend(segments[index])
        else:
            clustered.append(list(segments[index]))
    return clustered


def _ordered_requests(records: list[dict]) -> list[Request]:
    ordered = sorted((record for record in records if "ts" in record), key=lambda record: record["ts"])
    return [Request(record["path"], record.get("status", 200), record["ts"], record.get("src", ""),
                    record.get("_mirage_event_id"), mark_of(record), answer_of(record),
                    str(record.get("method") or "")[:16].upper())
            for record in ordered]


def _point_features(requests: list[Request]) -> list[Point]:
    points = []
    previous = None
    for request in requests:
        gap = request.timestamp - previous if previous is not None else 0.0
        route = request.path.split("?", 1)[0]
        decoded = unquote(request.path)
        points.append({
            "not_found": 1.0 if request.status == 404 else 0.0,
            "sensitive": 1.0 if SENSITIVE_PATH.search(request.path) else 0.0,
            "depth": float(route.count("/")),
            "pace": -math.log10(gap) if gap > 0 else 0.0,
            "sql_marker": 1.0 if SQL_MARKER.search(decoded) else 0.0,
            "xss_marker": 1.0 if XSS_MARKER.search(decoded) else 0.0,
        })
        previous = request.timestamp
    return points


def _standardize_points(points: list[Point]) -> list[Point]:
    moments = {}
    for name in POINT_FEATURES:
        values = [point[name] for point in points]
        moments[name] = (statistics.mean(values), statistics.pstdev(values))

    standardized = []
    for point in points:
        scored = {}
        for name in POINT_FEATURES:
            mean, spread = moments[name]
            scored[name] = (point[name] - mean) / spread if spread else 0.0
        standardized.append(scored)
    return standardized


def _mean_point(points: list[Point]) -> Point:
    return {name: statistics.mean(point[name] for point in points) for name in POINT_FEATURES}


def _point_distance(left: Point, right: Point) -> float:
    return math.sqrt(sum((left[name] - right[name]) ** 2 for name in POINT_FEATURES))
