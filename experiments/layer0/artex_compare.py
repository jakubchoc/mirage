"""Compare a real ARTEX (LLM-driven) attack sweep against the Layer-0 actors.

The earlier gates used synthetic or hand-driven actors. This one feeds a real
autonomous adversary (ARTEX, powered by Claude Haiku) through the exact same
fingerprint pipeline and asks the core MIRAGE question on real data:

  ARTEX varied its HTTP client across the sweep (curl, Python-urllib, Go), so
  User-Agent is useless as identity. Does its *behavior* still land it firmly in
  scanner space, far from a human browser?

We split the ARTEX sweep into contiguous chunks (several sessions of one actor),
add them to the Layer-0 real-tool sessions, and report re-identification plus the
weighted distance from the ARTEX centroid to every other actor.
"""
from __future__ import annotations

import csv
import json
import re
import statistics
from collections import defaultdict

from fingerprint import (
    FEATURE_NAMES,
    Request,
    _standardize,
    distance,
    extract_features,
    feature_weights,
    reidentification,
)

REAL_CAPTURE = "capture_real.jsonl"
REAL_LABELS = "labels_real.csv"
ARTEX_CAPTURE = "capture_artex.jsonl"
ARTEX_CHUNKS = 6
MIN_CHUNK = 5


def actor_name(segment: str) -> str:
    return re.sub(r"_\d+$", "", segment)


def load_jsonl(path: str) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def real_sessions() -> dict[str, list[Request]]:
    records = load_jsonl(REAL_CAPTURE)
    windows = []
    with open(REAL_LABELS, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            windows.append((row["actor"], float(row["start"]), float(row["end"])))
    sessions: dict[str, list[Request]] = defaultdict(list)
    for record in records:
        for segment, start, end in windows:
            if start <= record["ts"] <= end:
                sessions[segment].append(
                    Request(record["path"], record.get("status", 200), record["ts"])
                )
                break
    return {segment: requests for segment, requests in sessions.items() if requests}


def artex_sweep() -> list[Request]:
    """Isolate the dense attack burst from any stale early probes.

    The capture file also holds a handful of connectivity probes made hours
    before the run. Splitting on the single largest inter-arrival gap and keeping
    the tail yields just the ARTEX sweep.
    """
    records = sorted((r for r in load_jsonl(ARTEX_CAPTURE) if "ts" in r), key=lambda r: r["ts"])
    if len(records) > 10:
        _, cut = max((records[i + 1]["ts"] - records[i]["ts"], i) for i in range(len(records) - 1))
        records = records[cut + 1:]
    return [Request(r["path"], r.get("status", 200), r["ts"]) for r in records]


def chunks(requests: list[Request], count: int) -> list[list[Request]]:
    size = max(1, len(requests) // count)
    pieces = [requests[i:i + size] for i in range(0, len(requests), size)]
    return [piece for piece in pieces[:count] if len(piece) >= MIN_CHUNK]


def centroid(vectors: list[dict]) -> dict:
    return {name: statistics.mean(vector[name] for vector in vectors) for name in FEATURE_NAMES}


def main() -> None:
    sessions = real_sessions()
    segments = list(sessions)
    labels = [actor_name(segment) for segment in segments]
    vectors = [extract_features(sessions[segment]) for segment in segments]

    sweep = artex_sweep()
    artex_pieces = chunks(sweep, ARTEX_CHUNKS)
    for index, piece in enumerate(artex_pieces):
        segments.append(f"artex_{index}")
        labels.append("artex")
        vectors.append(extract_features(piece))

    print(f"ARTEX sweep: {len(sweep)} requests -> {len(artex_pieces)} chunks")
    print(f"Layer-0 sessions: {len(sessions)}\n")

    grouped: dict[str, list[dict]] = defaultdict(list)
    for label, vector in zip(labels, vectors):
        grouped[label].append(vector)

    print("raw features (mean over each actor's sessions):")
    print(f"  {'actor':13s} " + " ".join(f"{name[:9]:>9s}" for name in FEATURE_NAMES))
    for label in sorted(grouped):
        mean_vector = centroid(grouped[label])
        marker = "  <== ARTEX" if label == "artex" else ""
        print(f"  {label:13s} " + " ".join(f"{mean_vector[name]:9.2f}" for name in FEATURE_NAMES) + marker)

    weights = feature_weights(labels, vectors)
    equal = reidentification(labels, vectors)
    weighted = reidentification(labels, vectors, weights)
    print(f"\ndistinct actors: {len(set(labels))}  segments: {len(segments)}")
    print(f"re-identification  equal: {equal['accuracy']:.0%}   weighted: {weighted['accuracy']:.0%}")
    print(f"within/between     equal: {equal['within']:.2f}/{equal['between']:.2f}"
          f"   weighted: {weighted['within']:.2f}/{weighted['between']:.2f}")

    standardized = _standardize(vectors)
    standardized_groups: dict[str, list[dict]] = defaultdict(list)
    for label, vector in zip(labels, standardized):
        standardized_groups[label].append(vector)
    centroids = {label: centroid(group) for label, group in standardized_groups.items()}

    artex_centroid = centroids["artex"]
    ordered = sorted(
        (distance(artex_centroid, other, weights), label)
        for label, other in centroids.items()
        if label != "artex"
    )
    print("\nweighted distance from the ARTEX centroid to each actor (nearest first):")
    for gap, label in ordered:
        print(f"  {label:13s} {gap:6.2f}")


if __name__ == "__main__":
    main()
