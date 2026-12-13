"""Run a real captured traffic log through the shared fingerprint pipeline.

Unlike the synthetic experiments, the sessions here come from real clients hitting
the target (see run_realtools.sh). Each labelled segment becomes one session; we
report equal-weighted and weighted re-identification so we can see whether real
actors separate as cleanly as synthetic ones did.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from collections import defaultdict

from fingerprint import Request, extract_features, feature_weights, reidentification

CAPTURE = sys.argv[1] if len(sys.argv) > 1 else "capture_real.jsonl"
LABELS = sys.argv[2] if len(sys.argv) > 2 else "labels_real.csv"


def actor_name(segment: str) -> str:
    return re.sub(r"_\d+$", "", segment)


def load_sessions() -> dict[str, list[Request]]:
    records = []
    with open(CAPTURE, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))

    windows = []
    with open(LABELS, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            windows.append((row["actor"], float(row["start"]), float(row["end"])))

    sessions = defaultdict(list)
    for record in records:
        for segment, start, end in windows:
            if start <= record["ts"] <= end:
                sessions[segment].append(
                    Request(record["path"], record.get("status", 200), record["ts"])
                )
                break
    return {segment: requests for segment, requests in sessions.items() if requests}


def main() -> None:
    sessions = load_sessions()
    if not sessions:
        print("no labelled requests found")
        return

    segments = list(sessions)
    labels = [actor_name(segment) for segment in segments]
    vectors = [extract_features(sessions[segment]) for segment in segments]

    print("captured sessions:")
    for segment, requests in sessions.items():
        print(f"    {segment:16s} {len(requests):>4} requests")

    weights = feature_weights(labels, vectors)
    equal = reidentification(labels, vectors)
    weighted = reidentification(labels, vectors, weights)

    print(f"\ndistinct actors: {len(set(labels))}  segments: {len(segments)}")
    print(f"re-identification  equal: {equal['accuracy']:.0%}   weighted: {weighted['accuracy']:.0%}")
    print(f"within/between     equal: {equal['within']:.2f}/{equal['between']:.2f}"
          f"   weighted: {weighted['within']:.2f}/{weighted['between']:.2f}")


if __name__ == "__main__":
    main()
