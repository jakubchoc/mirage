"""Does the behavioral fingerprint survive Cloudflare? Compare direct vs via-CF.

The origin logged the same replayed actors twice — once reached directly, once
through a real Cloudflare quick tunnel. For each actor we build the fingerprint
from each transport and measure how far Cloudflare moved it. The features are
header-free (path, status, timing), so the question is really whether CF's
transport layer distorts timing/status or drops requests, not headers.

Reads a capture file (origin log) plus the replay labels that tag each actor's
direct and via-CF windows.

Usage:
    python3 cf_compare.py <capture.jsonl> <labels_cf.csv>
"""
from __future__ import annotations

import csv
import json
import sys
from collections import defaultdict

from fingerprint import Request, _standardize, distance, extract_features

REPORT_FEATURES = ("request_count", "not_found_ratio", "median_gap", "burstiness")


def load_windows(labels_path: str) -> list[tuple[str, str, float, float]]:
    windows = []
    with open(labels_path, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            windows.append((row["actor"], row["transport"], float(row["start"]), float(row["end"])))
    return windows


def collect(capture_path: str, windows: list[tuple]) -> dict[tuple[str, str], list[Request]]:
    records = []
    with open(capture_path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    sessions: dict[tuple[str, str], list[Request]] = defaultdict(list)
    for record in records:
        if "ts" not in record:
            continue
        for actor, transport, start, end in windows:
            if start <= record["ts"] <= end:
                sessions[(actor, transport)].append(
                    Request(record["path"], record.get("status", 200), record["ts"])
                )
                break
    return sessions


def main() -> None:
    capture_path, labels_path = sys.argv[1], sys.argv[2]
    windows = load_windows(labels_path)
    sessions = collect(capture_path, windows)

    actors = sorted({actor for actor, _ in sessions})
    features = {key: extract_features(requests) for key, requests in sessions.items()}

    print(f"{'actor':14s} {'n direct':>8} {'n cf':>6} {'404 dir':>7} {'404 cf':>7} "
          f"{'gap dir':>8} {'gap cf':>8} {'burst dir':>9} {'burst cf':>9}")
    print("-" * 92)
    for actor in actors:
        direct = features.get((actor, "direct"))
        via_cf = features.get((actor, "cf"))
        if not direct or not via_cf:
            continue
        print(f"{actor:14s} {direct['request_count']:>8.0f} {via_cf['request_count']:>6.0f} "
              f"{direct['not_found_ratio']:>7.0%} {via_cf['not_found_ratio']:>7.0%} "
              f"{direct['median_gap']*1000:>7.0f}m {via_cf['median_gap']*1000:>7.0f}m "
              f"{direct['burstiness']:>9.2f} {via_cf['burstiness']:>9.2f}")

    paired = [(actor, (actor, "direct"), (actor, "cf")) for actor in actors
              if (actor, "direct") in features and (actor, "cf") in features]
    vectors = _standardize([features[key] for _, key, _ in paired]
                           + [features[key] for _, _, key in paired])
    half = len(paired)
    print("\nfingerprint shift Cloudflare introduced (standardized distance, direct vs cf):")
    for index, (actor, _, _) in enumerate(paired):
        shift = distance(vectors[index], vectors[index + half])
        verdict = "stable" if shift < 1.0 else "MOVED"
        print(f"  {actor:14s} {shift:6.2f}  {verdict}")


if __name__ == "__main__":
    main()
