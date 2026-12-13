"""Replay the recorded Layer-0 actor sequences at a target, preserving pacing.

To isolate Cloudflare's effect we send the *same* request sequences — identical
paths, identical inter-arrival gaps — once straight at the origin and once through
the CF edge. Any difference the origin then observes in volume, status, or timing
is Cloudflare's doing, not attacker variation.

Usage:
    python3 cf_replay.py <base_url> <transport_tag> <labels_out.csv>
"""
from __future__ import annotations

import csv
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict

from artex_compare import REAL_CAPTURE, REAL_LABELS, actor_name, load_jsonl

# The target is our own disposable test tunnel; we care about what the origin
# records, not the transport security of our own replay traffic to it.
UNVERIFIED = ssl._create_unverified_context()
INTER_ACTOR_PAUSE = 1.0


def actor_sequences() -> dict[str, list[dict]]:
    records = sorted((r for r in load_jsonl(REAL_CAPTURE) if "ts" in r), key=lambda r: r["ts"])
    windows = []
    with open(REAL_LABELS, encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            windows.append((row["actor"], float(row["start"]), float(row["end"])))
    sequences: dict[str, list[dict]] = defaultdict(list)
    for record in records:
        for actor, start, end in windows:
            if start <= record["ts"] <= end:
                sequences[actor].append(record)
                break
    return sequences


def send(url: str, user_agent: str) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": user_agent})
    try:
        urllib.request.urlopen(request, timeout=15, context=UNVERIFIED).read()
    except urllib.error.HTTPError:
        pass  # 4xx/5xx still reached and was logged by the origin
    except Exception as error:
        print(f"  ! {url} -> {error}", file=sys.stderr)


def replay(base_url: str, transport: str) -> list[tuple]:
    rows = []
    for actor, records in actor_sequences().items():
        start = time.time()
        previous = None
        for record in records:
            if previous is not None:
                time.sleep(max(0.0, record["ts"] - previous))
            previous = record["ts"]
            send(base_url.rstrip("/") + record["path"], record.get("ua", "cf-replay"))
        rows.append((actor_name(actor), transport, start, time.time()))
        print(f"  {transport:7s} {actor_name(actor):14s} {len(records)} requests")
        time.sleep(INTER_ACTOR_PAUSE)
    return rows


def main() -> None:
    base_url, transport, labels_out = sys.argv[1], sys.argv[2], sys.argv[3]
    print(f"replaying {transport} -> {base_url}")
    rows = replay(base_url, transport)
    fresh = not os.path.exists(labels_out)
    with open(labels_out, "a", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        if fresh:
            writer.writerow(["actor", "transport", "start", "end"])
        writer.writerows(rows)
    print(f"wrote {len(rows)} windows to {labels_out}")


if __name__ == "__main__":
    main()
