"""Score the multi-IP / NAT streams: the source IP is never the signal.

For each generated stream we cluster by behaviour (IP-blind), classify every
recovered segment, then check the clustering against the hidden truth labels:

  actors        how many actors MIRAGE recovered
  purity        share of requests whose segment is dominated by their true actor
  attacker hits share of attacker requests that land in a flagged segment (recall)
  false alarms  share of benign requests that land in a flagged segment

Run generate.py first. Honest by design: the interleaved NAT case is expected to
degrade — the segmenter does not yet untangle request-by-request concurrency.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mirage.cluster import cluster          # noqa: E402
from mirage.detector import classify         # noqa: E402

ATTACKER_SCENARIOS = {"recon", "inject"}


def _load(name: str) -> list[dict]:
    path = Path(__file__).parent / f"{name}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _truth(records: list[dict]) -> dict[float, dict]:
    return {record["ts"]: record for record in records}


def _report(name: str, records: list[dict]) -> None:
    truth = _truth(records)
    segments = cluster(records)
    distinct_ips = len({record["src"] for record in records})
    true_actors = len({record["_actor"] for record in records})

    pure = attacker_total = attacker_hit = benign_total = benign_flagged = 0
    for segment in segments:
        labels = [truth[request.timestamp] for request in segment]
        majority = _majority(label["_actor"] for label in labels)
        pure += sum(1 for label in labels if label["_actor"] == majority)
        flagged = classify(segment).is_attacker
        for label in labels:
            is_attacker = label["_scenario"] in ATTACKER_SCENARIOS
            attacker_total += is_attacker
            benign_total += not is_attacker
            attacker_hit += is_attacker and flagged
            benign_flagged += (not is_attacker) and flagged

    total = sum(len(segment) for segment in segments)
    print(f"[{name}]  {distinct_ips} distinct IPs, {true_actors} true actors "
          f"-> {len(segments)} recovered")
    print(f"    purity        {pure / total:.0%}")
    if attacker_total:
        print(f"    attacker hits {attacker_hit}/{attacker_total} ({attacker_hit / attacker_total:.0%})")
    if benign_total:
        print(f"    false alarms  {benign_flagged}/{benign_total} ({benign_flagged / benign_total:.0%})")
    print()


def _majority(values) -> str:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return max(counts, key=counts.get)


def main() -> None:
    for name in ("rotation", "two_tools", "nat", "nat_interleaved"):
        _report(name, _load(name))


if __name__ == "__main__":
    main()
