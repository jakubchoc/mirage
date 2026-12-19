"""Parse the interleaved nginx log and compare grouping by IP against no grouping.

The question: does pre-partitioning by client IP recover the attacker that pure
time-ordered segmentation loses when two visitors overlap? The IP only GROUPS;
each session's verdict is still computed from behavior alone.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mirage.connectors import parser                       # noqa: E402
from mirage.detector import classify                       # noqa: E402
from mirage.engine import detect                           # noqa: E402
from mirage.ingest import read_all                         # noqa: E402

from generate import ATTACKER_IP, generate                 # noqa: E402


def _src_of(session, records) -> str:
    moments = {(request.path, request.timestamp) for request in session}
    sources = {record["src"] for record in records if (record["path"], record["ts"]) in moments}
    return sorted(sources)[0] if len(sources) == 1 else "+".join(sorted(sources))


def _report(title, records, group_by):
    print(f"=== {title} ===")
    sessions = sorted(detect(records, group_by=group_by), key=lambda s: -classify(s).score)
    flagged = 0
    for session in sessions:
        verdict = classify(session)
        flagged += verdict.is_attacker
        mark = "FLAG" if verdict.is_attacker else "ok  "
        print(f"  {mark} score={verdict.score:.2f}  {verdict.mode:9}  "
              f"src={_src_of(session, records):25}  n={len(session)}")
    print(f"  -> {flagged} flagged\n")
    return flagged


def main() -> None:
    log = Path(__file__).with_name("access.log")
    generate(log)
    records = read_all(str(log), parser("nginx"))
    print(f"{len(records)} requests, 2 visitors interleaved\n")
    grouped = _report("group-by ip (the connector's default for live traffic)", records, "src")
    blended = _report("group-by none (pure time segmentation — the old limit)", records, None)

    print("takeaway:")
    print(f"  grouped by IP: attacker {ATTACKER_IP} flagged in {grouped} session(s), browser clean.")
    print(f"  no grouping:   {blended} flagged — the interleaving dilutes the attacker below the line.")


if __name__ == "__main__":
    main()
