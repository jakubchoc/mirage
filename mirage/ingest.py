"""Read a request stream from a JSONL log — as a batch, or by following it live.

MIRAGE is handed a flat log of HTTP requests, one JSON object per line (the shape
the lab target writes: ts, path, status, and whatever the edge can see). This
module is the single entry point for that stream: read_all for a finished file,
follow for a file that is still being appended to, like `tail -f`.

Malformed lines are skipped rather than fatal — a live log can be read mid-write.
"""
from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator

Record = dict


def read_all(path: str) -> list[Record]:
    with open(path, encoding="utf-8") as handle:
        return [record for record in (_parse(line) for line in handle) if record is not None]


def follow(path: str, from_start: bool = True, poll_seconds: float = 0.5) -> Iterator[Record]:
    """Yield records as they are appended, waiting for the file and for new lines.

    Blocks until the file exists, then streams it. With from_start the existing
    content is replayed first so a dashboard is never empty on startup; otherwise
    only lines written after attach are seen. Partial trailing lines are held
    until their newline arrives, so a half-written record is never parsed.
    """
    _await_file(path, poll_seconds)
    with open(path, encoding="utf-8") as handle:
        if not from_start:
            handle.seek(0, os.SEEK_END)
        pending = ""
        while True:
            chunk = handle.readline()
            if not chunk:
                time.sleep(poll_seconds)
                continue
            pending += chunk
            if not pending.endswith("\n"):
                continue
            record = _parse(pending)
            pending = ""
            if record is not None:
                yield record


def _await_file(path: str, poll_seconds: float) -> None:
    while not os.path.exists(path):
        time.sleep(poll_seconds)


def _parse(line: str) -> Record | None:
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    return record if isinstance(record, dict) and "ts" in record and "path" in record else None
