"""Read a request stream from a log — as a batch, or by following it live.

MIRAGE is handed a flat log of HTTP requests: natively one JSON object per line
(the shape the lab target and the edge write — ts, path, status, src, …), or a
real server's access log parsed by connectors.py. This module owns the stream
mechanics — read_all for a finished file, follow for a file still being appended
to, like `tail -f` — and takes the line parser as an argument, so the same robust
file handling serves every format. The default parser reads MIRAGE's own JSONL.

Malformed lines are skipped rather than fatal — a live log can be read mid-write.
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Callable, Iterator

Record = dict
Parser = Callable[[str], "Record | None"]

STDIN = "-"


def read_all(path: str, parse: Parser = None) -> list[Record]:
    parse = parse or _parse
    if path == STDIN:
        return [record for record in (parse(line) for line in sys.stdin) if record is not None]
    with open(path, encoding="utf-8") as handle:
        return [record for record in (parse(line) for line in handle) if record is not None]


def follow(path: str, from_start: bool = True, poll_seconds: float = 0.5,
           parse: Parser = None) -> Iterator[Record]:
    """Yield records as they are appended, waiting for the file and for new lines.

    Blocks until the file exists, then streams it. With from_start the existing
    content is replayed first so a dashboard is never empty on startup; otherwise
    only lines written after attach are seen. Partial trailing lines are held
    until their newline arrives, so a half-written record is never parsed. The
    line parser is pluggable so any access-log format (see connectors.py) streams
    through the same follower.
    """
    parse = parse or _parse
    if path == STDIN:
        yield from _follow_stdin(parse)
        return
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
            record = parse(pending)
            pending = ""
            if record is not None:
                yield record


def _follow_stdin(parse: Parser) -> Iterator[Record]:
    """Stream records piped in on stdin — the universal intake. Whatever ships the
    log (tail -f, kubectl logs, ssh, a log forwarder) becomes MIRAGE's source, so
    no architecture needs its own integration. Ends when the pipe closes (EOF)."""
    while True:
        line = sys.stdin.readline()
        if not line:
            return
        record = parse(line)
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
