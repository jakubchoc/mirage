"""Group a raw request stream into actor sessions — without ground-truth labels.

Every earlier gate was handed pre-labelled sessions. Production is not: it sees a
flat request log and must decide for itself where one actor's activity ends and
another's begins. This is the v0 of that step.

Approach: sessionization by idle timeout — sort by time, and start a new session
whenever the gap to the previous request exceeds a threshold. It is the classic
first approximation and it holds when actors are separated in time. It does NOT
untangle actors whose requests interleave concurrently; that needs behavioral
clustering (and, where present, source/cookie/TLS hints) and is left for later.
"""
from __future__ import annotations

from fingerprint import Request

DEFAULT_GAP_SECONDS = 30.0
MIN_SESSION_REQUESTS = 2


def sessionize(records: list[dict], gap_seconds: float = DEFAULT_GAP_SECONDS) -> list[list[Request]]:
    ordered = sorted((record for record in records if "ts" in record), key=lambda record: record["ts"])
    sessions: list[list[Request]] = []
    current: list[Request] = []
    previous_ts: float | None = None
    for record in ordered:
        if previous_ts is not None and record["ts"] - previous_ts > gap_seconds:
            _flush(sessions, current)
            current = []
        current.append(Request(record["path"], record.get("status", 200), record["ts"]))
        previous_ts = record["ts"]
    _flush(sessions, current)
    return sessions


def _flush(sessions: list[list[Request]], current: list[Request]) -> None:
    if len(current) >= MIN_SESSION_REQUESTS:
        sessions.append(current)
