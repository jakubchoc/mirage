"""The live defender loop: a rolling window of traffic turned into incidents.

A long-lived defender does not re-read a file; it watches a stream and keeps a
current picture. Engine holds the most recent requests in a bounded window, lets
an ingest thread feed it, and on demand recomputes the whole unlabeled path —
behavioral clustering into candidate actors, then an explained verdict per actor.

With a responder and a tripwire attached it closes the loop: each verdict becomes
a graded response (warn, slow, decoy), the minted decoy arms the tripwire, and
every ingested request is checked against the armed decoys so a bite is caught as
it streams past. detections() is the pillar-1 view; incidents() is the full story.

Recompute-on-read keeps the state always fresh and the engine stateless between
reads: the window is the only state, and the window is just the recent past.
"""
from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass

from .agents.correlation import Assignment, IncidentTracker
from .cluster import cluster
from .detector import Verdict, classify
from .fingerprint import Request, extract_features
from .incident import Incident
from .ingest import Record, follow
from .memory import ActorMemory, Recognition
from .response import Responder, Stance
from .tripwire import Tripwire

DEFAULT_WINDOW = 10_000


@dataclass(frozen=True)
class Detection:
    actor: str
    requests: list[Request]
    verdict: Verdict
    identity: Recognition | None = None

    @property
    def sources(self) -> tuple[str, ...]:
        """The distinct client addresses this session's requests came from — for
        display only (the verdict never reads them). Empty when the log carries no
        address (e.g. the native-JSONL lab, all one host)."""
        return tuple(sorted({request.src for request in self.requests if request.src}))

    @property
    def source(self) -> str:
        sources = self.sources
        if not sources:
            return ""
        if len(sources) == 1:
            return sources[0]
        return f"{sources[0]} +{len(sources) - 1}"


@dataclass(frozen=True)
class CorrelatedDetection:
    detection: Detection
    assignment: Assignment


@dataclass(frozen=True)
class CorrelatedDetections:
    revision: int
    detections: tuple[CorrelatedDetection, ...]
    retired: tuple[str, ...]


def detect(records: list[Record], group_by: str | None = None) -> list[list[Request]]:
    """Recover candidate actor sessions from a flat window of requests.

    With no group_by, the whole window is segmented by behavior alone — right for
    the lab and for non-concurrent traffic. In live traffic many visitors
    interleave request by request, so a grouping key (a record field, typically
    the client IP set by a connector) first partitions the window into candidate
    sessions, and the behavioral segmenter runs within each. The key only GROUPS;
    the verdict still reads behavior alone. Records missing the key share one
    group, so they are still segmented rather than dropped.
    """
    if not group_by:
        return cluster(records)
    sessions: list[list[Request]] = []
    for group in _partition(records, group_by).values():
        sessions.extend(cluster(group))
    return sessions


def _partition(records: list[Record], field: str) -> dict:
    groups: dict = {}
    for record in records:
        groups.setdefault(record.get(field, ""), []).append(record)
    return groups


class Engine:
    def __init__(self, window: int = DEFAULT_WINDOW, memory: ActorMemory | None = None,
                 responder: Responder | None = None, tripwire: Tripwire | None = None,
                 group_by: str | None = None):
        self._records: deque[Record] = deque(maxlen=window)
        self._lock = threading.Lock()
        self._revision = 0
        self._correlation_lock = threading.Lock()
        self._tracker = IncidentTracker(max_events=max(1, window))
        self._memory = memory
        self._responder = responder
        self._tripwire = tripwire
        self._group_by = group_by

    def add(self, record: Record) -> None:
        with self._lock:
            self._revision += 1
            # Copy so the caller cannot overwrite the server-issued event ID.
            self._records.append({**record, "_mirage_event_id": self._revision})
            if self._tripwire is not None:
                self._tripwire.inspect(record)

    def ingest_loop(self, path: str, from_start: bool = True, parse=None) -> None:
        for record in follow(path, from_start=from_start, parse=parse):
            self.add(record)

    def detections(self) -> list[Detection]:
        with self._lock:
            window = list(self._records)
        return self._detect_window(window)

    def correlated_detections(self) -> CorrelatedDetections:
        """Opt-in stable candidate IDs without changing existing response routing.

        Serialize snapshot/reconciliation calls so a slower earlier snapshot
        cannot overwrite the tracker after a newer one. Ingestion keeps running.
        """
        with self._correlation_lock:
            with self._lock:
                window = list(self._records)
                revision = self._revision
            detections = self._detect_window(window)
            events = [tuple(request.event_id for request in detection.requests)
                      for detection in detections]
            batch = self._tracker.correlate(revision, events)
            return CorrelatedDetections(
                revision,
                tuple(CorrelatedDetection(detection, assignment)
                      for detection, assignment in zip(detections, batch.assignments)),
                batch.retired,
            )

    def _detect_window(self, window: list[Record]) -> list[Detection]:
        sessions = detect(window, self._group_by)
        ordered = sorted(sessions, key=_first_timestamp)
        detections = [
            Detection(f"actor {index + 1:02d}", requests, classify(requests), self._identify(requests))
            for index, requests in enumerate(ordered)
        ]
        return sorted(detections, key=lambda detection: detection.verdict.score, reverse=True)

    def incidents(self) -> list[Incident]:
        detections = self.detections()
        if self._responder is None:
            return [Incident(detection) for detection in detections]
        return [self._incident(detection) for detection in detections]

    def _incident(self, detection: Detection) -> Incident:
        response = self._responder.respond(detection)
        if response.stance is Stance.DECOY and response.decoy is not None and self._tripwire is not None:
            with self._lock:
                self._tripwire.arm(response.decoy)
        return Incident(detection, response, self._touches_for(detection.actor))

    def _touches_for(self, actor: str) -> tuple:
        if self._tripwire is None:
            return ()
        with self._lock:
            return tuple(touch for touch in self._tripwire.touches if touch.actor == actor)

    def _identify(self, requests: list[Request]) -> Recognition | None:
        if self._memory is None:
            return None
        return self._memory.identify(extract_features(requests))


def _first_timestamp(requests: list[Request]) -> float:
    return min(request.timestamp for request in requests)
