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


def detect(records: list[Record]) -> list[list[Request]]:
    """Recover candidate actor sessions from a flat window of requests."""
    return cluster(records)


class Engine:
    def __init__(self, window: int = DEFAULT_WINDOW, memory: ActorMemory | None = None,
                 responder: Responder | None = None, tripwire: Tripwire | None = None):
        self._records: deque[Record] = deque(maxlen=window)
        self._lock = threading.Lock()
        self._memory = memory
        self._responder = responder
        self._tripwire = tripwire

    def add(self, record: Record) -> None:
        with self._lock:
            self._records.append(record)
            if self._tripwire is not None:
                self._tripwire.inspect(record)

    def ingest_loop(self, path: str, from_start: bool = True) -> None:
        for record in follow(path, from_start=from_start):
            self.add(record)

    def detections(self) -> list[Detection]:
        with self._lock:
            window = list(self._records)
        sessions = detect(window)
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
