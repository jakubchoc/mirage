"""Conservative continuity for candidate incidents across rolling snapshots.

Trusted ingest assigns unique, monotonically increasing event IDs. Correlation
uses overlap of those actual events, not IPs, fingerprints, model claims or
display labels. It does not establish a person's identity.
"""
from __future__ import annotations

import secrets
import threading
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum


class Continuity(Enum):
    NEW = "new"
    CONTINUED = "continued"
    AMBIGUOUS = "ambiguous"
    INSUFFICIENT_OVERLAP = "insufficient_overlap"


@dataclass(frozen=True)
class Assignment:
    incident_id: str
    continuity: Continuity
    fresh_events: int


@dataclass(frozen=True)
class CorrelationBatch:
    assignments: tuple[Assignment, ...]
    retired: tuple[str, ...]


class IncidentTracker:
    """Track only the preceding partition of a bounded ingest window.

    A split or merge retires all involved old IDs and creates separate new IDs.
    A one-to-one match must have sufficient overlap or also start a new ID.
    No raw request content is retained.
    """

    def __init__(self, *, max_events: int = 10_000):
        if type(max_events) is not int or max_events < 1:
            raise ValueError("event capacity must be positive")
        self._capacity = max_events
        self._revision = 0
        self._previous: dict[str, frozenset[int]] = {}
        self._lock = threading.Lock()

    def correlate(self, revision: int, candidates: Sequence[Sequence[int]]) -> CorrelationBatch:
        """Map candidates in input order; reject overlapping or stale snapshots.

        Revision is the highest ingested event ID, even when some events do not
        belong to any candidate. Re-reading a snapshot is not fresh activity.
        """
        if type(revision) is not int or revision < 0:
            raise ValueError("invalid ingest revision")
        groups: list[frozenset[int]] = []
        seen: set[int] = set()
        for candidate in candidates:
            if not candidate or len(candidate) + len(seen) > self._capacity:
                raise ValueError("invalid candidate size")
            for event in candidate:
                if type(event) is not int or not 1 <= event <= revision or event in seen:
                    raise ValueError("invalid or duplicate ingest event ID")
                seen.add(event)
            groups.append(frozenset(candidate))

        with self._lock:
            if revision < self._revision:
                raise ValueError("stale ingest revision")
            if revision == self._revision and set(groups) != set(self._previous.values()):
                raise ValueError("inconsistent partition for the same ingest revision")

            owner = {event: incident for incident, events in self._previous.items()
                     for event in events}
            overlaps = [Counter(owner[event] for event in group if event in owner)
                        for group in groups]
            successors = Counter(incident for overlap in overlaps for incident in overlap)
            current: dict[str, frozenset[int]] = {}
            assignments = []
            for group, overlap in zip(groups, overlaps):
                incident_id = None
                if not overlap:
                    continuity = Continuity.NEW
                elif len(overlap) != 1 or any(successors[i] != 1 for i in overlap):
                    continuity = Continuity.AMBIGUOUS
                else:
                    old_id, count = next(iter(overlap.items()))
                    old = self._previous[old_id]
                    # Exact repeat is safe even for a one-event candidate. On a
                    # changed group require two shared events and at least half
                    # of both groups, deliberately preferring a fresh context.
                    if group == old or (count >= 2 and 2 * count >= max(len(old), len(group))):
                        incident_id = old_id
                        continuity = Continuity.CONTINUED
                    else:
                        continuity = Continuity.INSUFFICIENT_OVERLAP

                if incident_id is None:
                    incident_id = secrets.token_hex(16)
                    while incident_id in current or incident_id in self._previous:
                        incident_id = secrets.token_hex(16)
                current[incident_id] = group
                assignments.append(Assignment(incident_id, continuity,
                                              sum(e > self._revision for e in group)))
            retired = tuple(sorted(self._previous.keys() - current.keys()))
            self._previous = current
            self._revision = revision
            return CorrelationBatch(tuple(assignments), retired)
