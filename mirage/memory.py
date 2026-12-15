"""Remember actors across time — recognize the one who returns.

This is the heart of the thesis: an attacker changes IP, VPN, and Tor exit, but
his behavior is stable, so when he comes back we should know him. The detection
spine recovers actors within one window; this gives them a memory that outlives
the window and the process.

A known actor is stored as the running centroid of its behavioral fingerprint.
On each sighting, the incoming fingerprint is compared against every known actor
(standardized together, so unlike feature scales compare fairly); if the nearest
is within the recognition threshold it is the same actor returning — its centroid
and sighting count are updated — otherwise a new actor is remembered.

Storage is SQLite: one file, no server, part of the standard library, true to
MIRAGE's simple-install rule. The store is deliberately small and swappable, so a
real multi-source deployment can move to Postgres (as ARTEX does) without
touching the recognition logic.

Honest limit: the recognition threshold is the same hard trade-off the Gate
experiments surfaced — too tight and a returning attacker looks new, too loose
and a newcomer is mistaken for a known one. For a defender, erring toward "new"
is the safer bias (it never misattributes), and the threshold wants tuning on
real repeat traffic, not synthetic data.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from .fingerprint import FEATURE_NAMES, Vector, distance, standardize

DEFAULT_DB = Path.home() / ".mirage" / "actors.db"

# Standardized-distance bar for calling two sightings the same actor. Tuned on the
# Layer-0 captures, where a re-seen actor lands near 0 and distinct actors sit
# above ~2.3; 1.5 separates them while erring toward "new" (a defender must never
# misattribute). The honest hard part — wants retuning on real repeat traffic.
RECOGNITION_THRESHOLD = 1.5


@dataclass(frozen=True)
class Recognition:
    actor_id: str
    is_returning: bool
    nearest_distance: float
    sightings: int


@dataclass(frozen=True)
class _KnownActor:
    row_id: int
    vector: Vector
    sightings: int


class ActorMemory:
    def __init__(self, path: Path | str = DEFAULT_DB, threshold: float = RECOGNITION_THRESHOLD):
        self._threshold = threshold
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # The live console serves from a thread pool, so the connection is shared
        # across threads and every access is serialized by the lock.
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS actors ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " vector TEXT NOT NULL,"
            " sightings INTEGER NOT NULL,"
            " first_seen REAL NOT NULL,"
            " last_seen REAL NOT NULL)"
        )

    def identify(self, vector: Vector) -> Recognition | None:
        """Read-only: who is this, if we already know them? Never mutates.

        Used by the live console, which recomputes on every refresh — learning
        here would drift centroids and inflate sightings on each read.
        """
        match, _ = self._nearest(vector, self._load())
        if match is None:
            return None
        return Recognition(_label(match.row_id), True, 0.0, match.sightings)

    def recognize(self, vector: Vector, now: float | None = None) -> Recognition:
        now = time.time() if now is None else now
        known = self._load()
        match, nearest = self._nearest(vector, known)
        if match is not None:
            sightings = match.sightings + 1
            self._update(match.row_id, _centroid(match, vector), sightings, now)
            return Recognition(_label(match.row_id), True, nearest, sightings)
        row_id = self._insert(vector, now)
        return Recognition(_label(row_id), False, nearest, 1)

    def known_count(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM actors").fetchone()[0]

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _nearest(self, vector: Vector, known: list[_KnownActor]) -> tuple[_KnownActor | None, float]:
        if not known:
            return None, float("inf")
        scaled = standardize([actor.vector for actor in known] + [vector])
        query = scaled[-1]
        distances = [(distance(query, scaled[index]), known[index]) for index in range(len(known))]
        nearest_distance, nearest_actor = min(distances, key=lambda pair: pair[0])
        if nearest_distance <= self._threshold:
            return nearest_actor, nearest_distance
        return None, nearest_distance

    def _load(self) -> list[_KnownActor]:
        with self._lock:
            rows = self._db.execute("SELECT id, vector, sightings FROM actors").fetchall()
        return [_KnownActor(row_id, json.loads(vector), sightings) for row_id, vector, sightings in rows]

    def _insert(self, vector: Vector, now: float) -> int:
        with self._lock:
            cursor = self._db.execute(
                "INSERT INTO actors (vector, sightings, first_seen, last_seen) VALUES (?, 1, ?, ?)",
                (_dump(vector), now, now),
            )
            self._db.commit()
            return cursor.lastrowid

    def _update(self, row_id: int, vector: Vector, sightings: int, now: float) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE actors SET vector = ?, sightings = ?, last_seen = ? WHERE id = ?",
                (_dump(vector), sightings, now, row_id),
            )
            self._db.commit()


def _centroid(actor: _KnownActor, latest: Vector) -> Vector:
    weight = actor.sightings
    return {name: (actor.vector[name] * weight + latest[name]) / (weight + 1) for name in FEATURE_NAMES}


def _label(row_id: int) -> str:
    return f"actor-{row_id:04d}"


def _dump(vector: Vector) -> str:
    return json.dumps({name: vector[name] for name in FEATURE_NAMES})
