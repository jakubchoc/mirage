"""Directives — how the deciding process tells the edge what to enforce.

MIRAGE decides out-of-band (`watch`: the detector, the responder, the analyst,
the operator's approval) and enforces in the request path (`edge`). Those are two
processes, so a decision has to cross between them. This is that seam: one small
SQLite file both share (`~/.mirage/directives.db` — the per-install directory,
and under docker-compose the same volume, that already holds the secret key).

A directive is a bounded, expiring instruction. Today there is one kind: slow
this client. Every directive carries an expiry and is only ever kept alive by
being issued again, so a decision cannot outlive the evidence behind it and a
`watch` that crashes stops acting on its own.

The edge never touches the file in the request path. A feed thread polls it and
requests read an in-memory snapshot, so the fast path stays deterministic. The
edge also treats the file as input to validate, not as authority: an unknown
kind, a malformed target or an out-of-bounds value is ignored rather than obeyed.
"""
from __future__ import annotations

import ipaddress
import os
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

DEFAULT_DB = Path.home() / ".mirage" / "directives.db"

# Hard bounds, enforced when a directive is issued AND when it is read back.
MAX_TTL_SECONDS = 3600.0
MAX_DELAY_SECONDS = 60.0
MAX_ACTIVE = 1024
_MAX_REASON = 200

DEFAULT_POLL_SECONDS = 2.0
# The edge marks itself as listening at most this often; the deciding side calls
# a directive "enforced" only while that mark is fresh.
_BEAT_SECONDS = 10.0
ENFORCER_FRESH_SECONDS = 30.0


class Kind(Enum):
    SLOW_CLIENT = "slow_client"


@dataclass(frozen=True)
class Directive:
    id: str
    kind: Kind
    target: str         # SLOW_CLIENT: the client address, normalized
    value: float        # SLOW_CLIENT: seconds each of its requests is held
    issued_at: float    # wall clock — the two processes share no monotonic clock
    expires_at: float
    reason: str = ""


def normalize_client(address: str) -> str | None:
    """One spelling per client address, or None if it is not an address at all."""
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped   # ::ffff:192.0.2.1 is 192.0.2.1 on a dual-stack socket
    return str(parsed)


def _checked(kind: Kind, target: str, value: float) -> tuple[str, float]:
    if kind is not Kind.SLOW_CLIENT:
        raise ValueError("unknown directive kind")
    client = normalize_client(target)
    if client is None:
        raise ValueError("a slow directive targets a client address")
    if type(value) not in (int, float) or not 0 < value <= MAX_DELAY_SECONDS:
        raise ValueError(f"delay must be within (0, {MAX_DELAY_SECONDS:.0f}] seconds")
    return client, float(value)


class DirectiveStore:
    """The shared file. `watch` issues and revokes; `edge` reads and beats."""

    def __init__(self, path: Path | str = DEFAULT_DB, clock: Callable[[], float] = time.time):
        path = Path(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _keep_private(path)
        self._clock = clock
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, timeout=5.0)
        with self._db:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS directives ("
                " id TEXT PRIMARY KEY,"
                " kind TEXT NOT NULL,"
                " target TEXT NOT NULL,"
                " value REAL NOT NULL,"
                " issued_at REAL NOT NULL,"
                " expires_at REAL NOT NULL,"
                " reason TEXT NOT NULL,"
                " UNIQUE (kind, target))"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS enforcers ("
                " name TEXT PRIMARY KEY,"
                " seen_at REAL NOT NULL)"
            )

    def issue(self, kind: Kind, target: str, value: float, ttl_seconds: float,
              reason: str = "") -> Directive | None:
        """Issue a directive, or keep an existing one for the same target alive.

        There is at most one directive per (kind, target): issuing again moves its
        expiry and keeps its original issue time, so a decision that still holds
        stays one row. Returns None when the store is full — an explicit refusal,
        never a silent eviction of another directive."""
        target, value = _checked(kind, target, value)
        if type(ttl_seconds) not in (int, float) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"lifetime must be within (0, {MAX_TTL_SECONDS:.0f}] seconds")
        reason = str(reason)[:_MAX_REASON]
        with self._lock, self._db:
            now = self._clock()
            self._db.execute("DELETE FROM directives WHERE expires_at <= ?", (now,))
            existing = self._db.execute(
                "SELECT id, issued_at FROM directives WHERE kind = ? AND target = ?",
                (kind.value, target)).fetchone()
            if existing is None:
                count = self._db.execute("SELECT COUNT(*) FROM directives").fetchone()[0]
                if count >= MAX_ACTIVE:
                    return None
                directive = Directive(secrets.token_hex(8), kind, target, value,
                                      now, now + ttl_seconds, reason)
            else:
                directive = Directive(existing[0], kind, target, value,
                                      existing[1], now + ttl_seconds, reason)
            self._db.execute(
                "INSERT OR REPLACE INTO directives"
                " (id, kind, target, value, issued_at, expires_at, reason)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (directive.id, kind.value, directive.target, directive.value,
                 directive.issued_at, directive.expires_at, directive.reason))
            return directive

    def revoke(self, kind: Kind, target: str) -> bool:
        """Withdraw a directive now instead of letting it run out."""
        client = normalize_client(target)
        if client is None:
            return False
        with self._lock, self._db:
            cursor = self._db.execute(
                "DELETE FROM directives WHERE kind = ? AND target = ?", (kind.value, client))
            return cursor.rowcount > 0

    def active(self) -> tuple[Directive, ...]:
        """Every unexpired directive that passes the same bounds `issue` enforces.

        A row this process did not write is not trusted to be well-formed."""
        with self._lock:
            now = self._clock()
            rows = self._db.execute(
                "SELECT id, kind, target, value, issued_at, expires_at, reason"
                " FROM directives WHERE expires_at > ? ORDER BY issued_at LIMIT ?",
                (now, MAX_ACTIVE)).fetchall()
        directives = []
        for row in rows:
            directive = _read(row, now)
            if directive is not None:
                directives.append(directive)
        return tuple(directives)

    def beat(self, name: str = "edge") -> None:
        """An enforcer records that it is alive and reading directives."""
        with self._lock, self._db:
            self._db.execute("INSERT OR REPLACE INTO enforcers (name, seen_at) VALUES (?, ?)",
                             (str(name)[:64], self._clock()))

    def enforcer_seen(self, within_seconds: float = ENFORCER_FRESH_SECONDS) -> bool:
        """Is some enforcer reading this file right now? Without one, a directive
        is a decision nobody carries out — and the console must say so."""
        with self._lock:
            row = self._db.execute("SELECT MAX(seen_at) FROM enforcers").fetchone()
            return row[0] is not None and self._clock() - row[0] <= within_seconds

    def close(self) -> None:
        with self._lock:
            self._db.close()


def _keep_private(path: Path) -> None:
    """Whoever can write this file can slow any client, so it is ours alone:
    created 0600, and refused if it belongs to someone else or is a symlink.
    (Windows ACLs are outside the stdlib's portable checks, as in secret.py —
    the operator keeps ~/.mirage private there.)"""
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError("directive store must be a regular file owned by this user")
        if stat.S_IMODE(info.st_mode) & 0o077:
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _read(row: tuple, now: float) -> Directive | None:
    identifier, kind, target, value, issued_at, expires_at, reason = row
    try:
        kind = Kind(kind)
        target, value = _checked(kind, target, value)
        issued_at, expires_at = float(issued_at), float(expires_at)
    except (ValueError, TypeError):
        return None
    if not now < expires_at <= now + MAX_TTL_SECONDS:
        return None
    return Directive(str(identifier), kind, target, value, issued_at, expires_at, str(reason))


class DirectiveFeed:
    """The edge's read side: a snapshot refreshed off the request path.

    Expiry is checked again on every lookup, so if the feed thread stalls or the
    file becomes unreadable the edge stops enforcing on its own instead of
    holding on to a decision nobody is renewing."""

    def __init__(self, store: DirectiveStore, clock: Callable[[], float] = time.time):
        self._store = store
        self._clock = clock
        self._slow: dict[str, tuple[float, float]] = {}
        self._last_beat = float("-inf")

    def refresh(self) -> None:
        try:
            now = self._clock()
            if now - self._last_beat >= _BEAT_SECONDS:
                self._store.beat()
                self._last_beat = now
            directives = self._store.active()
        except sqlite3.Error:
            return  # keep the last snapshot; its entries still expire by themselves
        # Build aside, then swap the reference: request threads read without a lock.
        self._slow = {directive.target: (directive.value, directive.expires_at)
                      for directive in directives if directive.kind is Kind.SLOW_CLIENT}

    def slow_seconds(self, client: str) -> float:
        """How long to hold this client's request — 0.0 for almost everyone."""
        slowed = self._slow
        if not slowed:
            return 0.0
        entry = slowed.get(normalize_client(client) or "")
        if entry is None:
            return 0.0
        delay, expires_at = entry
        return delay if expires_at > self._clock() else 0.0


def _follow(feed: DirectiveFeed, stop: threading.Event, interval: float) -> None:
    while not stop.wait(interval):
        feed.refresh()


@contextmanager
def following(feed: DirectiveFeed, interval: float = DEFAULT_POLL_SECONDS) -> Iterator[DirectiveFeed]:
    """Refresh now and every `interval` seconds, stopping the worker on exit."""
    feed.refresh()
    stop = threading.Event()
    worker = threading.Thread(target=_follow, args=(feed, stop, interval),
                              name="directive-feed", daemon=True)
    worker.start()
    try:
        yield feed
    finally:
        stop.set()
        worker.join()
