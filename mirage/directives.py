"""Directives — how the deciding process tells the edge what to enforce.

MIRAGE decides out-of-band (`watch`: the detector, the responder, the analyst,
the operator) and enforces in the request path (`edge`). Those are two
processes, so a decision has to cross between them. This is that seam: one small
SQLite file both share (`~/.mirage/directives.db` — the per-install directory,
and under docker-compose the same volume, that already holds the secret key).

A directive is a bounded, expiring instruction:

  slow_client           hold this client's requests (an address);
  block_path            answer this exact path with 503, for everyone;
  block_subtree         the same for a path and everything beneath it;
  block_client_path     answer this exact path with 503 for ONE client address —
                        everyone else keeps using it;
  block_client_subtree  the same for a path and everything beneath it.

Every directive carries an expiry and lives on only by being issued again, so a
decision cannot outlive the evidence behind it and a `watch` that crashes stops
acting on its own. Closures are few by construction (MAX_CLOSED_PATHS): closing
a path is a deliberate act, not a firewall rule set.

The edge never touches the file in the request path. A feed thread polls it and
requests read an in-memory snapshot, so the fast path stays deterministic. The
edge also treats the file as input to validate, not as authority: an unknown
kind, a malformed target or an out-of-bounds value is ignored rather than obeyed.

What was issued, withdrawn and left to expire is kept in a small history table —
the answer to "what did MIRAGE do, and when".
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .paths import closable, covering

DEFAULT_DB = Path.home() / ".mirage" / "directives.db"

# Hard bounds, enforced when a directive is issued AND when it is read back.
MAX_TTL_SECONDS = 3600.0
MAX_DELAY_SECONDS = 60.0
MAX_ACTIVE = 1024
MAX_CLOSED_PATHS = 16
MAX_CLIENT_CLOSURES = 64
_MAX_REASON = 200
_MAX_HISTORY = 1000
_TAG = re.compile(r"[0-9a-f]{16}")

# How often the edge re-reads the store: the longest a close or a reopen waits
# before it is felt. One tiny read, off the request path.
DEFAULT_POLL_SECONDS = 0.5
# The edge marks itself as listening at most this often; the deciding side calls
# a directive "enforced" only while that mark is fresh.
_BEAT_SECONDS = 10.0
ENFORCER_FRESH_SECONDS = 30.0

# What an enforcer says it can carry out. An edge that has not been told whose
# word to take for a client's address can close a path but must not slow a client.
CAN_SLOW = "slow"
CAN_BLOCK = "block"
CAN_BLOCK_CLIENT = "block_client"   # close a path to one client: needs the client's address, like slowing

# The mark the edge puts on a logged request it acted on (never taken from the
# request itself). HOLD_MARKS are the ones that distort a client's apparent pace.
MARK_SLOW = "slow"          # held before it reached the app
MARK_REFUSED = "refused"    # refused: the client already had its share held
MARK_BLOCKED = "blocked"    # the path was closed
HOLD_MARKS = frozenset({MARK_SLOW, MARK_REFUSED})
MARKS = HOLD_MARKS | {MARK_BLOCKED}


class Kind(Enum):
    SLOW_CLIENT = "slow_client"
    BLOCK_PATH = "block_path"
    BLOCK_SUBTREE = "block_subtree"
    BLOCK_CLIENT_PATH = "block_client_path"
    BLOCK_CLIENT_SUBTREE = "block_client_subtree"


BLOCK_KINDS = frozenset({Kind.BLOCK_PATH, Kind.BLOCK_SUBTREE})                        # for everyone
CLIENT_BLOCK_KINDS = frozenset({Kind.BLOCK_CLIENT_PATH, Kind.BLOCK_CLIENT_SUBTREE})   # for one client
CLOSURE_KINDS = BLOCK_KINDS | CLIENT_BLOCK_KINDS
_BLOCK_VALUES = tuple(kind.value for kind in BLOCK_KINDS)
_CLIENT_BLOCK_VALUES = tuple(kind.value for kind in CLIENT_BLOCK_KINDS)


@dataclass(frozen=True)
class Directive:
    id: str
    kind: Kind
    target: str         # SLOW_CLIENT: the client address; BLOCK_*: the canonical path;
                        # BLOCK_CLIENT_*: "<address> <canonical path>" (see client_target)
    value: float        # SLOW_CLIENT: seconds each request is held; BLOCK_*: 0
    issued_at: float    # wall clock — the two processes share no monotonic clock
    expires_at: float
    reason: str = ""
    tag: str = ""       # groups the per-address rows of one attacker's closure; the edge ignores it


@dataclass(frozen=True)
class Event:
    at: float
    action: str         # issued | revoked | expired
    kind: str
    target: str
    reason: str


def normalize_client(address: str) -> str | None:
    """One spelling per client address, or None if it is not an address at all."""
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return None
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped   # ::ffff:192.0.2.1 is 192.0.2.1 on a dual-stack socket
    return str(parsed)


def client_target(client: str, path: str) -> str:
    """The target of a closure that applies to one client only: his address and
    the path, each in its one spelling, a space between (an address has none)."""
    address = normalize_client(client)
    if address is None:
        raise ValueError("a closure for one client names a client address")
    return f"{address} {closable(path)}"


def split_client_target(target: str) -> tuple[str, str]:
    """(address, path) of a validated one-client closure target."""
    address, _, path = str(target).partition(" ")
    return address, path


def mark_of(record: dict) -> str:
    """The edge's mark on a logged request, or "" — anything unknown is no mark."""
    mark = record.get("enforced")
    return mark if type(mark) is str and mark in MARKS else ""


def _checked(kind: Kind, target: str, value: float) -> tuple[str, float]:
    if type(value) not in (int, float):
        raise ValueError("directive value must be a number")
    if kind is Kind.SLOW_CLIENT:
        client = normalize_client(target)
        if client is None:
            raise ValueError("a slow directive targets a client address")
        if not 0 < value <= MAX_DELAY_SECONDS:
            raise ValueError(f"delay must be within (0, {MAX_DELAY_SECONDS:.0f}] seconds")
        return client, float(value)
    if kind in BLOCK_KINDS:
        if value != 0:
            raise ValueError("a closure carries no value")
        return closable(target), 0.0
    if kind in CLIENT_BLOCK_KINDS:
        if value != 0:
            raise ValueError("a closure carries no value")
        return client_target(*split_client_target(target)), 0.0
    raise ValueError("unknown directive kind")


class DirectiveStore:
    """The shared file. The deciding side issues and revokes; `edge` reads and beats."""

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
                " tag TEXT NOT NULL DEFAULT '',"
                " UNIQUE (kind, target))"
            )
            if "tag" not in {row[1] for row in self._db.execute("PRAGMA table_info(directives)")}:
                self._db.execute("ALTER TABLE directives ADD COLUMN tag TEXT NOT NULL DEFAULT ''")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS enforcers ("
                " name TEXT PRIMARY KEY,"
                " seen_at REAL NOT NULL)"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS history ("
                " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                " at REAL NOT NULL,"
                " action TEXT NOT NULL,"
                " kind TEXT NOT NULL,"
                " target TEXT NOT NULL,"
                " reason TEXT NOT NULL)"
            )

    def issue(self, kind: Kind, target: str, value: float, ttl_seconds: float,
              reason: str = "", tag: str = "") -> Directive | None:
        """Issue a directive, or keep an existing one for the same target alive.

        There is at most one directive per (kind, target): issuing again moves its
        expiry and keeps its original issue time, so a decision that still holds
        stays one row. Returns None when there is no room — the store is full, or
        this would be one closure too many — an explicit refusal, never a silent
        eviction of another directive."""
        target, value = _checked(kind, target, value)
        if type(ttl_seconds) not in (int, float) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f"lifetime must be within (0, {MAX_TTL_SECONDS:.0f}] seconds")
        reason = str(reason)[:_MAX_REASON]
        if tag != "" and (type(tag) is not str or not _TAG.fullmatch(tag)):
            raise ValueError("a directive tag is a 16-digit hex id")
        with self._lock, self._db:
            now = self._clock()
            self._retire_expired(now)
            existing = self._db.execute(
                "SELECT id, issued_at, tag FROM directives WHERE kind = ? AND target = ?",
                (kind.value, target)).fetchone()
            if existing is None:
                if self._count() >= MAX_ACTIVE:
                    return None
                if kind in BLOCK_KINDS and self._count(_BLOCK_VALUES) >= MAX_CLOSED_PATHS:
                    return None
                if kind in CLIENT_BLOCK_KINDS and self._count(_CLIENT_BLOCK_VALUES) >= MAX_CLIENT_CLOSURES:
                    return None
                directive = Directive(secrets.token_hex(8), kind, target, value,
                                      now, now + ttl_seconds, reason, tag)
                self._record(now, "issued", kind.value, target, reason)
            else:
                directive = Directive(existing[0], kind, target, value,
                                      existing[1], now + ttl_seconds, reason, tag or str(existing[2]))
            self._db.execute(
                "INSERT OR REPLACE INTO directives"
                " (id, kind, target, value, issued_at, expires_at, reason, tag)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (directive.id, kind.value, directive.target, directive.value,
                 directive.issued_at, directive.expires_at, directive.reason, directive.tag))
            return directive

    def revoke(self, kind: Kind, target: str, reason: str = "") -> bool:
        """Withdraw a directive now instead of letting it run out."""
        try:
            target = _target(kind, target)
        except ValueError:
            return False
        with self._lock, self._db:
            now = self._clock()
            self._retire_expired(now)
            cursor = self._db.execute(
                "DELETE FROM directives WHERE kind = ? AND target = ?", (kind.value, target))
            if cursor.rowcount > 0:
                self._record(now, "revoked", kind.value, target, str(reason)[:_MAX_REASON])
            return cursor.rowcount > 0

    def active(self) -> tuple[Directive, ...]:
        """Every unexpired directive that passes the same bounds `issue` enforces.

        A row this process did not write is not trusted to be well-formed, and
        closures beyond the cap are not honoured however they got there."""
        with self._lock:
            now = self._clock()
            rows = self._db.execute(
                "SELECT id, kind, target, value, issued_at, expires_at, reason, tag"
                " FROM directives WHERE expires_at > ? ORDER BY issued_at, id LIMIT ?",
                (now, MAX_ACTIVE)).fetchall()
        directives, closures, client_closures = [], 0, 0
        for row in rows:
            directive = _read(row, now)
            if directive is None:
                continue
            if directive.kind in BLOCK_KINDS:
                closures += 1
                if closures > MAX_CLOSED_PATHS:
                    continue
            if directive.kind in CLIENT_BLOCK_KINDS:
                client_closures += 1
                if client_closures > MAX_CLIENT_CLOSURES:
                    continue
            directives.append(directive)
        return tuple(directives)

    def history(self, limit: int = 50) -> tuple[Event, ...]:
        """The most recent issue / revoke / expiry events, newest first. An expiry
        is noted the next time the store is written, stamped with when it fell due."""
        with self._lock:
            rows = self._db.execute(
                "SELECT at, action, kind, target, reason FROM history"
                " ORDER BY seq DESC LIMIT ?", (max(1, min(int(limit), _MAX_HISTORY)),)).fetchall()
        return tuple(Event(float(at), str(action), str(kind), str(target), str(reason))
                     for at, action, kind, target, reason in rows)

    def beat(self, *capabilities: str) -> None:
        """An enforcer records that it is alive and what it can carry out."""
        with self._lock, self._db:
            now = self._clock()
            self._db.executemany(
                "INSERT OR REPLACE INTO enforcers (name, seen_at) VALUES (?, ?)",
                [(str(capability)[:64], now) for capability in capabilities])

    def enforcer_seen(self, capability: str,
                      within_seconds: float = ENFORCER_FRESH_SECONDS) -> bool:
        """Is some enforcer carrying this kind of directive out right now? Without
        one, a directive is a decision nobody acts on — and the console must say so."""
        with self._lock:
            row = self._db.execute(
                "SELECT seen_at FROM enforcers WHERE name = ?", (capability,)).fetchone()
            return row is not None and self._clock() - row[0] <= within_seconds

    def now(self) -> float:
        return self._clock()

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """One locked transaction on the shared file — for the sibling tables that
        live beside the directives (mirage.closures keeps its proposals here)."""
        with self._lock, self._db:
            yield self._db

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _count(self, kinds: tuple[str, ...] | None = None) -> int:
        if kinds is None:
            return self._db.execute("SELECT COUNT(*) FROM directives").fetchone()[0]
        marks = ", ".join("?" for _ in kinds)
        return self._db.execute(
            f"SELECT COUNT(*) FROM directives WHERE kind IN ({marks})", kinds).fetchone()[0]

    def _retire_expired(self, now: float) -> None:
        expired = self._db.execute(
            "SELECT kind, target, reason, expires_at FROM directives WHERE expires_at <= ?",
            (now,)).fetchall()
        for kind, target, reason, expires_at in expired:
            self._record(expires_at, "expired", str(kind), str(target), str(reason))
        if expired:
            self._db.execute("DELETE FROM directives WHERE expires_at <= ?", (now,))

    def _record(self, at: float, action: str, kind: str, target: str, reason: str) -> None:
        self._db.execute(
            "INSERT INTO history (at, action, kind, target, reason) VALUES (?, ?, ?, ?, ?)",
            (at, action, kind, target, reason))
        self._db.execute(
            "DELETE FROM history WHERE seq <= (SELECT MAX(seq) FROM history) - ?", (_MAX_HISTORY,))


def _target(kind: Kind, target: str) -> str:
    if kind is Kind.SLOW_CLIENT:
        client = normalize_client(target)
        if client is None:
            raise ValueError("not a client address")
        return client
    if kind in CLIENT_BLOCK_KINDS:
        return client_target(*split_client_target(target))
    return closable(target)


def _keep_private(path: Path) -> None:
    """Whoever can write this file can slow any client or close any path, so it
    is ours alone: created 0600, and refused if it belongs to someone else or is
    a symlink. (Windows ACLs are outside the stdlib's portable checks, as in
    secret.py — the operator keeps ~/.mirage private there.)"""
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
    identifier, kind, target, value, issued_at, expires_at, reason, tag = row
    try:
        kind = Kind(kind)
        checked, value = _checked(kind, target, value)
        issued_at, expires_at = float(issued_at), float(expires_at)
    except (ValueError, TypeError):
        return None
    if kind in CLOSURE_KINDS and checked != target:
        return None   # a closure is stored in its canonical spelling or not at all
    if not now < expires_at <= now + MAX_TTL_SECONDS:
        return None
    tag = tag if type(tag) is str and _TAG.fullmatch(tag) else ""
    return Directive(str(identifier), kind, checked, value, issued_at, expires_at, str(reason), tag)


class DirectiveFeed:
    """The edge's read side: a snapshot refreshed off the request path.

    Expiry is checked again on every lookup, so if the feed thread stalls or the
    file becomes unreadable the edge stops enforcing on its own instead of
    holding on to a decision nobody is renewing.

    `slows` says whether this edge may act against a client address at all — to
    slow one, or to close a path to one. An edge that may not still closes paths
    for everyone: that is the same for every client, so it does not depend on
    knowing who the client is."""

    def __init__(self, store: DirectiveStore, clock: Callable[[], float] = time.time,
                 slows: bool = True):
        self._store = store
        self._clock = clock
        self._slows = slows
        self._slow: dict[str, tuple[float, float]] = {}
        self._exact: dict[str, float] = {}
        self._subtrees: dict[str, float] = {}
        self._client_exact: dict[str, dict[str, float]] = {}      # address -> {path: expires_at}
        self._client_subtrees: dict[str, dict[str, float]] = {}
        self._last_beat = float("-inf")

    @property
    def slows(self) -> bool:
        return self._slows

    def refresh(self) -> None:
        try:
            now = self._clock()
            if now - self._last_beat >= _BEAT_SECONDS:
                self._store.beat(*((CAN_BLOCK, CAN_SLOW, CAN_BLOCK_CLIENT) if self._slows else (CAN_BLOCK,)))
                self._last_beat = now
            directives = self._store.active()
        except sqlite3.Error:
            return  # keep the last snapshot; its entries still expire by themselves
        # Build aside, then swap the references: request threads read without a lock.
        self._slow = {directive.target: (directive.value, directive.expires_at)
                      for directive in directives
                      if directive.kind is Kind.SLOW_CLIENT and self._slows}
        self._exact = {directive.target: directive.expires_at
                       for directive in directives if directive.kind is Kind.BLOCK_PATH}
        self._subtrees = {directive.target: directive.expires_at
                          for directive in directives if directive.kind is Kind.BLOCK_SUBTREE}
        client_exact: dict[str, dict[str, float]] = {}
        client_subtrees: dict[str, dict[str, float]] = {}
        if self._slows:
            for directive in directives:
                if directive.kind in CLIENT_BLOCK_KINDS:
                    address, path = split_client_target(directive.target)
                    table = client_subtrees if directive.kind is Kind.BLOCK_CLIENT_SUBTREE else client_exact
                    table.setdefault(address, {})[path] = directive.expires_at
        self._client_exact, self._client_subtrees = client_exact, client_subtrees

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

    def closing(self) -> bool:
        """Is anything closed at all? Lets a request skip reading its path closely."""
        return bool(self._exact or self._subtrees)

    def closed(self, readings: Iterable[str]) -> str | None:
        """The closed path covering one of these readings of a request path."""
        now = self._clock()
        return covering(
            readings,
            [path for path, expires_at in self._exact.items() if expires_at > now],
            [path for path, expires_at in self._subtrees.items() if expires_at > now])


    def closing_for_clients(self) -> bool:
        """Is any path closed to one client only?"""
        return bool(self._client_exact or self._client_subtrees)

    def closed_for(self, client: str, readings: Iterable[str]) -> str | None:
        """The path closed to this one client that covers one of these readings.
        Always None on an edge that may not act on client addresses."""
        address = normalize_client(client) or ""
        exact, subtrees = self._client_exact.get(address), self._client_subtrees.get(address)
        if not exact and not subtrees:
            return None
        now = self._clock()
        return covering(
            readings,
            [path for path, expires_at in (exact or {}).items() if expires_at > now],
            [path for path, expires_at in (subtrees or {}).items() if expires_at > now])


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
