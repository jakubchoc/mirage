"""Closing a path at the edge — one lever, and who may pull it.

When a hole is being used, the fastest safe move is often not to patch it but
to take the path away: the edge answers it with 503 for everyone until someone
has fixed the app. This module is that lever, and the rule for who pulls it:

  the operator   always may — `python -m mirage close <path>`, or the Close
                 button on a proposal in the console;
  an agent       pulls it by itself ONLY in the fully autonomous setting
                 (MIRAGE_AUTONOMY=autonomous with MIRAGE_APPROVAL=auto). In every
                 other setting its request becomes a PROPOSAL: the operator is
                 alerted, the console shows it with a Close button, and nothing
                 is closed until he presses it.

Three promises hold in both settings:

  nothing is closed unseen    every closure and every proposal lives in the one
                              store the console and the alerts are driven from —
                              there is no second way to close a path;
  everything is undone at once  Reopen (one path, or all) takes effect within
                              the edge's next read of the store, half a second;
  the operator's word stands  a path he reopened or a proposal he dismissed is
                              not closed again by an agent for a day — it may
                              only ask again.

And the bounds on the lever itself: a closure names one path (or, when asked, a
path and what lies beneath it), never the root; it always expires (at most an
hour ahead; closing again extends it); and there are never more than a handful
at once (directives.MAX_CLOSED_PATHS).

A closure is an instruction, not an effect: it closes nothing until an edge is
reading directives, and `enforced()` says whether one is.
"""
from __future__ import annotations

import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

from .directives import (
    BLOCK_KINDS, CAN_BLOCK, MAX_CLOSED_PATHS, MAX_TTL_SECONDS, DirectiveStore, Kind,
)
from .paths import closable

DEFAULT_MINUTES = 15
MAX_MINUTES = int(MAX_TTL_SECONDS // 60)
# How long a proposal waits for the operator, and how long his decision on a path
# (closed it, reopened it, dismissed it) stands against an agent.
STANDING_SECONDS = 24 * 3600.0
MAX_REQUESTS = 64
_MAX_TEXT = 200
_ID = re.compile(r"[0-9a-f]{16}")


class ClosureRefused(RuntimeError):
    """The request was well-formed but cannot be honoured (no room, or no such proposal)."""


class State(Enum):
    PROPOSED = "proposed"      # an agent asked; the operator has not decided
    APPROVED = "approved"      # the operator closed it: an agent may keep it closed
    REOPENED = "reopened"      # the operator reopened it: an agent may not close it
    DISMISSED = "dismissed"    # the operator said no: an agent may not ask again yet


class Outcome(Enum):
    CLOSED = "closed"          # the path is closed (or its closure was extended)
    PROPOSED = "proposed"      # the operator has been asked; nothing is closed
    OVERRULED = "overruled"    # the operator reopened or dismissed this path; left alone
    REFUSED = "refused"        # no room for another closure or proposal


@dataclass(frozen=True)
class Closure:
    path: str            # canonical spelling (see mirage.paths)
    subtree: bool        # False: this exact path; True: and everything beneath it
    reason: str
    since: float         # wall clock
    until: float

    def covers(self, canonical_path: str) -> bool:
        if canonical_path == self.path:
            return True
        return self.subtree and canonical_path.startswith(self.path + "/")


@dataclass(frozen=True)
class Proposal:
    id: str
    path: str
    subtree: bool
    reason: str
    by: str              # who asked: "agent 03", "command line", ...
    minutes: float       # how long the closure would last
    state: State
    since: float
    until: float


@dataclass(frozen=True)
class Requested:
    outcome: Outcome
    closure: Closure | None = None
    proposal: Proposal | None = None


class Closures:
    def __init__(self, store: DirectiveStore, agent_may_act: bool = False):
        self._store = store
        self._agent_may_act = bool(agent_may_act)
        with store.session() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS closure_requests ("
                " id TEXT PRIMARY KEY,"
                " path TEXT NOT NULL,"
                " subtree INTEGER NOT NULL,"
                " state TEXT NOT NULL,"
                " reason TEXT NOT NULL,"
                " by TEXT NOT NULL,"
                " minutes REAL NOT NULL,"
                " created_at REAL NOT NULL,"
                " expires_at REAL NOT NULL,"
                " UNIQUE (path, subtree))"
            )

    @property
    def agent_may_act(self) -> bool:
        """True only in the fully autonomous setting; otherwise an agent proposes."""
        return self._agent_may_act

    @agent_may_act.setter
    def agent_may_act(self, allowed: bool) -> None:
        self._agent_may_act = bool(allowed)

    # ------------------------------------------------------------- the operator

    def close(self, path: str, *, subtree: bool = False, minutes: float = DEFAULT_MINUTES,
              reason: str = "") -> Closure:
        """The operator closes a path (or extends its closure). ValueError for a
        path or a lifetime that cannot be honoured; ClosureRefused when too many
        are closed. Whatever was pending on this path is settled by it."""
        closure = self._close(closable(path), subtree, minutes, reason)
        self._forget(closure.path, subtree)
        return closure

    def reopen(self, path: str, reason: str = "") -> int:
        """The operator reopens a path now. Returns how many closures (exact,
        subtree) were lifted. Each is remembered as reopened by him, so an agent
        does not close it again and the console can offer to close it again."""
        try:
            path = closable(path)
        except ValueError:
            return 0
        lifted = 0
        for closure in self.active():
            if closure.path != path:
                continue
            kind = Kind.BLOCK_SUBTREE if closure.subtree else Kind.BLOCK_PATH
            if self._store.revoke(kind, path, reason):
                lifted += 1
                minutes = max(1.0, min(MAX_MINUTES, (closure.until - closure.since) / 60.0))
                self._remember(path, closure.subtree, State.REOPENED, closure.reason,
                               "you reopened it", minutes)
        return lifted

    def reopen_all(self, reason: str = "") -> int:
        """Reopen every closed path at once."""
        return sum(self.reopen(path, reason) for path in {closure.path for closure in self.active()})

    def accept(self, proposal_id: str) -> Closure:
        """The operator presses Close on a proposal (or Close again on a path he
        reopened). From then on an agent may keep that path closed for him."""
        proposal = self._proposal(proposal_id)
        if proposal is None or proposal.state not in (State.PROPOSED, State.REOPENED):
            raise ClosureRefused("no such proposal — it was decided already or has lapsed")
        closure = self._close(proposal.path, proposal.subtree, proposal.minutes, proposal.reason)
        self._remember(proposal.path, proposal.subtree, State.APPROVED, proposal.reason,
                       proposal.by, proposal.minutes)
        return closure

    def dismiss(self, proposal_id: str) -> bool:
        """The operator says no. The proposal disappears and is not made again for a day."""
        proposal = self._proposal(proposal_id)
        if proposal is None or proposal.state not in (State.PROPOSED, State.REOPENED):
            return False
        self._remember(proposal.path, proposal.subtree, State.DISMISSED, proposal.reason,
                       proposal.by, proposal.minutes)
        return True

    # ------------------------------------------------- an agent (or any proposer)

    def request(self, path: str, *, reason: str, by: str, subtree: bool = False,
                minutes: float = DEFAULT_MINUTES) -> Requested:
        """Ask for a path to be closed. This is the ONLY entry point for anything
        that is not the operator, and it decides by the rule at the top of this
        module: close it (fully autonomous, or the operator already closed this
        path himself), ask him (everything else), or leave it alone (he reopened
        or dismissed it)."""
        path = closable(path)
        _minutes(minutes)
        standing = self._standing(path, subtree)
        state = standing.state if standing is not None else None
        if state in (State.REOPENED, State.DISMISSED):
            return Requested(Outcome.OVERRULED, proposal=standing)
        if state is State.APPROVED or self._agent_may_act:
            try:
                closure = self._close(path, subtree, minutes, f"{reason} — closed by {by}"[:_MAX_TEXT])
            except ClosureRefused:
                return Requested(Outcome.REFUSED)
            if state is State.PROPOSED:
                self._forget(path, subtree)
            return Requested(Outcome.CLOSED, closure=closure)
        proposal = self._remember(path, subtree, State.PROPOSED, reason, by, minutes)
        return Requested(Outcome.PROPOSED if proposal is not None else Outcome.REFUSED, proposal=proposal)

    propose = request   # what the operator's command line calls it

    # ---------------------------------------------------------------- reading

    def active(self) -> tuple[Closure, ...]:
        return tuple(_closure(directive) for directive in self._store.active()
                     if directive.kind in BLOCK_KINDS)

    def proposals(self) -> tuple[Proposal, ...]:
        """What waits on the operator: paths an agent asked to close, and paths he
        reopened (so he can close them again). Oldest first."""
        return tuple(proposal for proposal in self._requests()
                     if proposal.state in (State.PROPOSED, State.REOPENED))

    def enforced(self) -> bool:
        """Is an edge closing paths right now?"""
        return self._store.enforcer_seen(CAN_BLOCK)

    def history(self, limit: int = 200) -> tuple:
        """Recent closings, reopenings and expiries of paths, newest first."""
        kinds = {kind.value for kind in BLOCK_KINDS}
        return tuple(event for event in self._store.history(limit) if event.kind in kinds)

    # --------------------------------------------------------------- internals

    def _close(self, path: str, subtree: bool, minutes: float, reason: str) -> Closure:
        _minutes(minutes)
        kind = Kind.BLOCK_SUBTREE if subtree else Kind.BLOCK_PATH
        directive = self._store.issue(kind, path, 0, minutes * 60.0, reason)
        if directive is None:
            raise ClosureRefused(f"{MAX_CLOSED_PATHS} paths are already closed — reopen one first")
        return _closure(directive)

    def _requests(self) -> tuple[Proposal, ...]:
        now = self._store.now()
        with self._store.session() as db:
            rows = db.execute(
                "SELECT id, path, subtree, state, reason, by, minutes, created_at, expires_at"
                " FROM closure_requests WHERE expires_at > ? ORDER BY created_at, id LIMIT ?",
                (now, MAX_REQUESTS)).fetchall()
        return tuple(proposal for proposal in map(_read, rows) if proposal is not None)

    def _standing(self, path: str, subtree: bool) -> Proposal | None:
        return next((proposal for proposal in self._requests()
                     if proposal.path == path and proposal.subtree == subtree), None)

    def _proposal(self, proposal_id: str) -> Proposal | None:
        if type(proposal_id) is not str or not _ID.fullmatch(proposal_id):
            return None
        return next((proposal for proposal in self._requests() if proposal.id == proposal_id), None)

    def _forget(self, path: str, subtree: bool) -> None:
        with self._store.session() as db:
            db.execute("DELETE FROM closure_requests WHERE path = ? AND subtree = ?", (path, int(subtree)))

    def _remember(self, path: str, subtree: bool, state: State, reason: str, by: str,
                  minutes: float) -> Proposal | None:
        """Set where this path stands. One row per (path, subtree); a proposal that
        is merely repeated keeps its id and its place in the queue. Returns None
        when there is no room for a new proposal — the operator's own decisions
        always find room."""
        now = self._store.now()
        reason, by = str(reason)[:_MAX_TEXT], str(by)[:_MAX_TEXT]
        with self._store.session() as db:
            db.execute("DELETE FROM closure_requests WHERE expires_at <= ?", (now,))
            existing = db.execute(
                "SELECT id, state, created_at FROM closure_requests WHERE path = ? AND subtree = ?",
                (path, int(subtree))).fetchone()
            if existing is None:
                count = db.execute("SELECT COUNT(*) FROM closure_requests").fetchone()[0]
                if count >= MAX_REQUESTS:
                    if state is State.PROPOSED:
                        return None
                    db.execute("DELETE FROM closure_requests WHERE id = (SELECT id FROM closure_requests"
                               " ORDER BY (state = 'dismissed') DESC, created_at LIMIT 1)")
                identifier, created = secrets.token_hex(8), now
            elif existing[1] == state.value:
                identifier, created = existing[0], existing[2]
            else:
                identifier, created = existing[0], now
            db.execute(
                "INSERT OR REPLACE INTO closure_requests"
                " (id, path, subtree, state, reason, by, minutes, created_at, expires_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (identifier, path, int(subtree), state.value, reason, by, float(minutes),
                 created, now + STANDING_SECONDS))
        return Proposal(identifier, path, bool(subtree), reason, by, float(minutes), state,
                        created, now + STANDING_SECONDS)


class Announcer:
    """Says out loud every change to what is closed or proposed — whoever made
    it. It reads the store, not the code paths that write to it, so there is no
    way to close a path that does not pass through here: the command line in
    another process, an agent, a row written by hand all look the same."""

    def __init__(self, closures: Closures, tell: Callable[..., None]):
        self._closures = closures
        self._tell = tell
        self._closed: dict[tuple[str, bool], Closure] = {}
        self._proposed: set[str] = set()

    def poll(self) -> None:
        closed = {(closure.path, closure.subtree): closure for closure in self._closures.active()}
        proposed = {proposal.id: proposal for proposal in self._closures.proposals()
                    if proposal.state is State.PROPOSED}
        enforced = self._closures.enforced() if closed else True
        for key, closure in closed.items():
            if key not in self._closed:
                self._tell(_closed_line(closure, enforced), "path_closed", path=closure.path,
                           subtree=closure.subtree, until=closure.until, enforced=enforced)
        for (path, subtree) in self._closed.keys() - closed.keys():
            self._tell(f"PATH OPEN AGAIN {_scope(path, subtree)} — reopened or expired.",
                       "path_reopened", path=path, subtree=subtree)
        for identifier, proposal in proposed.items():
            if identifier not in self._proposed:
                self._tell(
                    f"CLOSE PROPOSED {_scope(proposal.path, proposal.subtree)} by {proposal.by}: "
                    f"{proposal.reason or 'no reason given'}. Nothing is closed — decide in the "
                    f"console (Close / Dismiss).",
                    "close_proposed", path=proposal.path, subtree=proposal.subtree, by=proposal.by)
        self._closed, self._proposed = closed, set(proposed)


def _scope(path: str, subtree: bool) -> str:
    return f"{path} and everything beneath it" if subtree else path


def _closed_line(closure: Closure, enforced: bool) -> str:
    until = time.strftime("%H:%M UTC", time.gmtime(closure.until))
    line = (f"PATH CLOSED {_scope(closure.path, closure.subtree)} — 503 for everyone until {until}. "
            f"{closure.reason or 'no reason given'}. Reopen: the console, or "
            f"python -m mirage reopen {closure.path}")
    return line if enforced else line + " — NOT ENFORCED: no MIRAGE edge is reading directives."


def _minutes(minutes: float) -> None:
    if type(minutes) not in (int, float) or not 0 < minutes <= MAX_MINUTES:
        raise ValueError(f"a closure lasts more than 0 and at most {MAX_MINUTES} minutes")


def _read(row: tuple) -> Proposal | None:
    """A row this process did not write is input to validate, like a directive."""
    identifier, path, subtree, state, reason, by, minutes, created_at, expires_at = row
    try:
        state = State(state)
        if closable(path) != path or not _ID.fullmatch(str(identifier)):
            return None
        minutes = float(minutes)
        _minutes(minutes)
        return Proposal(str(identifier), path, bool(subtree), str(reason)[:_MAX_TEXT],
                        str(by)[:_MAX_TEXT], minutes, state, float(created_at), float(expires_at))
    except (ValueError, TypeError):
        return None


def _closure(directive) -> Closure:
    return Closure(directive.target, directive.kind is Kind.BLOCK_SUBTREE, directive.reason,
                   directive.issued_at, directive.expires_at)
