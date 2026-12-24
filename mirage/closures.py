"""Closing a path at the edge — one lever, two reaches, and who may pull it.

When a hole is being used, the fastest safe move is often not to patch it but
to take the path away until someone has fixed the app. The edge answers it 503:

  for one attacker   every address MIRAGE attributes to him is refused; everyone
                     else keeps using the path. The gentle reach — a business
                     loses nothing but the attacker's requests. It follows him:
                     an address later linked to him is added (mirage.attribution).
                     It needs the edge to know client addresses
                     (MIRAGE_TRUSTED_PROXIES), and it holds only against the
                     addresses MIRAGE has linked: a fresh one gets through until
                     it is.
  for everyone       nobody reaches the path. The sure reach, and the one that
                     costs the business the path while it lasts.

Who may pull it:

  the operator   always, either reach — `python -m mirage close <path>`
                 (`--attacker <address>…` for the gentle one), or the Close
                 button on a proposal in the console;
  an agent       by itself ONLY in the autonomous mode, and then only for one
                 attacker unless the operator has allowed it to close a path for
                 everyone (MIRAGE_AGENT_CLOSES=everyone). In every other case its
                 request becomes a PROPOSAL: the operator is alerted, the console
                 shows it with the buttons, and nothing is closed until he
                 presses one.

Three promises hold whoever pulled it:

  nothing is closed unseen      every closure and every proposal lives in the one
                                store the console and the alerts are driven from —
                                there is no second way to close a path;
  everything is undone at once  Reopen (one closure, or all) takes effect within
                                the edge's next read of the store, half a second;
  the operator's word stands    what he reopened or dismissed is not closed again
                                by an agent for a day, in that reach or a wider
                                one — it may only ask again.

And the bounds on the lever itself: a closure names one path (or, when asked, a
path and what lies beneath it), never the root; it always expires (at most an
hour ahead; closing again extends it); there are never more than a handful for
everyone at once (directives.MAX_CLOSED_PATHS), and one attacker's closure names
a bounded number of addresses (MAX_ADDRESSES).

A closure is an instruction, not an effect: it closes nothing until an edge is
reading directives, and `enforced()` says whether one is.
"""
from __future__ import annotations

import re
import secrets
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Enum

from .directives import (
    BLOCK_KINDS, CAN_BLOCK, CAN_BLOCK_CLIENT, CLIENT_BLOCK_KINDS, CLOSURE_KINDS, MAX_CLIENT_CLOSURES,
    MAX_CLOSED_PATHS, MAX_TTL_SECONDS, DirectiveStore, Kind, client_target, normalize_client,
    split_client_target,
)
from .paths import closable

DEFAULT_MINUTES = 15
MAX_MINUTES = int(MAX_TTL_SECONDS // 60)
# How long a proposal waits for the operator, and how long his decision on a path
# (closed it, reopened it, dismissed it) stands against an agent.
STANDING_SECONDS = 24 * 3600.0
MAX_REQUESTS = 64
MAX_ADDRESSES = 32        # how many addresses one attacker's closure may name
EVERYONE = ""             # the scope of a closure that applies to every client
_MAX_TEXT = 200
_ID = re.compile(r"[0-9a-f]{16}")
_TABLE = (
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
    " addresses TEXT NOT NULL DEFAULT '')"
)
_COLUMNS = "id, path, subtree, state, reason, by, minutes, created_at, expires_at"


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
    path: str                          # canonical spelling (see mirage.paths)
    subtree: bool                      # False: this exact path; True: and everything beneath it
    reason: str
    since: float                       # wall clock
    until: float
    group: str = EVERYONE              # "" — closed for everyone; else the id of one attacker's closure
    addresses: tuple[str, ...] = ()    # ... and every address of his it is enforced on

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
    by: str                            # who asked: "agent 03", "command line", ...
    minutes: float                     # how long the closure would last
    state: State
    since: float
    until: float
    addresses: tuple[str, ...] = ()    # the attacker's addresses; empty: the proposal is for everyone


@dataclass(frozen=True)
class Requested:
    outcome: Outcome
    closure: Closure | None = None
    proposal: Proposal | None = None


class Closures:
    def __init__(self, store: DirectiveStore, agent_may_act: bool = False,
                 agent_closes_everyone: bool = False):
        self._store = store
        self._agent_may_act = bool(agent_may_act)
        self._agent_closes_everyone = bool(agent_closes_everyone)
        with store.session() as db:
            columns = [row[1] for row in db.execute("PRAGMA table_info(closure_requests)")]
            if columns and "addresses" not in columns:
                # From before a closure had a reach: every row was "for everyone".
                db.execute("ALTER TABLE closure_requests RENAME TO closure_requests_unscoped")
                db.execute(_TABLE)
                db.execute(f"INSERT INTO closure_requests ({_COLUMNS}) SELECT {_COLUMNS}"
                           " FROM closure_requests_unscoped")
                db.execute("DROP TABLE closure_requests_unscoped")
            else:
                db.execute(_TABLE)

    @property
    def agent_may_act(self) -> bool:
        """True only in the autonomous mode; otherwise an agent proposes."""
        return self._agent_may_act

    @agent_may_act.setter
    def agent_may_act(self, allowed: bool) -> None:
        self._agent_may_act = bool(allowed)

    @property
    def agent_closes_everyone(self) -> bool:
        """May an acting agent close a path for everyone, or only for the attacker?"""
        return self._agent_closes_everyone

    # ------------------------------------------------------------- the operator

    def close(self, path: str, *, subtree: bool = False, minutes: float = DEFAULT_MINUTES,
              reason: str = "", addresses: Iterable[str] | str = ()) -> Closure:
        """The operator closes a path (or extends its closure) — for everyone, or
        with `addresses` for the one attacker they belong to. ValueError for a
        path, an address or a lifetime that cannot be honoured; ClosureRefused
        when there is no room. Whatever was pending in that reach is settled."""
        path, addresses = closable(path), _addresses(addresses)
        closure = self._close(path, subtree, minutes, reason, addresses)
        if addresses:
            self._forget_ids(row.id for row in self._rows(path, subtree) if set(row.addresses) & set(closure.addresses))
        else:
            self._forget_ids(row.id for row in self._rows(path, subtree))
        return closure

    def reopen(self, path: str, reason: str = "", scope: str | None = None) -> int:
        """The operator reopens a path now. `scope`: None lifts every closure on
        it; EVERYONE only the one that applies to everyone; an attacker's closure
        is named by its group id or by any address in it. Returns how many
        closures were lifted. Each is remembered as reopened by him, so an agent
        does not close it again and the console can offer to close it again."""
        try:
            path = closable(path)
        except ValueError:
            return 0
        return sum(self._reopen(closure, reason) for closure in self.active()
                   if closure.path == path and _in_scope(closure, scope))

    def reopen_all(self, reason: str = "") -> int:
        """Reopen every closed path at once, in every reach."""
        return sum(self._reopen(closure, reason) for closure in self.active())

    def accept(self, proposal_id: str, everyone: bool = False) -> Closure:
        """The operator presses Close on a proposal (or Close again on what he
        reopened). `everyone` widens a proposal made for one attacker to every
        client. From then on an agent may keep it closed for him."""
        proposal = self._proposal(proposal_id)
        if proposal is None or proposal.state not in (State.PROPOSED, State.REOPENED):
            raise ClosureRefused("no such proposal — it was decided already or has lapsed")
        addresses = () if everyone else proposal.addresses
        closure = self._close(proposal.path, proposal.subtree, proposal.minutes, proposal.reason, addresses)
        if proposal.addresses and not addresses:
            self._forget_ids([proposal.id])
        self._remember(proposal.path, proposal.subtree, State.APPROVED, proposal.reason,
                       proposal.by, proposal.minutes, closure.addresses)
        return closure

    def dismiss(self, proposal_id: str) -> bool:
        """The operator says no. The proposal disappears and is not made again for a day."""
        proposal = self._proposal(proposal_id)
        if proposal is None or proposal.state not in (State.PROPOSED, State.REOPENED):
            return False
        self._remember(proposal.path, proposal.subtree, State.DISMISSED, proposal.reason,
                       proposal.by, proposal.minutes, proposal.addresses)
        return True

    # ------------------------------------------------- an agent (or any proposer)

    def request(self, path: str, *, reason: str, by: str, subtree: bool = False,
                minutes: float = DEFAULT_MINUTES, addresses: Iterable[str] | str = (),
                certain: bool = True) -> Requested:
        """Ask for a path to be closed — with `addresses`, only to the attacker
        they belong to. This is the ONLY entry point for anything that is not the
        operator, and it decides by the rule at the top of this module: close it
        (the autonomous mode within the reach it is allowed, or the operator
        already closed this himself), ask him (everything else), or leave it
        alone (he reopened or dismissed it). A caller that is not sure of what it
        found says `certain=False`: that is only ever a question for the operator,
        in every mode."""
        path, addresses = closable(path), _addresses(addresses)
        _minutes(minutes)
        rows = self._rows(path, subtree)
        wanted = set(addresses)
        for row in rows:
            # His no to this attacker stands against closing it to this attacker or to
            # everyone; his no to closing it for everyone does not forbid the gentler reach.
            if row.state in (State.REOPENED, State.DISMISSED) and (not wanted or wanted & set(row.addresses)):
                return Requested(Outcome.OVERRULED, proposal=row)
        standing = next((row for row in rows if _same_reach(row.addresses, addresses)), None)
        state = standing.state if standing is not None else None
        allowed = (certain is True and self._agent_may_act
                   and (bool(addresses) or self._agent_closes_everyone))
        if state is State.APPROVED or allowed:
            try:
                closure = self._close(path, subtree, minutes, f"{reason} — closed by {by}"[:_MAX_TEXT], addresses)
            except ClosureRefused:
                return Requested(Outcome.REFUSED)
            if state is State.PROPOSED:
                self._forget_ids([standing.id])
            return Requested(Outcome.CLOSED, closure=closure)
        proposal = self._remember(path, subtree, State.PROPOSED, reason, by, minutes, addresses)
        return Requested(Outcome.PROPOSED if proposal is not None else Outcome.REFUSED, proposal=proposal)

    propose = request   # what the operator's command line calls it

    def widen(self, closure: Closure, addresses: Iterable[str]) -> tuple[str, ...]:
        """Extend one attacker's closure to more of his addresses, for the time it
        has left — the closure following him, not a new decision. An address the
        operator reopened or dismissed this path for is left alone. Returns the
        addresses added."""
        if not closure.addresses:
            return ()
        spared = {address for row in self._rows(closure.path, closure.subtree)
                  if row.state in (State.REOPENED, State.DISMISSED) for address in row.addresses}
        known = set(closure.addresses)
        fresh = sorted({client for client in map(normalize_client, addresses)
                        if client is not None and client not in known and client not in spared})
        fresh = fresh[:max(0, MAX_ADDRESSES - len(known))]
        remaining = min(closure.until - self._store.now(), MAX_TTL_SECONDS)
        if not fresh or remaining <= 0:
            return ()
        kind = Kind.BLOCK_CLIENT_SUBTREE if closure.subtree else Kind.BLOCK_CLIENT_PATH
        tag = closure.group if _ID.fullmatch(closure.group) else ""
        return tuple(address for address in fresh
                     if self._store.issue(kind, client_target(address, closure.path), 0, remaining,
                                          closure.reason, tag) is not None)

    # ---------------------------------------------------------------- reading

    def active(self) -> tuple[Closure, ...]:
        """What is closed now: each closure for everyone, and each attacker's
        closure as one entry naming all his addresses."""
        everyone: list[Closure] = []
        groups: dict[tuple[str, bool, str], list] = {}
        for directive in self._store.active():
            if directive.kind in BLOCK_KINDS:
                everyone.append(Closure(directive.target, directive.kind is Kind.BLOCK_SUBTREE,
                                        directive.reason, directive.issued_at, directive.expires_at))
            elif directive.kind in CLIENT_BLOCK_KINDS:
                address, path = split_client_target(directive.target)
                key = (path, directive.kind is Kind.BLOCK_CLIENT_SUBTREE, directive.tag or address)
                groups.setdefault(key, []).append((address, directive))
        attackers = [
            Closure(path, subtree, members[0][1].reason,
                    min(directive.issued_at for _, directive in members),
                    max(directive.expires_at for _, directive in members),
                    group, tuple(sorted(address for address, _ in members)))
            for (path, subtree, group), members in groups.items()]
        return tuple(everyone + attackers)

    def proposals(self) -> tuple[Proposal, ...]:
        """What waits on the operator: paths an agent asked to close, and paths he
        reopened (so he can close them again). Oldest first."""
        return tuple(proposal for proposal in self._requests()
                     if proposal.state in (State.PROPOSED, State.REOPENED))

    def enforced(self, for_attacker: bool = False) -> bool:
        """Is an edge closing paths right now — for everyone, or (which also takes
        knowing client addresses) for one attacker?"""
        return self._store.enforcer_seen(CAN_BLOCK_CLIENT if for_attacker else CAN_BLOCK)

    def history(self, limit: int = 200) -> tuple:
        """Recent closings, reopenings and expiries of paths, newest first."""
        kinds = {kind.value for kind in CLOSURE_KINDS}
        return tuple(event for event in self._store.history(limit) if event.kind in kinds)

    # --------------------------------------------------------------- internals

    def _close(self, path: str, subtree: bool, minutes: float, reason: str,
               addresses: tuple[str, ...] = ()) -> Closure:
        _minutes(minutes)
        if not addresses:
            kind = Kind.BLOCK_SUBTREE if subtree else Kind.BLOCK_PATH
            directive = self._store.issue(kind, path, 0, minutes * 60.0, reason)
            if directive is None:
                raise ClosureRefused(f"{MAX_CLOSED_PATHS} paths are already closed — reopen one first")
            return Closure(path, subtree, directive.reason, directive.issued_at, directive.expires_at)
        # The same attacker already has this path closed to some of these addresses:
        # one closure, extended and grown, not a second one beside it.
        mine = [closure for closure in self.active() if closure.path == path
                and closure.subtree == subtree and set(closure.addresses) & set(addresses)]
        group = next((closure.group for closure in mine if _ID.fullmatch(closure.group)), secrets.token_hex(8))
        members = _addresses({*addresses, *(address for closure in mine for address in closure.addresses)})
        kind = Kind.BLOCK_CLIENT_SUBTREE if subtree else Kind.BLOCK_CLIENT_PATH
        known = {address for closure in mine for address in closure.addresses}
        issued, fresh = [], []
        for address in members:
            directive = self._store.issue(kind, client_target(address, path), 0, minutes * 60.0, reason, group)
            if directive is None:
                for added in fresh:      # all of his addresses, or none: no half-closed attacker
                    self._store.revoke(kind, client_target(added, path), "no room for the whole closure")
                raise ClosureRefused(f"{MAX_CLIENT_CLOSURES} addresses already have a path closed to "
                                     f"them — reopen one first")
            issued.append(directive)
            if address not in known:
                fresh.append(address)
        return Closure(path, subtree, reason[:_MAX_TEXT], min(directive.issued_at for directive in issued),
                       max(directive.expires_at for directive in issued), group, members)

    def _reopen(self, closure: Closure, reason: str) -> int:
        if closure.addresses:
            kind = Kind.BLOCK_CLIENT_SUBTREE if closure.subtree else Kind.BLOCK_CLIENT_PATH
            lifted = sum(self._store.revoke(kind, client_target(address, closure.path), reason)
                         for address in closure.addresses)
        else:
            lifted = self._store.revoke(Kind.BLOCK_SUBTREE if closure.subtree else Kind.BLOCK_PATH,
                                        closure.path, reason)
        if not lifted:
            return 0
        minutes = max(1.0, min(MAX_MINUTES, (closure.until - closure.since) / 60.0))
        self._remember(closure.path, closure.subtree, State.REOPENED, closure.reason,
                       "you reopened it", minutes, closure.addresses)
        return 1

    def _requests(self) -> tuple[Proposal, ...]:
        now = self._store.now()
        with self._store.session() as db:
            rows = db.execute(
                f"SELECT {_COLUMNS}, addresses FROM closure_requests WHERE expires_at > ?"
                " ORDER BY created_at, id LIMIT ?", (now, MAX_REQUESTS)).fetchall()
        return tuple(proposal for proposal in map(_read, rows) if proposal is not None)

    def _rows(self, path: str, subtree: bool) -> list[Proposal]:
        return [row for row in self._requests() if row.path == path and row.subtree == subtree]

    def _proposal(self, proposal_id: str) -> Proposal | None:
        if type(proposal_id) is not str or not _ID.fullmatch(proposal_id):
            return None
        return next((proposal for proposal in self._requests() if proposal.id == proposal_id), None)

    def _forget_ids(self, identifiers: Iterable[str]) -> None:
        with self._store.session() as db:
            db.executemany("DELETE FROM closure_requests WHERE id = ?", [(identifier,) for identifier in identifiers])

    def _remember(self, path: str, subtree: bool, state: State, reason: str, by: str,
                  minutes: float, addresses: tuple[str, ...] = ()) -> Proposal | None:
        """Set where this path stands in this reach. One row per path for everyone,
        and one per attacker (rows naming a common address are the same attacker); a
        proposal that is merely repeated keeps its id and its place in the queue.
        Returns None when there is no room for a new proposal — the operator's own
        decisions always find room."""
        now = self._store.now()
        reason, by = str(reason)[:_MAX_TEXT], str(by)[:_MAX_TEXT]
        with self._store.session() as db:
            db.execute("DELETE FROM closure_requests WHERE expires_at <= ?", (now,))
            rows = db.execute(
                "SELECT id, state, created_at, addresses FROM closure_requests WHERE path = ? AND subtree = ?",
                (path, int(subtree))).fetchall()
            existing = next((row for row in rows if _same_reach(tuple(str(row[3]).split()), addresses)), None)
            if existing is None:
                count = db.execute("SELECT COUNT(*) FROM closure_requests").fetchone()[0]
                if count >= MAX_REQUESTS:
                    if state is State.PROPOSED:
                        return None
                    db.execute("DELETE FROM closure_requests WHERE id = (SELECT id FROM closure_requests"
                               " ORDER BY (state = 'dismissed') DESC, created_at LIMIT 1)")
                identifier, created = secrets.token_hex(8), now
            else:
                identifier = existing[0]
                created = existing[2] if existing[1] == state.value else now
                addresses = tuple(sorted({*addresses, *str(existing[3]).split()}))[:MAX_ADDRESSES]
            db.execute(
                f"INSERT OR REPLACE INTO closure_requests ({_COLUMNS}, addresses)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (identifier, path, int(subtree), state.value, reason, by, float(minutes),
                 created, now + STANDING_SECONDS, " ".join(addresses)))
        return Proposal(identifier, path, bool(subtree), reason, by, float(minutes), state,
                        created, now + STANDING_SECONDS, addresses)


class Announcer:
    """Says out loud every change to what is closed or proposed — whoever made
    it. It reads the store, not the code paths that write to it, so there is no
    way to close a path that does not pass through here: the command line in
    another process, an agent, a row written by hand all look the same."""

    def __init__(self, closures: Closures, tell: Callable[..., None]):
        self._closures = closures
        self._tell = tell
        self._closed: dict[tuple[str, bool, str], Closure] = {}
        self._proposed: set[str] = set()

    def poll(self) -> None:
        closed = {(closure.path, closure.subtree, closure.group): closure
                  for closure in self._closures.active()}
        proposed = {proposal.id: proposal for proposal in self._closures.proposals()
                    if proposal.state is State.PROPOSED}
        enforced = {for_attacker: self._closures.enforced(for_attacker)
                    for for_attacker in {bool(closure.addresses) for closure in closed.values()}}
        for key, closure in closed.items():
            before = self._closed.get(key)
            if before is None:
                acting = enforced[bool(closure.addresses)]
                self._tell(_closed_line(closure, acting), "path_closed", path=closure.path,
                           subtree=closure.subtree, until=closure.until, enforced=acting,
                           addresses=list(closure.addresses))
            elif set(closure.addresses) - set(before.addresses):
                added = sorted(set(closure.addresses) - set(before.addresses))
                self._tell(f"PATH CLOSURE {_scope(closure.path, closure.subtree)} now also covers "
                           f"{', '.join(added)} — another address of the same attacker.",
                           "path_closure_widened", path=closure.path, subtree=closure.subtree,
                           addresses=list(closure.addresses))
        for key in self._closed.keys() - closed.keys():
            gone = self._closed[key]
            self._tell(f"PATH OPEN AGAIN {_scope(gone.path, gone.subtree)}{_to(gone.addresses)} — "
                       f"reopened or expired.", "path_reopened", path=gone.path, subtree=gone.subtree,
                       addresses=list(gone.addresses))
        for identifier, proposal in proposed.items():
            if identifier not in self._proposed:
                self._tell(
                    f"CLOSE PROPOSED {_scope(proposal.path, proposal.subtree)}{_to(proposal.addresses)} "
                    f"by {proposal.by}: {proposal.reason or 'no reason given'}. Nothing is closed — "
                    f"decide in the console (Close / Dismiss).",
                    "close_proposed", path=proposal.path, subtree=proposal.subtree, by=proposal.by,
                    addresses=list(proposal.addresses))
        self._closed, self._proposed = closed, set(proposed)


def _scope(path: str, subtree: bool) -> str:
    return f"{path} and everything beneath it" if subtree else path


def _to(addresses: tuple[str, ...]) -> str:
    return f" to one attacker ({', '.join(addresses)})" if addresses else ""


def _closed_line(closure: Closure, enforced: bool) -> str:
    until = time.strftime("%H:%M UTC", time.gmtime(closure.until))
    why = closure.reason or "no reason given"
    if closure.addresses:
        line = (f"PATH CLOSED {_scope(closure.path, closure.subtree)}{_to(closure.addresses)} — 503 for "
                f"him until {until}; everyone else is unaffected. {why}. Reopen: the console, or "
                f"python -m mirage reopen {closure.path} --attacker {closure.addresses[0]}")
        return line if enforced else line + (" — NOT ENFORCED: no MIRAGE edge is acting on client "
                                             "addresses (MIRAGE_TRUSTED_PROXIES).")
    line = (f"PATH CLOSED {_scope(closure.path, closure.subtree)} — 503 for everyone until {until}. "
            f"{why}. Reopen: the console, or python -m mirage reopen {closure.path}")
    return line if enforced else line + " — NOT ENFORCED: no MIRAGE edge is reading directives."


def _minutes(minutes: float) -> None:
    if type(minutes) not in (int, float) or not 0 < minutes <= MAX_MINUTES:
        raise ValueError(f"a closure lasts more than 0 and at most {MAX_MINUTES} minutes")


def _addresses(addresses: Iterable[str] | str) -> tuple[str, ...]:
    """One attacker's addresses, each in its one spelling, sorted. ValueError for
    anything that is not an address, or for more than a closure may name."""
    if isinstance(addresses, str):
        addresses = addresses.replace(",", " ").split()
    found = set()
    for address in addresses:
        client = normalize_client(address)
        if client is None:
            raise ValueError(f"not a client address: {str(address)[:60]}")
        found.add(client)
    if len(found) > MAX_ADDRESSES:
        raise ValueError(f"one attacker's closure names at most {MAX_ADDRESSES} addresses")
    return tuple(sorted(found))


def _same_reach(one: tuple[str, ...], other: tuple[str, ...]) -> bool:
    """Both for everyone — or both for an attacker, and naming a common address."""
    if not one or not other:
        return not one and not other
    return bool(set(one) & set(other))


def _in_scope(closure: Closure, scope: str | None) -> bool:
    if scope is None:
        return True
    if scope == EVERYONE:
        return not closure.addresses
    return bool(closure.addresses) and (scope == closure.group or normalize_client(scope) in closure.addresses)


def _read(row: tuple) -> Proposal | None:
    """A row this process did not write is input to validate, like a directive."""
    identifier, path, subtree, state, reason, by, minutes, created_at, expires_at, addresses = row
    try:
        state = State(state)
        if closable(path) != path or not _ID.fullmatch(str(identifier)):
            return None
        minutes = float(minutes)
        _minutes(minutes)
        members = _addresses(str(addresses))
        if " ".join(members) != str(addresses):
            return None
        return Proposal(str(identifier), path, bool(subtree), str(reason)[:_MAX_TEXT],
                        str(by)[:_MAX_TEXT], minutes, state, float(created_at), float(expires_at), members)
    except (ValueError, TypeError):
        return None
