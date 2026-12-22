"""The actuator — makes the responder's decision real at the edge.

The responder decides a stance per actor (response.py) and, in supervised mode,
the operator clears it first (approval.py). Until now SLOW was only narrated: the
edge is a separate process and never heard the decision. The actuator closes that
gap. For an actor whose cleared stance is SLOW or above it issues a short-lived
"slow this client" directive (directives.py) for the address the actor came from.

A hold lands on an address, which is coarser than the verdict that earned it, so
the rules are deliberately narrow:

  whose      Only a session that came from exactly one address. A session that
             blends several was judged as a blend; no single address in it is
             proven hostile.
  how long   Until HOLD_SECONDS after that address's last hostile request — an
             expiry anchored to the traffic, not to when this code happened to
             run. Replaying yesterday's log holds nobody, and a hold ends on its
             own once the attack does.
  not if     The address also shows normal traffic that is not simply the
             lead-in to the attack (a NAT, an office proxy, the one-host lab):
             slowing it would slow that traffic too.

Our own hold must not talk us out of — or into — anything. A slowed client looks
slow, which reads as human, so requests the edge itself held or refused carry a
mark, and a session containing any of them is never taken as evidence that the
address is innocent.

A hold is withdrawn at once when its address is still in view but no longer
warrants it (the operator declined, the verdict changed, normal traffic showed
up). An address that has scrolled out of view is simply left to expire.

What was done, and what was not and why, is kept per incident so the console can
say it plainly. Deciding is not enforcing: without an edge reading the directives
nothing is slowed, and the outcome says exactly that.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from .directives import CAN_SLOW, HOLD_MARKS, DirectiveStore, Kind, normalize_client
from .response import Stance

if TYPE_CHECKING:
    from .incident import Incident

# How long past its last hostile request an address stays held.
HOLD_SECONDS = 600.0
# Normal-looking requests this shortly before an attack are read as the same
# client warming up, not as someone else behind the address.
LEAD_IN_SECONDS = 120.0


class Enforcement(Enum):
    ENFORCED = "enforced"                # issued, and an edge is enforcing directives
    NO_ENFORCER = "no_enforcer"          # issued, but no edge is enforcing them
    PENDING = "pending"                  # decided; the actuator has not passed yet
    LAPSED = "lapsed"                    # the attack ended longer ago than a hold lasts
    NO_ADDRESS = "no_address"            # the log carries no client address
    MIXED_SOURCES = "mixed_sources"      # the session blends several addresses
    SHARED_ADDRESS = "shared_address"    # the address also carries normal traffic
    AT_CAPACITY = "at_capacity"          # the directive store refused: full
    UNAVAILABLE = "unavailable"          # the directive store could not be written


_ISSUED = (Enforcement.ENFORCED, Enforcement.NO_ENFORCER)


@dataclass(frozen=True)
class Outcome:
    state: Enforcement
    addresses: tuple[str, ...] = ()
    delay_seconds: float = 0.0
    until: float | None = None   # wall clock


@dataclass
class _Span:
    """One address's cleared hostile traffic: when it began, when last seen."""
    first: float
    last: float
    delay: float
    reason: str


class Actuator:
    def __init__(self, store: DirectiveStore, hold_seconds: float = HOLD_SECONDS,
                 lead_in_seconds: float = LEAD_IN_SECONDS,
                 clock: Callable[[], float] = time.time):
        self._store = store
        self._hold = hold_seconds
        self._lead_in = lead_in_seconds
        self._clock = clock
        self._issued: set[str] = set()
        self._outcomes: dict[tuple[str, ...], Outcome] = {}
        self._listening: bool | None = None
        self._lock = threading.Lock()

    def apply(self, incidents: list[Incident]) -> None:
        """One pass over the current incidents. Called out-of-band (the warm
        thread), never from a request or a console render."""
        now = self._clock()
        try:
            listening = self._store.enforcer_seen(CAN_SLOW)
        except sqlite3.Error:
            listening = False
        spans = _hostile_spans(incidents)
        shared = _shared_addresses(incidents, spans, self._lead_in)
        decisions = {address: self._decide(address, span, address in shared, now, listening)
                     for address, span in spans.items()}

        outcomes: dict[tuple[str, ...], Outcome] = {}
        for incident in incidents:
            if not _calls_for_hold(incident):
                continue
            addresses = _addresses(incident)
            if not addresses:
                outcome = Outcome(Enforcement.NO_ADDRESS)
            elif len(addresses) > 1:
                outcome = Outcome(Enforcement.MIXED_SOURCES, addresses)
            else:
                outcome = decisions[addresses[0]]
            outcomes[incident.detection.sources] = outcome

        held = {address for address, outcome in decisions.items() if outcome.state in _ISSUED}
        in_view = {address for incident in incidents for address in _addresses(incident)}
        for address in (self._issued - held) & in_view:
            try:
                self._store.revoke(Kind.SLOW_CLIENT, address)
            except sqlite3.Error:
                pass  # it still expires on its own
        with self._lock:
            self._issued = (self._issued - in_view) | held
            self._outcomes = outcomes
            self._listening = listening

    @property
    def edge_enforcing(self) -> bool | None:
        """Was an edge enforcing directives at the last pass? None before the first."""
        with self._lock:
            return self._listening

    def outcome(self, incident: Incident) -> Outcome | None:
        """What the last pass did about this incident, if it called for a hold."""
        with self._lock:
            return self._outcomes.get(incident.detection.sources)

    def _decide(self, address: str, span: _Span, shared: bool, now: float,
                listening: bool) -> Outcome:
        if shared:
            return Outcome(Enforcement.SHARED_ADDRESS, (address,))
        remaining = min(span.last + self._hold - now, self._hold)
        if remaining <= 0:
            return Outcome(Enforcement.LAPSED, (address,))
        try:
            directive = self._store.issue(Kind.SLOW_CLIENT, address, span.delay, remaining, span.reason)
        except (sqlite3.Error, ValueError):
            return Outcome(Enforcement.UNAVAILABLE, (address,), span.delay)
        if directive is None:
            return Outcome(Enforcement.AT_CAPACITY, (address,), span.delay)
        return Outcome(Enforcement.ENFORCED if listening else Enforcement.NO_ENFORCER,
                       (address,), span.delay, directive.expires_at)


def _calls_for_hold(incident: Incident) -> bool:
    response = incident.response
    return response is not None and response.stance >= Stance.SLOW and response.delay_seconds > 0


def _addresses(incident: Incident) -> tuple[str, ...]:
    normalized = {normalize_client(source) for source in incident.detection.sources}
    return tuple(sorted(address for address in normalized if address is not None))


def _hostile_spans(incidents: list[Incident]) -> dict[str, _Span]:
    """Per address, the stretch of traffic a cleared SLOW-or-above rests on —
    single-source sessions only."""
    spans: dict[str, _Span] = {}
    for incident in incidents:
        addresses = _addresses(incident)
        if not _calls_for_hold(incident) or len(addresses) != 1:
            continue
        moments = [request.timestamp for request in incident.detection.requests]
        if not moments:
            continue
        reason = f"{incident.response.label} {incident.detection.actor}"
        span = spans.get(addresses[0])
        if span is None:
            spans[addresses[0]] = _Span(min(moments), max(moments),
                                        incident.response.delay_seconds, reason)
        else:
            span.first = min(span.first, *moments)
            span.last = max(span.last, *moments)
            span.delay = max(span.delay, incident.response.delay_seconds)
    return spans


def _shared_addresses(incidents: list[Incident], spans: dict[str, _Span],
                      lead_in: float) -> set[str]:
    """Addresses that also show normal traffic worth protecting.

    Evidence is a session judged benign that we did not slow: one containing a
    request the edge held or refused was shaped by our own hold. Within it, a
    request counts unless it falls in the short lead-in before the attack began,
    which is most likely the attacker himself arriving — and unless the edge
    turned it away from a closed path: that one is answered at once even for a
    held client, so counting it would let him talk his own hold away by knocking
    on a closed door. His neighbour's ordinary requests still count."""
    shared: set[str] = set()
    for incident in incidents:
        requests = incident.detection.requests
        if incident.detection.verdict.is_attacker or any(
                request.enforced in HOLD_MARKS for request in requests):
            continue
        for request in requests:
            if request.enforced:
                continue
            address = normalize_client(request.src)
            span = spans.get(address) if address is not None else None
            if span is None:
                continue
            if request.timestamp > span.first or request.timestamp < span.first - lead_in:
                shared.add(address)
    return shared
