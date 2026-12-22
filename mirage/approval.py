"""Operator approval for consequential responses — MIRAGE's mirror of ARTEX's
ask_operator.

A worker in the red sibling pauses and asks the operator to decide (a captcha, a
2FA code, a go/no-go); the intent waits for the answer. MIRAGE pauses before it
changes what an attacker experiences — SLOW (tarpit) or DECOY (routing to a fake
surface) — and asks the operator to approve.

Two modes:

  AUTO (default)   MIRAGE acts on its own, exactly as before.
  SUPERVISED       a consequential stance is held at WARN — the operator is
                   alerted, the attacker sees no change, so nothing is tipped off
                   — until the operator approves it from the console. Approval is
                   per attacker and sticky: it clears that attacker up to the
                   stance approved, an escalation to a *higher* stance asks
                   again (without undoing what was already cleared), and an
                   approval lapses after APPROVAL_LIFETIME_SECONDS.

An approval is about a subject, not a row in the console. The actor label is
positional — "actor 03" is reassigned as the window moves and as one attacker's
traffic is cut into several sessions — so an approval keyed on it would drift
onto whoever carries the label next, or vanish. The responder therefore asks on
behalf of the attacker's address when the session has exactly one
(response.subject_of), so one attacker is one decision however many sessions he
is split into.

OBSERVE and WARN never need approval: they change nothing an attacker can observe.
The console that accepts an approval is bound to localhost — there is no inbound
approval from the network.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from enum import Enum

from .response import Stance

ENV_MODE = "MIRAGE_APPROVAL"

# An approval answers "may MIRAGE act against this attacker now" — not forever.
APPROVAL_LIFETIME_SECONDS = 24 * 3600.0
# Subjects are attacker-supplied in number (one per hostile address), so bounded.
MAX_SUBJECTS = 2048


class Mode(Enum):
    AUTO = "auto"
    SUPERVISED = "supervised"


class State(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DECLINED = "declined"


def requires_approval(stance: Stance) -> bool:
    """The consequential rungs — the ones an attacker would feel."""
    return stance >= Stance.SLOW


@dataclass(frozen=True)
class ApprovalRequest:
    actor: str                           # the subject (see response.subject_of)
    proposed: Stance
    rationale: str
    state: State
    at: float
    approved: Stance = Stance.OBSERVE    # the highest stance the operator has cleared
    decided_at: float | None = None


class ApprovalLedger:
    """Thread-safe record of what MIRAGE proposed and what the operator decided.

    The serving path (via the responder) asks `clear_for` every evaluation; the
    console calls `approve`/`decline` and reads `pending`. Both run on different
    threads, so every access takes the lock.
    """

    def __init__(self, mode: Mode = Mode.AUTO):
        self._mode = mode
        self._requests: dict[str, ApprovalRequest] = {}
        self._lock = threading.Lock()

    @property
    def mode(self) -> Mode:
        return self._mode

    @property
    def supervised(self) -> bool:
        return self._mode is Mode.SUPERVISED

    def set_mode(self, mode: Mode) -> None:
        """Switch at run time (the console's mode buttons). Leaving supervised
        mode clears the questions that were waiting — nobody is asking any more;
        decisions already made stand."""
        with self._lock:
            self._mode = mode
            if mode is Mode.AUTO:
                self._requests = {actor: request for actor, request in self._requests.items()
                                  if request.state is not State.PENDING}

    def clear_for(self, actor: str, stance: Stance, rationale: str, now: float | None = None) -> bool:
        """Is `stance` cleared to take effect for `actor`? In AUTO, always. In
        SUPERVISED, a consequential stance needs an approval: this records a
        pending request the first time (or when the proposal escalates past what
        was last decided) and returns whether it currently stands approved."""
        if self._mode is Mode.AUTO or not requires_approval(stance):
            return True
        now = time.time() if now is None else now
        with self._lock:
            existing = self._requests.get(actor)
            if existing is not None and _lapsed(existing, now):
                existing = None
            if existing is None:
                self._requests.pop(actor, None)
                self._requests[actor] = ApprovalRequest(actor, stance, rationale, State.PENDING, now)
                self._bound()
                return False
            if stance <= existing.approved:
                return True
            if stance > existing.proposed:
                # An escalation asks again; what was already cleared stays cleared.
                self._requests[actor] = ApprovalRequest(
                    actor, stance, rationale, State.PENDING, now, existing.approved, existing.decided_at)
            return False

    def approve(self, actor: str, now: float | None = None) -> bool:
        """Clear the subject up to the stance that was proposed."""
        now = time.time() if now is None else now
        with self._lock:
            request = self._requests.get(actor)
            if request is None:
                return False
            self._requests[actor] = ApprovalRequest(
                request.actor, request.proposed, request.rationale, State.APPROVED,
                request.at, request.proposed, now)
            return True

    def decline(self, actor: str) -> bool:
        """Say no to what is on the table: a pending proposal is declined and
        anything cleared before it stands; with nothing pending, the standing
        approval itself is withdrawn."""
        with self._lock:
            request = self._requests.get(actor)
            if request is None:
                return False
            kept = request.approved if request.state is State.PENDING else Stance.OBSERVE
            self._requests[actor] = ApprovalRequest(
                request.actor, request.proposed, request.rationale, State.DECLINED,
                request.at, kept, request.decided_at)
            return True

    def status(self, actor: str) -> State | None:
        with self._lock:
            request = self._requests.get(actor)
            return request.state if request else None

    def pending(self) -> list[ApprovalRequest]:
        with self._lock:
            return [r for r in self._requests.values() if r.state is State.PENDING]

    def _bound(self) -> None:
        while len(self._requests) > MAX_SUBJECTS:
            oldest = min(self._requests.values(), key=lambda request: request.at)
            del self._requests[oldest.actor]


def _lapsed(request: ApprovalRequest, now: float) -> bool:
    return (request.decided_at is not None and request.approved is not Stance.OBSERVE
            and now - request.decided_at > APPROVAL_LIFETIME_SECONDS)


def from_env() -> ApprovalLedger:
    raw = os.environ.get(ENV_MODE, "auto").strip().lower()
    mode = Mode.SUPERVISED if raw in ("supervised", "manual", "ask", "on", "1", "true") else Mode.AUTO
    return ApprovalLedger(mode)
