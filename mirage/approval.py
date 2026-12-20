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
                   per actor and sticky: once approved, that actor's responses
                   escalate normally. An escalation to a *higher* stance than was
                   approved asks again.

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
    actor: str
    proposed: Stance
    rationale: str
    state: State
    at: float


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

    def clear_for(self, actor: str, stance: Stance, rationale: str, now: float | None = None) -> bool:
        """Is `stance` cleared to take effect for `actor`? In AUTO, always. In
        SUPERVISED, a consequential stance needs an approval: this records a
        pending request the first time (or when the proposal escalates past what
        was last decided) and returns whether it currently stands approved."""
        if self._mode is Mode.AUTO or not requires_approval(stance):
            return True
        with self._lock:
            existing = self._requests.get(actor)
            if existing is None or existing.proposed != stance:
                self._requests[actor] = ApprovalRequest(
                    actor, stance, rationale, State.PENDING,
                    time.time() if now is None else now)
                return False
            return existing.state is State.APPROVED

    def approve(self, actor: str) -> bool:
        return self._set_state(actor, State.APPROVED)

    def decline(self, actor: str) -> bool:
        return self._set_state(actor, State.DECLINED)

    def status(self, actor: str) -> State | None:
        with self._lock:
            request = self._requests.get(actor)
            return request.state if request else None

    def pending(self) -> list[ApprovalRequest]:
        with self._lock:
            return [r for r in self._requests.values() if r.state is State.PENDING]

    def _set_state(self, actor: str, state: State) -> bool:
        with self._lock:
            request = self._requests.get(actor)
            if request is None:
                return False
            self._requests[actor] = ApprovalRequest(
                request.actor, request.proposed, request.rationale, state, request.at)
            return True


def from_env() -> ApprovalLedger:
    raw = os.environ.get(ENV_MODE, "auto").strip().lower()
    mode = Mode.SUPERVISED if raw in ("supervised", "manual", "ask", "on", "1", "true") else Mode.AUTO
    return ApprovalLedger(mode)
