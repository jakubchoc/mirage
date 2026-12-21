"""One-use, exact-intent approvals for future infrastructure execution.

This ledger is internal to the trusted control plane. It does not authenticate
operators, expose a tool to agents, dispatch actions, or prove mitigation.
"""
from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import Enum

from .gateway import ActionGateway, Decision, Scope, validate_id

_DIGEST = re.compile(r"[0-9a-f]{64}")


class ApprovalError(RuntimeError):
    """The proposed action cannot enter the approval ledger."""


class State(Enum):
    PENDING = "pending"
    APPROVED = "approved"
    DECLINED = "declined"
    REVOKED = "revoked"
    CONSUMED = "consumed"
    EXPIRED = "expired"


@dataclass(frozen=True)
class Intent:
    """Bind the incident, exact scope and digest of the complete execution plan.

    The trusted caller must canonicalize and validate all effect-bearing
    parameters, resolve resource configuration, and hash the same immutable
    plan again at dispatch. Never include credentials in a plan or its digest.
    """

    incident: str
    scope: Scope
    plan_digest: str

    def __post_init__(self) -> None:
        validate_id(self.incident)
        if type(self.scope) is not Scope:
            raise ValueError("invalid action scope")
        if type(self.plan_digest) is not str or _DIGEST.fullmatch(self.plan_digest) is None:
            raise ValueError("invalid action plan digest")

    @classmethod
    def from_plan(cls, incident: str, scope: Scope, canonical_plan: bytes) -> Intent:
        if type(canonical_plan) is not bytes:
            raise ValueError("canonical action plan must be bytes")
        return cls(incident, scope, hashlib.sha256(canonical_plan).hexdigest())


@dataclass(frozen=True)
class Approval:
    id: str
    intent: Intent
    expires_at: float  # monotonic clock, not a wall-clock timestamp
    state: State = State.PENDING
    operator: str | None = None


class ActionApprovals:
    """Bounded, process-local ledger with atomic state transitions.

    Only an authenticated operator-facing control plane may call decide/revoke.
    IDs are lookup keys, never bearer authorizations. Restart loses approvals,
    and consumed approvals cannot be retried even when later execution fails.
    """

    def __init__(self, *, ttl_seconds: float = 300, max_entries: int = 1024,
                 clock: Callable[[], float] = time.monotonic):
        if (type(ttl_seconds) not in (int, float)
                or not 0 < ttl_seconds <= 3600):
            raise ValueError("approval TTL must be between zero and one hour")
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("approval capacity must be positive")
        self._ttl = ttl_seconds
        self._capacity = max_entries
        self._clock = clock
        self._records: dict[str, Approval] = {}
        self._lock = threading.Lock()

    def request(self, intent: Intent, gateway: ActionGateway) -> Approval:
        """Create a pending record only when trusted policy requires approval."""
        if (type(intent) is not Intent or
                gateway.evaluate(intent.scope) is not Decision.APPROVAL_REQUIRED):
            raise ApprovalError("action is not eligible for supervised approval")
        with self._lock:
            now = self._clock()
            # Remove expired records, including completed attempts. Random IDs
            # are never reused deliberately and unknown IDs always fail closed.
            self._records = {key: record for key, record in self._records.items()
                             if record.expires_at > now}
            for record in self._records.values():
                if record.intent == intent and record.state in (State.PENDING, State.APPROVED):
                    return record
            if len(self._records) >= self._capacity:
                raise ApprovalError("approval ledger capacity reached")
            key = secrets.token_hex(16)
            while key in self._records:
                key = secrets.token_hex(16)
            record = Approval(key, intent, now + self._ttl)
            self._records[key] = record
            return record

    def get(self, approval_id: str) -> Approval | None:
        with self._lock:
            return self._get(approval_id)

    def decide(self, approval_id: str, expected: Intent, *, operator: str,
               approve: bool) -> bool:
        """The authenticated operator path must supply the intent it displayed."""
        validate_id(operator)
        if type(approve) is not bool:
            raise ValueError("approval decision must be boolean")
        with self._lock:
            record = self._get(approval_id)
            if (record is None or record.state is not State.PENDING
                    or type(expected) is not Intent or record.intent != expected):
                return False
            state = State.APPROVED if approve else State.DECLINED
            self._records[approval_id] = replace(record, state=state, operator=operator)
            return True

    def revoke(self, approval_id: str, expected: Intent, *, operator: str) -> bool:
        """Cancel an unconsumed request through the trusted operator path."""
        validate_id(operator)
        with self._lock:
            record = self._get(approval_id)
            if (record is None or record.state not in (State.PENDING, State.APPROVED)
                    or type(expected) is not Intent or record.intent != expected):
                return False
            self._records[approval_id] = replace(record, state=State.REVOKED, operator=operator)
            return True

    def consume(self, approval_id: str, intent: Intent, gateway: ActionGateway) -> bool:
        """Atomically consume exactly once after checking a current policy snapshot.

        A true result clears the approval step only. It is not permission to
        skip evidence, adapter capability, credential, or execution checks.
        """
        with self._lock:
            record = self._get(approval_id)
            if (record is None or record.state is not State.APPROVED
                    or type(intent) is not Intent or record.intent != intent):
                return False
            if gateway.evaluate(intent.scope) is not Decision.APPROVAL_REQUIRED:
                self._records[approval_id] = replace(record, state=State.REVOKED)
                return False
            self._records[approval_id] = replace(record, state=State.CONSUMED)
            return True

    def _get(self, approval_id: str) -> Approval | None:
        if type(approval_id) is not str:
            return None
        record = self._records.get(approval_id)
        if (record is not None and record.state in (State.PENDING, State.APPROVED)
                and record.expires_at <= self._clock()):
            record = replace(record, state=State.EXPIRED)
            self._records[approval_id] = record
        return record
