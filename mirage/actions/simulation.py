"""Dry-run only: never calls a connector or changes infrastructure."""
from enum import Enum
from threading import Lock
from .plan import Plan
from .gateway import Decision


class Result(Enum):
    DENIED = "denied"
    SIMULATED = "simulated"
    CAPACITY = "capacity"


class Simulator:
    def __init__(self, planner, gateway, approvals, *, capacity=1024):
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("invalid capacity")
        self._planner = planner
        self._gateway = gateway
        self._approvals = approvals
        self._capacity = capacity
        self._seen = set()
        self._lock = Lock()

    def dispatch(self, plan: Plan, approval_id=None):
        if type(plan) is not Plan:
            return Result.DENIED
        with self._lock:
            p = plan.proposal
            intent = plan.intent()
            if intent in self._seen:
                return Result.DENIED
            if len(self._seen) >= self._capacity:
                return Result.CAPACITY
            if p not in self._planner.propose(p.evidence_id, p.candidate):
                return Result.DENIED
            decision = self._gateway.evaluate(p.scope)
            if decision is Decision.APPROVAL_REQUIRED:
                if not self._approvals.consume(approval_id, intent, self._gateway):
                    return Result.DENIED
            elif decision is not Decision.ALLOWED_BY_POLICY:
                return Result.DENIED
            if p not in self._planner.propose(p.evidence_id, p.candidate):
                return Result.DENIED
            self._seen.add(intent)
            return Result.SIMULATED
