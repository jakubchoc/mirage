"""Canonical, credential-free plan for a simulated action."""
import json
from dataclasses import dataclass
from .approval import Intent
from .planner import Proposal
from .gateway import Operation


@dataclass(frozen=True)
class Plan:
    proposal: Proposal
    ttl_seconds: int

    def __post_init__(self):
        if type(self.proposal) is not Proposal:
            raise ValueError("invalid proposal")
        if self.proposal.scope.operation is not Operation.BLOCK_ENDPOINT:
            raise ValueError("only temporary endpoint blocks supported")
        if type(self.ttl_seconds) is not int or not 1 <= self.ttl_seconds <= 300:
            raise ValueError("invalid block lifetime")

    def intent(self):
        p = self.proposal
        c = p.candidate
        payload = json.dumps({
            "schema": 1, "evidence": p.evidence_id, "incident": c.incident,
            "context": c.context_id, "revision": c.revision,
            "version": p.context_version, "resource": c.resource, "check": c.check,
            "connector": p.scope.connector, "scope_resource": p.scope.resource,
            "operation": p.scope.operation.value, "ttl": self.ttl_seconds,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return Intent.from_plan(c.incident, p.scope, payload)
