"""Evidence-bound proposals only. No connector execution or authorization."""
from dataclasses import dataclass

from .gateway import ActionGateway, Decision, Operation, Scope
from ..agents.evidence import EvidenceRegistry
from ..agents.manager import AgentManager
from ..agents.verification import Candidate, Outcome


@dataclass(frozen=True)
class Rule:
    resource: str
    check: str
    scope: Scope

    def __post_init__(self):
        from .gateway import validate_id
        validate_id(self.resource)
        validate_id(self.check)
        if (type(self.scope) is not Scope or self.scope.resource != self.resource
                or self.scope.operation not in (Operation.BLOCK_ENDPOINT, Operation.CREATE_FIX_PR)):
            raise ValueError("invalid mitigation scope")


@dataclass(frozen=True)
class Proposal:
    evidence_id: str
    candidate: Candidate
    context_version: int
    scope: Scope
    policy: Decision


class MitigationPlanner:
    """Trusted configuration maps a verified check to an exact managed resource.

    Resource IDs must identify the actual affected endpoint for endpoint blocks.
    No inference from paths, model text or service-wide evidence is permitted.
    A proposal is not an executable plan or approval.
    """
    def __init__(self, manager: AgentManager, registry: EvidenceRegistry,
                 gateway: ActionGateway, rules: tuple[Rule, ...]):
        if type(rules) is not tuple or len(rules) > 1024 or any(type(r) is not Rule for r in rules):
            raise ValueError("invalid mitigation rules")
        self._manager = manager
        self._registry = registry
        self._gateway = gateway
        self._rules = rules

    def propose(self, evidence_id: str, candidate: Candidate) -> tuple[Proposal, ...]:
        if type(candidate) is not Candidate:
            return ()
        context = self._manager.get(candidate.incident)
        if (context is None or context.id != candidate.context_id
                or not context.memory.observations
                or context.memory.observations[-1].revision != candidate.revision):
            return ()
        record = self._registry.get(evidence_id, candidate)
        if record is None or record.evidence.outcome is not Outcome.CONFIRMED:
            return ()
        proposals = tuple(Proposal(record.id, candidate, context.version, rule.scope,
                                   self._gateway.evaluate(rule.scope))
                          for rule in self._rules
                          if (rule.resource, rule.check) == (candidate.resource, candidate.check))
        if self._manager.get(candidate.incident) != context:
            return ()
        if self._registry.get(evidence_id, candidate) != record:
            return ()
        return proposals
