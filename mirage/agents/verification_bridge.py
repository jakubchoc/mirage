"""Trusted bridge from advisory results to explicitly scoped verification."""
from dataclasses import dataclass
from threading import Lock

from ..actions.gateway import validate_id
from .coordinator import AdvisoryResult
from .manager import AgentManager
from .model import Advice, Recommendation
from .evidence import EvidenceRegistry, Record
from .verification import Candidate


@dataclass(frozen=True)
class Target:
    resource: str
    check: str

    def __post_init__(self):
        validate_id(self.resource)
        validate_id(self.check)


class VerificationBridge:
    """One trusted background consumer; never call from HTTP handling.

    Target selection is operator-owned. The registry must use independently
    established evidence. No model-supplied target or evidence is accepted.
    """
    def __init__(self, manager: AgentManager, registry: EvidenceRegistry, target: Target):
        if type(target) is not Target or type(registry) is not EvidenceRegistry:
            raise ValueError("invalid verification configuration")
        self._manager = manager
        self._registry = registry
        self._target = target
        self._attempted = {}
        self._lock = Lock()

    def verify(self, incident: str, result: AdvisoryResult) -> Record | None:
        if (type(result) is not AdvisoryResult or type(result.advice) is not Advice
                or result.advice.recommendation is not Recommendation.SEEK_VERIFICATION):
            return None
        with self._lock:
            active = {c.incident: c for c in self._manager.active()}
            for key in tuple(self._attempted):
                if key not in active:
                    del self._attempted[key]
            context = active.get(incident)
            if (context is None or not context.memory.observations
                    or (context.id, context.version) != (result.context_id, result.version)):
                return None
            version = (context.id, context.version)
            if self._attempted.get(incident) == version:
                return None
            self._attempted[incident] = version
            candidate = Candidate(incident, context.id, self._target.resource,
                                  self._target.check, context.memory.observations[-1].revision)
        record = self._registry.verify_and_record(candidate)
        if self._manager.get(incident) != context:
            return None
        return record
