"""Trusted evidence verification seam; never an action authorization.

Only the control plane may register check callbacks. No model tools, network
probes, or arbitrary commands are exposed here.
"""
from dataclasses import dataclass
from enum import Enum
from collections.abc import Callable, Mapping

from ..actions.gateway import validate_id


class Outcome(Enum):
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Candidate:
    incident: str
    context_id: str
    resource: str
    check: str
    revision: int

    def __post_init__(self):
        for value in (self.incident, self.context_id, self.resource, self.check):
            validate_id(value)
        if type(self.revision) is not int or not 0 <= self.revision < 2**63:
            raise ValueError("invalid revision")


@dataclass(frozen=True)
class Evidence:
    candidate: Candidate
    reference: str
    outcome: Outcome

    def __post_init__(self):
        if type(self.candidate) is not Candidate or type(self.outcome) is not Outcome:
            raise ValueError("invalid evidence")
        validate_id(self.reference)


class IndependentVerifier:
    """Dispatch only explicitly configured resource/check pairs.

    Callbacks must independently establish evidence from trusted sources, not
    repeat model advice. They must be read-only and bounded by the deployment.
    This interface does not itself enforce process isolation or evidence truth.
    """

    def __init__(self, checks: Mapping[tuple[str, str], Callable[[Candidate], Evidence]]):
        self._checks = dict(checks)
        for key, callback in self._checks.items():
            if type(key) is not tuple or len(key) != 2 or not callable(callback):
                raise ValueError("invalid check registration")
            for value in key:
                validate_id(value)

    def verify(self, candidate: Candidate) -> Evidence | None:
        if type(candidate) is not Candidate:
            return None
        callback = self._checks.get((candidate.resource, candidate.check))
        if callback is None:
            return None
        try:
            result = callback(candidate)
            if type(result) is not Evidence or result.candidate != candidate:
                return None
            if type(result.outcome) is not Outcome:
                return None
            validate_id(result.reference)
            return result
        except Exception:
            return None
