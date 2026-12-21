"""Passive check of trusted server-side error-disclosure observations.

No network calls, payload replay, raw response retention or model involvement.
A trusted capture adapter must establish provenance and client visibility.
"""
from dataclasses import dataclass
from enum import Enum
from collections.abc import Callable

from ..actions.gateway import validate_id
from .verification import Candidate, Evidence, Outcome


CHECK = "internal-error-disclosure"


class Origin(Enum):
    SERVER_DIAGNOSTIC = "server_diagnostic"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ErrorObservation:
    candidate: Candidate
    reference: str
    origin: Origin
    client_visible: bool
    internal_diagnostic: bool

    def __post_init__(self):
        if type(self.candidate) is not Candidate:
            raise ValueError("invalid candidate")
        validate_id(self.reference)
        if type(self.origin) is not Origin:
            raise ValueError("invalid origin")
        if type(self.client_visible) is not bool or type(self.internal_diagnostic) is not bool:
            raise ValueError("invalid observation flags")


class ErrorDisclosureCheck:
    """Evaluate independently collected, typed observations for one candidate.

    The lookup is trusted deployment code, not an AI callback. It must return
    only current observations with verified server origin and visibility.
    This check does not infer provenance from attacker-controlled response text.
    """

    def __init__(self, lookup: Callable[[Candidate], ErrorObservation | None]):
        if not callable(lookup):
            raise ValueError("invalid observation lookup")
        self._lookup = lookup

    def __call__(self, candidate: Candidate) -> Evidence | None:
        if type(candidate) is not Candidate or candidate.check != CHECK:
            return None
        observation = self._lookup(candidate)
        if type(observation) is not ErrorObservation or observation.candidate != candidate:
            return None
        outcome = Outcome.INCONCLUSIVE
        if (observation.origin is Origin.SERVER_DIAGNOSTIC
                and observation.client_visible is True
                and observation.internal_diagnostic is True):
            outcome = Outcome.CONFIRMED
        return Evidence(candidate, observation.reference, outcome)
