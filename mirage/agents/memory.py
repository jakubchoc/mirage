"""Bounded structured, non-authoritative context for one logical agent.

Only trusted orchestration code creates memory entries. References are opaque
IDs into future evidence/action registries, not attacker input or credentials.
This module is not a durable incident log, verifier or execution authority.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum

from ..actions.gateway import validate_id


class DetectionMode(Enum):
    RECON = "recon"
    INJECTION = "injection"


class FindingState(Enum):
    SUSPECTED = "suspected"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"


class ActionState(Enum):
    PROPOSED = "proposed"
    AWAITING_APPROVAL = "awaiting_approval"
    FAILED = "failed"
    EFFECT_VERIFIED = "effect_verified"


@dataclass(frozen=True)
class Observation:
    revision: int
    fresh_events: int
    mode: DetectionMode
    score: float

    def __post_init__(self) -> None:
        if type(self.revision) is not int or not 1 <= self.revision <= 2**63 - 1:
            raise ValueError("invalid observation revision")
        if type(self.fresh_events) is not int or not 1 <= self.fresh_events <= self.revision:
            raise ValueError("invalid fresh event count")
        if type(self.mode) is not DetectionMode:
            raise ValueError("invalid detection mode")
        if type(self.score) not in (int, float) or not 0 <= self.score <= 1:
            raise ValueError("invalid observation score")
        object.__setattr__(self, "score", float(self.score))


@dataclass(frozen=True)
class FindingRef:
    """Reference and reported status; not a substitute for verified evidence."""

    reference: str
    state: FindingState

    def __post_init__(self) -> None:
        validate_id(self.reference)
        if type(self.state) is not FindingState:
            raise ValueError("invalid finding state")


@dataclass(frozen=True)
class ActionRef:
    """Reference and reported status; not authorization or proof of effect."""

    reference: str
    state: ActionState

    def __post_init__(self) -> None:
        validate_id(self.reference)
        if type(self.state) is not ActionState:
            raise ValueError("invalid action state")


MemoryEntry = Observation | FindingRef | ActionRef


@dataclass(frozen=True)
class MemoryLimits:
    observations: int = 32
    findings: int = 16
    actions: int = 16

    def __post_init__(self) -> None:
        for value in (self.observations, self.findings, self.actions):
            if type(value) is not int or not 1 <= value <= 128:
                raise ValueError("memory lane capacity must be between 1 and 128")


@dataclass(frozen=True)
class MemorySnapshot:
    """Separate bounded lanes so traffic cannot evict findings or action refs."""

    observations: tuple[Observation, ...] = ()
    findings: tuple[FindingRef, ...] = ()
    actions: tuple[ActionRef, ...] = ()

    def remember(self, entry: MemoryEntry, limits: MemoryLimits) -> MemorySnapshot:
        if type(entry) is Observation:
            if self.observations and entry.revision <= self.observations[-1].revision:
                return self
            return replace(self, observations=(*self.observations, entry)[-limits.observations:])
        if type(entry) is FindingRef:
            # One latest status per authoritative record, independent of traffic.
            if entry in self.findings:
                return self
            entries = tuple(old for old in self.findings if old.reference != entry.reference)
            return replace(self, findings=(*entries, entry)[-limits.findings:])
        if type(entry) is ActionRef:
            if entry in self.actions:
                return self
            entries = tuple(old for old in self.actions if old.reference != entry.reference)
            return replace(self, actions=(*entries, entry)[-limits.actions:])
        raise ValueError("unsupported memory entry")
