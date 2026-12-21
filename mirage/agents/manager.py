"""Bound the lifetime and number of per-incident defensive contexts.

An agent here is logical state, not a model instance, thread, process or tool.
The trusted incident orchestrator supplies stable incident IDs and detection
results. This module does not correlate identities, call an LLM or take action.
"""
from __future__ import annotations

import math
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import Enum

from ..actions.gateway import validate_id
from ..detector import Verdict, verdict_confidently_hostile
from ..fingerprint import FEATURE_NAMES
from .memory import MemoryEntry, MemoryLimits, MemorySnapshot


class Admission(Enum):
    CREATED = "created"
    UPDATED = "updated"
    NOT_HOSTILE = "not_hostile"
    AT_CAPACITY = "at_capacity"


@dataclass(frozen=True)
class AgentContext:
    """Immutable metadata for one active candidate incident, not a proven person.

    The fingerprint tuple follows FEATURE_NAMES; it is a behavioral lead, not
    an identity key. No request bodies, secrets, prompts or backend are stored.
    """

    id: str
    incident: str
    fingerprint: tuple[float, ...]
    created_at: float
    last_seen_at: float
    memory: MemorySnapshot = field(default_factory=MemorySnapshot)
    version: int = 0


@dataclass(frozen=True)
class AdmissionResult:
    state: Admission
    context: AgentContext | None = None


def _fingerprint_snapshot(vector: Mapping[str, float]) -> tuple[float, ...]:
    if len(vector) != len(FEATURE_NAMES) or any(name not in vector for name in FEATURE_NAMES):
        raise ValueError("invalid fingerprint features")
    values = []
    for name in FEATURE_NAMES:
        value = vector[name]
        if type(value) not in (int, float):
            raise ValueError("invalid fingerprint value")
        try:
            number = float(value)
        except OverflowError:
            raise ValueError("invalid fingerprint value") from None
        if not math.isfinite(number) or number < 0:
            raise ValueError("invalid fingerprint value")
        values.append(number)
    return tuple(values)


class AgentManager:
    """A bounded registry, with at most one context per stable incident ID.

    Defaults are deliberately conservative starting points, not tuning results.
    At capacity a new incident receives an explicit refusal rather than evicting
    an active context. Detection/alerting must continue independently.
    """

    def __init__(self, *, max_active: int = 128, idle_seconds: float = 900,
                 clock: Callable[[], float] = time.monotonic,
                 memory_limits: MemoryLimits = MemoryLimits()):
        if type(max_active) is not int or not 1 <= max_active <= 4096:
            raise ValueError("agent capacity must be between 1 and 4096")
        if type(idle_seconds) not in (int, float) or not 0 < idle_seconds <= 86400:
            raise ValueError("agent idle timeout must be positive and at most one day")
        if type(memory_limits) is not MemoryLimits:
            raise ValueError("invalid memory limits")
        self._memory_limits = memory_limits
        self._capacity = max_active
        self._idle = idle_seconds
        self._clock = clock
        self._active: dict[str, AgentContext] = {}
        self._lock = threading.Lock()

    def admit(self, incident: str, verdict: Verdict,
              fingerprint: Mapping[str, float]) -> AdmissionResult:
        """Create/refresh only on a trusted confidently hostile detection.

        Incident IDs must come from a stable correlation layer, not a rolling
        window label such as 'actor 01', a raw IP, or the AI's guess.
        """
        validate_id(incident)
        if (type(verdict) is not Verdict or verdict.is_attacker is not True
                or type(verdict.score) not in (int, float) or not 0 <= verdict.score <= 1
                or not verdict_confidently_hostile(verdict)):
            return AdmissionResult(Admission.NOT_HOSTILE)
        features = _fingerprint_snapshot(fingerprint)
        with self._lock:
            now = self._clock()
            self._expire(now)
            existing = self._active.get(incident)
            if existing is not None:
                updated = replace(existing, fingerprint=features, last_seen_at=now,
                                  version=existing.version + 1)
                self._active[incident] = updated
                return AdmissionResult(Admission.UPDATED, updated)
            if len(self._active) >= self._capacity:
                return AdmissionResult(Admission.AT_CAPACITY)
            context = AgentContext(secrets.token_hex(16), incident, features, now, now)
            self._active[incident] = context
            return AdmissionResult(Admission.CREATED, context)

    def remember(self, expected: AgentContext, entry: MemoryEntry) -> AgentContext | None:
        """Compare-and-set on the exact active snapshot, without refreshing idle time.

        The trusted orchestrator must supply a fresh authoritative entry. A
        stale model result cannot write into a refreshed or replacement context.
        """
        if type(expected) is not AgentContext:
            return None
        with self._lock:
            self._expire(self._clock())
            current = self._active.get(expected.incident)
            if current is None or current != expected:
                return None
            memory = current.memory.remember(entry, self._memory_limits)
            if memory is current.memory:
                return current
            updated = replace(current, memory=memory, version=current.version + 1)
            self._active[current.incident] = updated
            return updated

    def get(self, incident: str) -> AgentContext | None:
        """Read without prolonging lifetime."""
        validate_id(incident)
        with self._lock:
            self._expire(self._clock())
            return self._active.get(incident)

    def active(self) -> tuple[AgentContext, ...]:
        """Immutable snapshot for inspection, not proof of running AI work."""
        with self._lock:
            self._expire(self._clock())
            return tuple(self._active.values())

    def finish(self, incident: str, context_id: str) -> bool:
        """Close exactly this context; stale job completions cannot close its successor."""
        validate_id(incident)
        with self._lock:
            self._expire(self._clock())
            current = self._active.get(incident)
            if current is None or type(context_id) is not str or current.id != context_id:
                return False
            del self._active[incident]
            return True

    def expire(self) -> int:
        """Release idle contexts even when no new incident is admitted."""
        with self._lock:
            return self._expire(self._clock())

    def _expire(self, now: float) -> int:
        expired = [key for key, context in self._active.items()
                   if now - context.last_seen_at >= self._idle]
        for key in expired:
            del self._active[key]
        return len(expired)
