"""Process-local evidence registry for trusted control-plane callers only."""
import secrets
import threading
import time
from dataclasses import dataclass

from ..actions.gateway import validate_id
from .verification import Candidate, Evidence, IndependentVerifier


@dataclass(frozen=True)
class Record:
    id: str
    evidence: Evidence
    source: str
    recorded_at: float


class EvidenceRegistry:
    """Bounded, expiring records. Not an audit log or execution authority."""

    def __init__(self, verifier: IndependentVerifier, *, capacity=1024,
                 ttl=300, clock=time.monotonic):
        if type(verifier) is not IndependentVerifier:
            raise ValueError("invalid verifier")
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("invalid capacity")
        if type(ttl) not in (int, float) or not 0 < ttl <= 86400:
            raise ValueError("invalid ttl")
        self._verifier = verifier
        self._capacity = capacity
        self._ttl = ttl
        self._clock = clock
        self._records = {}
        self._lock = threading.Lock()

    def _expire(self, now):
        for key in tuple(self._records):
            if now - self._records[key].recorded_at >= self._ttl:
                del self._records[key]

    def verify_and_record(self, candidate: Candidate) -> Record | None:
        # Trusted caller only. No public method accepts model-supplied evidence.
        if type(candidate) is not Candidate:
            return None
        started = self._clock()
        evidence = self._verifier.verify(candidate)
        if evidence is None:
            return None
        with self._lock:
            now = self._clock()
            self._expire(now)
            if now - started >= self._ttl or len(self._records) >= self._capacity:
                return None
            record = Record(secrets.token_hex(16), evidence, candidate.check, started)
            self._records[record.id] = record
            return record

    def get(self, record_id: str, candidate: Candidate) -> Record | None:
        validate_id(record_id)
        if type(candidate) is not Candidate:
            return None
        with self._lock:
            self._expire(self._clock())
            record = self._records.get(record_id)
            return record if record is not None and record.evidence.candidate == candidate else None
