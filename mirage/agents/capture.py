"""Bounded metadata capture for trusted proxy callers; not vulnerability evidence."""
import secrets
import threading
import time
from dataclasses import dataclass
from enum import Enum

from ..actions.gateway import validate_id


class ResponseOrigin(Enum):
    UPSTREAM = "upstream"
    DECOY = "decoy"
    PROXY_ERROR = "proxy_error"


@dataclass(frozen=True)
class Capture:
    reference: str
    resource: str
    origin: ResponseOrigin
    status: int
    recorded_at: float


class ResponseCapture:
    """Nonblocking admission on contention; no raw request or response data.

    Only trusted proxy code may call record, with origin selected from its
    own control flow. A record does not prove delivery or diagnostic origin.
    """

    def __init__(self, *, capacity=1024, ttl=300, clock=time.monotonic):
        if type(capacity) is not int or not 1 <= capacity <= 10000:
            raise ValueError("invalid capacity")
        if type(ttl) not in (int, float) or not 0 < ttl <= 86400:
            raise ValueError("invalid ttl")
        self._capacity = capacity
        self._ttl = ttl
        self._clock = clock
        self._records = {}
        self._lock = threading.Lock()

    def _expire(self, now):
        # Insertions occur under the lock in monotonic timestamp order.
        # Only the expired prefix needs inspection on the request path.
        while self._records:
            key = next(iter(self._records))
            if now - self._records[key].recorded_at < self._ttl:
                break
            del self._records[key]

    def record(self, resource: str, origin: ResponseOrigin, status: int) -> Capture | None:
        validate_id(resource)
        if type(origin) is not ResponseOrigin or type(status) is not int or not 100 <= status <= 599:
            raise ValueError("invalid response metadata")
        if not self._lock.acquire(blocking=False):
            return None
        try:
            now = self._clock()
            self._expire(now)
            if len(self._records) >= self._capacity:
                return None
            capture = Capture(secrets.token_hex(16), resource, origin, status, now)
            self._records[capture.reference] = capture
            return capture
        finally:
            self._lock.release()

    def upstream(self, reference: str, resource: str) -> Capture | None:
        validate_id(reference)
        validate_id(resource)
        with self._lock:
            self._expire(self._clock())
            capture = self._records.get(reference)
            if (capture is None or capture.resource != resource
                    or capture.origin is not ResponseOrigin.UPSTREAM):
                return None
            return capture

    def snapshot(self) -> tuple[Capture, ...]:
        """Fresh metadata for trusted in-process consumers, not a public API."""
        with self._lock:
            self._expire(self._clock())
            return tuple(self._records.values())
