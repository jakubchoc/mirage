"""In-memory exact-resource block state; not wired into HTTP routing."""
import secrets
import time
from dataclasses import dataclass
from threading import Lock
from .gateway import validate_id


@dataclass(frozen=True)
class Block:
    id: str
    resource: str
    expires_at: float


class BlockStore:
    def __init__(self, *, capacity=128, clock=time.monotonic):
        if type(capacity) is not int or not 1 <= capacity <= 1024:
            raise ValueError("invalid capacity")
        self._capacity = capacity
        self._clock = clock
        self._blocks = {}
        self._lock = Lock()

    def _expire(self, now):
        for key in tuple(self._blocks):
            if self._blocks[key].expires_at <= now:
                del self._blocks[key]

    def install(self, resource, ttl_seconds):
        """Trusted caller only; never exposes a model tool."""
        validate_id(resource)
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 300:
            raise ValueError("invalid lifetime")
        with self._lock:
            now = self._clock()
            self._expire(now)
            if resource in self._blocks or len(self._blocks) >= self._capacity:
                return None
            block = Block(secrets.token_hex(16), resource, now + ttl_seconds)
            self._blocks[resource] = block
            return block

    def snapshot(self):
        with self._lock:
            self._expire(self._clock())
            return frozenset(self._blocks)

    def get(self, resource):
        validate_id(resource)
        with self._lock:
            self._expire(self._clock())
            return self._blocks.get(resource)

    def rollback(self, block):
        if type(block) is not Block:
            return False
        with self._lock:
            self._expire(self._clock())
            if self._blocks.get(block.resource) != block:
                return False
            del self._blocks[block.resource]
            return True
