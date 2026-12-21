"""Bounded shared analysis scheduling, independent of the model provider.

Only trusted orchestration code supplies the analysis function. This pool has
no action tools or credentials and must never run in the HTTP request path.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Generic, TypeVar

from .manager import AgentContext, AgentManager

T = TypeVar("T")


class SubmissionState(Enum):
    ACCEPTED = "accepted"
    BUSY = "busy"
    AT_CAPACITY = "at_capacity"
    STALE = "stale"
    CLOSED = "closed"


class WorkState(Enum):
    COMPLETED = "completed"
    STALE = "stale"
    QUEUE_EXPIRED = "queue_expired"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class Outcome(Generic[T]):
    state: WorkState
    context: AgentContext | None = None
    # Analysis output may contain untrusted or sensitive text. Do not include
    # it in ordinary debug representations.
    value: T | None = field(default=None, repr=False)


class WorkHandle(Generic[T]):
    """Read-only completion handle; callers cannot cancel queued reservations."""

    def __init__(self, future: Future[Outcome[T]]):
        self._future = future

    def result(self, timeout: float | None = None) -> Outcome[T]:
        """Wait for a result; timeout limits waiting, not model execution."""
        try:
            return self._future.result(timeout)
        except CancelledError:
            return Outcome(WorkState.CANCELLED)


@dataclass(frozen=True)
class Submission(Generic[T]):
    state: SubmissionState
    handle: WorkHandle[T] | None = field(default=None, repr=False)


class AnalysisPool(Generic[T]):
    """One bounded shared pool, never one thread per logical agent.

    The outstanding-job reservation covers running and queued jobs; it prevents
    unbounded submission to the executor's internal queue. One reservation per
    incident also covers replacement contexts while an older job is running.
    """

    def __init__(self, manager: AgentManager, analyze: Callable[[AgentContext], T],
                 *, max_workers: int = 4, max_pending: int = 32,
                 max_queue_age: float = 60,
                 clock: Callable[[], float] = time.monotonic):
        if type(max_workers) is not int or not 1 <= max_workers <= 32:
            raise ValueError("worker count must be between 1 and 32")
        if type(max_pending) is not int or not 0 <= max_pending <= 1024:
            raise ValueError("pending capacity must be between 0 and 1024")
        if type(max_queue_age) not in (int, float) or not 0 < max_queue_age <= 3600:
            raise ValueError("queue age must be positive and at most one hour")
        self._manager = manager
        self._analyze = analyze
        self._capacity = max_workers + max_pending
        self._max_queue_age = max_queue_age
        self._clock = clock
        self._executor = ThreadPoolExecutor(max_workers=max_workers,
                                            thread_name_prefix="mirage-analysis")
        self._busy: set[str] = set()
        self._closed = False
        self._lock = threading.Lock()

    def submit(self, context: AgentContext) -> Submission[T]:
        """Nonblocking admission. No model call is made on the submitting thread."""
        if type(context) is not AgentContext:
            return Submission(SubmissionState.STALE)
        with self._lock:
            if self._closed:
                return Submission(SubmissionState.CLOSED)
            current = self._manager.get(context.incident)
            if current is None or current.id != context.id:
                return Submission(SubmissionState.STALE)
            if context.incident in self._busy:
                return Submission(SubmissionState.BUSY)
            if len(self._busy) >= self._capacity:
                return Submission(SubmissionState.AT_CAPACITY)
            self._busy.add(context.incident)
            try:
                future = self._executor.submit(self._run, context.incident, context.id,
                                               self._clock())
            except Exception:
                # The executor may already have queued the work when worker
                # startup fails. Fail closed rather than continue admitting.
                self._closed = True
                self._busy.discard(context.incident)
                future = None

        if future is None:
            # Shutdown may invoke cancellation callbacks synchronously, so
            # never perform it while holding our reservation lock.
            self._executor.shutdown(wait=False, cancel_futures=True)
            return Submission(SubmissionState.CLOSED)

        # A queued job cancelled by shutdown never enters _run. Register the
        # callback outside the lock because an already-completed future may
        # invoke it inline.
        future.add_done_callback(lambda f: self._release_cancelled(context.incident, f))
        return Submission(SubmissionState.ACCEPTED, WorkHandle(future))

    def _run(self, incident: str, context_id: str, queued_at: float) -> Outcome[T]:
        try:
            with self._lock:
                if self._closed:
                    return Outcome(WorkState.CANCELLED)
            if self._clock() - queued_at >= self._max_queue_age:
                return Outcome(WorkState.QUEUE_EXPIRED)
            context = self._manager.get(incident)
            if context is None or context.id != context_id:
                return Outcome(WorkState.STALE)
            value = self._analyze(context)
            # Do not publish a result for a closed/replaced or refreshed context.
            # Downstream users must still revalidate before any consequential act.
            if self._manager.get(incident) != context:
                return Outcome(WorkState.STALE)
            return Outcome(WorkState.COMPLETED, context, value)
        except Exception:
            # Raw backend exceptions can contain request data or credentials.
            # Expose only a sanitized failure state, without automatic retries.
            return Outcome(WorkState.FAILED)
        finally:
            with self._lock:
                self._busy.discard(incident)

    def _release_cancelled(self, incident: str, future: Future[Outcome[T]]) -> None:
        if future.cancelled():
            with self._lock:
                self._busy.discard(incident)

    def shutdown(self, *, wait: bool = True) -> None:
        """Refuse new work and cancel queued jobs; running calls cannot be killed."""
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=wait, cancel_futures=True)

    def __enter__(self) -> AnalysisPool[T]:
        return self

    def __exit__(self, *exc: object) -> None:
        self.shutdown()
