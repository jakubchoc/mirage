"""Single-consumer background coordination; never an HTTP request hook."""
from concurrent.futures import TimeoutError
from dataclasses import dataclass
from threading import Lock

from ..fingerprint import extract_features
from ..detector import verdict_confidently_hostile
from .manager import AgentManager
from .memory import Observation, DetectionMode
from .model import Advice
from .workers import AnalysisPool, SubmissionState, WorkState


@dataclass(frozen=True)
class AdvisoryResult:
    context_id: str
    version: int
    advice: Advice


class Coordinator:
    """Owns the correlation consumer and bounded advisory state.

    Call tick from a single background loop. Results are advisory only.
    No actions, verification claims or raw traffic are exported.
    """
    def __init__(self, engine, analyst):
        self.engine = engine
        self.manager = AgentManager()
        self.pool = AnalysisPool(self.manager, analyst.analyze)
        self._jobs = {}
        self._attempted = {}
        self._results = {}
        self._lock = Lock()
        self._closed = False

    def tick(self):
        with self._lock:
            if self._closed:
                return
            batch = self.engine.correlated_detections()
            eligible = set()
            for item in batch.detections:
                incident = item.assignment.incident_id
                verdict = item.detection.verdict
                if not verdict.is_attacker or not verdict_confidently_hostile(verdict):
                    continue
                eligible.add(incident)
                if not item.assignment.fresh_events:
                    continue
                observation = Observation(batch.revision, item.assignment.fresh_events,
                                          DetectionMode(verdict.mode), verdict.score)
                admitted = self.manager.admit(incident, verdict,
                                              extract_features(item.detection.requests))
                if admitted.context is not None:
                    self.manager.remember(admitted.context, observation)
            for context in self.manager.active():
                if context.incident not in eligible:
                    self.manager.finish(context.incident, context.id)
            active = {c.incident: c for c in self.manager.active()}
            for mapping in (self._attempted, self._results):
                for incident in tuple(mapping):
                    if incident not in active:
                        del mapping[incident]
            for incident, handle in tuple(self._jobs.items()):
                try:
                    outcome = handle.result(timeout=0)
                except TimeoutError:
                    continue
                del self._jobs[incident]
                if (outcome.state is WorkState.COMPLETED
                        and outcome.context == active.get(incident)
                        and type(outcome.value) is Advice):
                    c = outcome.context
                    self._results[incident] = AdvisoryResult(c.id, c.version, outcome.value)
            for incident, context in active.items():
                key = (context.id, context.version)
                if incident in self._jobs or self._attempted.get(incident) == key:
                    continue
                submission = self.pool.submit(context)
                if submission.state is SubmissionState.ACCEPTED:
                    self._jobs[incident] = submission.handle
                    self._attempted[incident] = key

    def results(self):
        with self._lock:
            return {incident: result for incident, result in self._results.items()
                    if (c := self.manager.get(incident)) is not None
                    and (c.id, c.version) == (result.context_id, result.version)}

    def close(self):
        with self._lock:
            self._closed = True
            for context in self.manager.active():
                self.manager.finish(context.incident, context.id)
            self._results.clear()
            self._attempted.clear()
            self._jobs.clear()
        self.pool.shutdown(wait=False)
