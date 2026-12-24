"""Spend — every question MIRAGE asks a model is counted, and there is a ceiling.

A model is asked when an actor is flagged, when a hole is found, when a decoy is
planted. How often that happens is up to whoever is attacking: he can show MIRAGE
a hundred actors as easily as one. With a hosted model every question is money,
so without a ceiling the attacker would decide the bill.

One Meter stands in front of every model `watch` hands to a job:

  - it counts the questions and the tokens, per job, for the Models page;
  - it stops asking once the hour's allowance is used (MIRAGE_MODEL_CALLS_PER_HOUR,
    MIRAGE_MODEL_TOKENS_PER_HOUR) — the job gets no answer, which every job
    already treats as "the rules decide";
  - it keeps the last quarter of the hour's questions for the second look at a
    hole, the one job that can stop a path being closed on a false alarm, so a
    flood of flagged actors cannot use the allowance up before it is needed;
  - it says so, once, when a limit is reached (the operator must know that
    MIRAGE has stopped asking), and the page shows it until the hour is over.

The count is this process's own: it starts again when `watch` restarts. Tokens
are the backend's own figures when it reports them and an estimate (four bytes a
token) when it does not; they are charged after the answer, so the token limit
can be passed by the questions already on their way.
"""
from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from .llm import Reply

ENV_CALLS = "MIRAGE_MODEL_CALLS_PER_HOUR"
ENV_TOKENS = "MIRAGE_MODEL_TOKENS_PER_HOUR"
DEFAULT_CALLS = 200
DEFAULT_TOKENS = 500_000
WINDOW_SECONDS = 3600.0
PRIORITY = frozenset({"second_look"})    # the jobs the kept part is kept for
KEPT_PART = 4                            # one part in this many of the hour's questions
OPERATOR = "test"                        # the operator's own Test button: counted, never refused
OTHERS, ALL = "others", "all"            # who a reached limit stops
_MAX_CALLS, _MAX_TOKENS = 1_000_000, 10 ** 9
_BYTES_PER_TOKEN = 4


@dataclass(frozen=True)
class JobSpend:
    job: str
    calls: int            # questions sent this hour
    unanswered: int       # of those, the ones that brought no usable answer
    refused: int          # questions not sent, because a limit was reached
    tokens_in: int
    tokens_out: int
    estimated: bool       # some of the tokens are an estimate, not the backend's figure


@dataclass(frozen=True)
class SpendView:
    max_calls: int
    max_tokens: int
    kept: int             # questions of the hour only the priority jobs may use
    calls: int            # this hour
    tokens: int           # this hour
    resets_in: float      # seconds until the hour's count starts again
    limited: str          # "" | OTHERS | ALL — who is not being asked right now
    jobs: tuple[JobSpend, ...]
    total_calls: int      # since this process started
    total_tokens: int


class _Row:
    __slots__ = ("calls", "unanswered", "refused", "tokens_in", "tokens_out", "estimated")

    def __init__(self):
        self.calls = self.unanswered = self.refused = self.tokens_in = self.tokens_out = 0
        self.estimated = False


class Meter:
    """Thread-safe. `bound` is how a model is handed to a job; nothing else is
    needed at the place the job asks."""

    def __init__(self, max_calls: int = DEFAULT_CALLS, max_tokens: int = DEFAULT_TOKENS, *,
                 window_seconds: float = WINDOW_SECONDS, clock: Callable[[], float] = time.monotonic,
                 on_limit: Callable[[str], None] | None = None):
        if type(max_calls) is not int or not 0 <= max_calls <= _MAX_CALLS:
            raise ValueError("invalid call limit")
        if type(max_tokens) is not int or not 0 <= max_tokens <= _MAX_TOKENS:
            raise ValueError("invalid token limit")
        self.max_calls, self.max_tokens = max_calls, max_tokens
        self.kept = max_calls // KEPT_PART
        self.on_limit = on_limit        # called with one sentence, outside the lock; set once the notifier exists
        self._window = window_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._start = clock()
        self._calls = self._tokens = 0
        self._rows: dict[str, _Row] = {}
        self._said: set[str] = set()
        self._total_calls = self._total_tokens = 0

    def bound(self, llm, job: str, *, always: bool = False):
        """The model, for one job, behind this meter (None stays None)."""
        return Metered(llm, job, self, always) if llm is not None else None

    def admit(self, job: str, *, always: bool = False) -> bool:
        """May this job ask now? Counts the question when it may."""
        message = None
        with self._lock:
            self._roll()
            row = self._rows.setdefault(job, _Row())
            level = self._level(job)
            if level and not always:
                row.refused += 1
                if level not in self._said:
                    self._said.add(level)
                    message = self._sentence(level)
                admitted = False
            else:
                self._calls += 1
                self._total_calls += 1
                row.calls += 1
                admitted = True
        if message is not None and self.on_limit is not None:
            try:
                self.on_limit(message)
            except Exception:
                pass       # a failing announcement never stops the job that asked
        return admitted

    def settle(self, job: str, asked: str, text: str | None,
               tokens_in: int | None = None, tokens_out: int | None = None) -> None:
        """Charge an admitted question: the backend's figures, or an estimate."""
        estimated = tokens_in is None or tokens_out is None
        if tokens_in is None:
            tokens_in = _estimate(asked)
        if tokens_out is None:
            tokens_out = _estimate(text or "")
        with self._lock:
            row = self._rows.setdefault(job, _Row())
            row.tokens_in += tokens_in
            row.tokens_out += tokens_out
            row.estimated = row.estimated or estimated
            if not text:
                row.unanswered += 1
            self._tokens += tokens_in + tokens_out
            self._total_tokens += tokens_in + tokens_out

    def view(self) -> SpendView:
        with self._lock:
            self._roll()
            if self._calls >= self.max_calls or self._tokens >= self.max_tokens:
                limited = ALL
            elif self._calls >= self.max_calls - self.kept:
                limited = OTHERS
            else:
                limited = ""
            jobs = tuple(JobSpend(job, row.calls, row.unanswered, row.refused, row.tokens_in, row.tokens_out,
                                  row.estimated) for job, row in sorted(self._rows.items()))
            return SpendView(self.max_calls, self.max_tokens, self.kept, self._calls, self._tokens,
                             max(0.0, self._window - (self._clock() - self._start)), limited, jobs,
                             self._total_calls, self._total_tokens)

    def _roll(self) -> None:
        now = self._clock()
        if now - self._start >= self._window:
            self._start, self._calls, self._tokens = now, 0, 0
            self._rows.clear()
            self._said.clear()

    def _level(self, job: str) -> str:
        if self._calls >= self.max_calls or self._tokens >= self.max_tokens:
            return ALL
        if job not in PRIORITY and self._calls >= self.max_calls - self.kept:
            return OTHERS
        return ""

    def _sentence(self, level: str) -> str:
        minutes = max(1, round((self._window - (self._clock() - self._start)) / 60))
        if level == OTHERS:
            return (f"MODEL LIMIT: {self._calls} of this hour's {self.max_calls} questions to a model are used. "
                    f"The remaining {self.max_calls - self._calls} are kept for the second look at a hole; the "
                    f"other jobs fall back to the rules for about {minutes} min ({ENV_CALLS}).")
        which = (f"{self._tokens} tokens of {self.max_tokens} ({ENV_TOKENS})" if self._tokens >= self.max_tokens
                 else f"{self._calls} questions of {self.max_calls} ({ENV_CALLS})")
        return (f"MODEL LIMIT REACHED: this hour's allowance is used — {which}. No model is asked for about "
                f"{minutes} min; until then MIRAGE decides by its rules alone.")


class Metered:
    """One job's handle on a model: every question goes past the meter first."""
    __slots__ = ("llm", "job", "_meter", "_always")

    def __init__(self, llm, job: str, meter: Meter, always: bool = False):
        self.llm, self.job, self._meter, self._always = llm, job, meter, always

    @property
    def model(self) -> str:
        return self.llm.model

    @property
    def max_tokens(self) -> int:
        return getattr(self.llm, "max_tokens", 0)

    def complete(self, system: str, user: str) -> str | None:
        if not self._meter.admit(self.job, always=self._always):
            return None
        text = tokens_in = tokens_out = None
        try:
            if callable(getattr(type(self.llm), "ask", None)):
                reply = self.llm.ask(system, user)
                if isinstance(reply, Reply):
                    text, tokens_in, tokens_out = reply.text, reply.tokens_in, reply.tokens_out
            else:
                answer = self.llm.complete(system, user)
                text = answer if type(answer) is str else None
        finally:
            self._meter.settle(self.job, f"{system}{user}", text, tokens_in, tokens_out)
        return text


def _estimate(text: str) -> int:
    return -(-len(text.encode("utf-8", "replace")) // _BYTES_PER_TOKEN)


def meter_from_env(env: Mapping[str, str] = os.environ, **options) -> Meter:
    """The limits the operator set, or the defaults; a value that cannot be read
    is the default, never "no limit"."""
    return Meter(_limit(env.get(ENV_CALLS), DEFAULT_CALLS, _MAX_CALLS),
                 _limit(env.get(ENV_TOKENS), DEFAULT_TOKENS, _MAX_TOKENS), **options)


def _limit(text: str | None, default: int, most: int) -> int:
    word = str(text or "").strip()
    return min(int(word), most) if word.isdigit() else default
