"""Models — which model does which job.

MIRAGE asks a model in a handful of places, each a different job: writing an
actor's assessment, arguing a flag is a false positive, taking a second look at
a hole, writing a fix, filling a decoy. One model for all of them is the simplest
setup. A deployment may want more: a small local model for the job done on every
flagged actor, a stronger one for the job that can stop a closure — and a second
opinion is worth more from a different model than from the same one twice.

Two different acts, kept apart on purpose:

  DEFINING a model   is configuration. A model is an address, a model id and
                     perhaps a key, and those are read from the environment of
                     the `watch` process and from nowhere else:

                       MIRAGE_LLM_BASE / _MODEL / _KEY            the model "main"
                       MIRAGE_VERIFIER_BASE / _MODEL / _KEY       the model "verifier"
                       MIRAGE_MODEL_<NAME>_BASE / _MODEL / _KEY   any further model

                     (each also takes _API and _EFFORT — see mirage.llm.)

  ASSIGNING a model  is the operator's, on the console's Models page: which of
                     the defined models does which job, by NAME.

The console cannot define a model, cannot change an address and is never given a
key to show. So a request to it — forged, replayed, or made by someone looking
over a shoulder — can at most pick another model the operator configured
himself; it cannot point MIRAGE at a server of the attacker's choosing, and there
is no key on the page to steal. It is the same shape as closing a path: the
console can close only a path that is already proposed.

An assignment is remembered beside the operating mode (directives.db). What is
remembered is a name, looked up again in the environment at the next start: a
name that is no longer defined is not used, and the page says so.
"""
from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

from .llm import ANTHROPIC, Llm, api_for, effort_from
from .spend import OPERATOR, Meter, SpendView

MAIN, VERIFIER = "main", "verifier"
MAX_EXTRA = 8                    # further models read from MIRAGE_MODEL_<NAME>_*
TEST_EVERY_SECONDS = 10.0        # a model is not tested again sooner than this
_EXTRA = re.compile(r"MIRAGE_MODEL_([A-Z][A-Z0-9]{0,15})_BASE")
_SETTING = "model_for:"
_PING_SYSTEM = "You are being checked for availability. Reply with the single word OK."
_PING_USER = "Are you there?"


class UnknownChoice(ValueError):
    """Not one of the jobs, or not one of the defined models."""


@dataclass(frozen=True)
class Role:
    key: str
    label: str
    what: str                        # what the job is, in one sentence
    prefers: str                     # the model that does it until the operator says otherwise
    second_opinion: bool = False     # the job is to check another model's work


ROLES = (
    Role("analyst", "Analyst",
         "Writes the assessment of each flagged actor; in the Autonomous mode its call drives the response.",
         MAIN),
    Role("verifier", "False-positive check",
         "Argues the innocent case for each flag, so you are not asked to act on an unverified one.",
         VERIFIER, second_opinion=True),
    Role("second_look", "Second look at a hole",
         "Tries to explain a finding away before a path is closed on it. It can only take away.",
         VERIFIER, second_opinion=True),
    Role("fix", "Fix writer", "Writes the suggested fix on the Vulnerabilities page.", MAIN),
    Role("decoy", "Decoy text", "Writes the decoy content previewed on an actor's card.", MAIN),
)
_ROLE = {role.key: role for role in ROLES}


@dataclass(frozen=True)
class Defined:
    name: str
    llm: Llm
    source: str          # the variables that define it, e.g. "MIRAGE_LLM_*"

    @property
    def where(self) -> str:
        """Where it is, for the operator's eyes: scheme and host. Never the path,
        a query, or credentials written into the address — any of those may be a
        secret."""
        try:
            parts = urlsplit(self.llm.base_url)
            host = parts.hostname or ""
            port = f":{parts.port}" if parts.port else ""
        except ValueError:
            return "an address that cannot be read"
        if not host:
            return "an address that cannot be read"
        return f"{parts.scheme}://{'[' + host + ']' if ':' in host else host}{port}"


@dataclass(frozen=True)
class Check:
    at: float            # when the test ended (wall clock)
    ok: bool
    seconds: float


@dataclass(frozen=True)
class ModelRow:
    name: str
    model_id: str
    where: str
    has_key: bool
    source: str
    jobs: tuple[str, ...]            # labels of the jobs it does now
    check: Check | None
    testing: bool
    speaks: str = ""                 # which API it is asked through, in words
    effort: str = ""                 # the effort setting, when one is set


@dataclass(frozen=True)
class RoleRow:
    key: str
    label: str
    what: str
    assigned: str | None             # the model's name; None when no model is defined
    model_id: str
    others: tuple[str, ...]          # the other defined models, each a button
    note: str


@dataclass(frozen=True)
class View:
    models: tuple[ModelRow, ...]
    roles: tuple[RoleRow, ...]
    problems: tuple[str, ...]
    spend: SpendView | None = None   # what has been asked this hour, against the limit


def defined_models(main: Llm | None, verifier: Llm | None,
                   env: Mapping[str, str] = os.environ) -> tuple[dict[str, Defined], tuple[str, ...]]:
    """Every model this process may use, by name — and what was set but cannot
    be used, said without repeating a value (an address may carry a secret)."""
    models: dict[str, Defined] = {}
    problems: list[str] = []
    if main is not None:
        models[MAIN] = Defined(MAIN, main, "MIRAGE_LLM_*")
    if verifier is not None and (main is None or _endpoint(verifier) != _endpoint(main)):
        models[VERIFIER] = Defined(VERIFIER, verifier, "MIRAGE_VERIFIER_*")
    extra = 0
    for variable in sorted(env):
        found = _EXTRA.fullmatch(variable)
        if found is None:
            continue
        prefix = f"MIRAGE_MODEL_{found.group(1)}_"
        name = found.group(1).lower()
        base, model = str(env.get(prefix + "BASE") or "").strip(), str(env.get(prefix + "MODEL") or "").strip()
        if not base and not model:
            continue                   # declared but left empty (a compose file passing an unset variable)
        if name in (MAIN, VERIFIER):
            problems.append(f"{prefix}* is ignored: “{name}” is the name of a built-in model")
        elif not model:
            problems.append(f"{prefix}* is ignored: {prefix}MODEL is not set")
        elif not _usable(base):
            problems.append(f"{prefix}* is ignored: {prefix}BASE is not an http(s) address")
        elif extra >= MAX_EXTRA:
            problems.append(f"{prefix}* is ignored: at most {MAX_EXTRA} further models are read")
        else:
            extra += 1
            options = {}
            tokens = str(env.get(prefix + "MAX_TOKENS") or "").strip()
            if tokens.isdigit() and 0 < int(tokens) <= 1_000_000:
                options["max_tokens"] = int(tokens)
            models[name] = Defined(name, Llm(base, model, env.get(prefix + "KEY") or None,
                                             api=api_for(base, env.get(prefix + "API")),
                                             effort=effort_from(env.get(prefix + "EFFORT")), **options),
                                   prefix + "*")
    return models, tuple(problems)


def _endpoint(llm: Llm) -> tuple:
    return (llm.base_url.rstrip("/"), llm.model, llm.api_key or None)


def _usable(base: str) -> bool:
    try:
        parts = urlsplit(base)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


class Assignments:
    """Which defined model does which job — the operator's choices over the
    defaults. Thread-safe; `assign` and `test` are what the console may do."""

    def __init__(self, models: Mapping[str, Defined] | None = None, *, problems: tuple[str, ...] = (),
                 remembered: Mapping[str, str] | None = None,
                 remember: Callable[[str, str], None] | None = None,
                 changed: Callable[[str], None] | None = None,
                 ask: Callable[[Llm], object] | None = None,
                 clock: Callable[[], float] = time.time,
                 meter: Meter | None = None):
        self._models = dict(models or {})
        self._problems = tuple(problems)
        self._remember = remember
        self.changed = changed          # called with the job's key after a change; set once the switch exists
        self._ask = ask or (lambda llm: llm.complete(_PING_SYSTEM, _PING_USER))
        self._clock = clock
        self._meter = meter             # every model is handed out behind it (mirage.spend)
        self._lock = threading.Lock()
        self._chosen: dict[str, str] = {}
        self._lapsed: dict[str, str] = {}
        for role in ROLES:
            name = (remembered or {}).get(role.key)
            if name in self._models:
                self._chosen[role.key] = name
            elif name:
                self._lapsed[role.key] = str(name)[:32]
        self._checks: dict[str, Check] = {}
        self._testing: dict[str, float] = {}

    @property
    def available(self) -> bool:
        return bool(self._models)

    def name_for(self, role: str) -> str | None:
        with self._lock:
            return self._name_for(role)

    def _name_for(self, role: str) -> str | None:
        if role not in _ROLE or not self._models:
            return None
        chosen = self._chosen.get(role)
        if chosen in self._models:
            return chosen
        for name in (_ROLE[role].prefers, MAIN):
            if name in self._models:
                return name
        return sorted(self._models)[0]

    def model_for(self, role: str):
        """The model that does a job — handed out behind the meter when there is
        one, so every question the job asks is counted and stays under the limit."""
        with self._lock:
            name = self._name_for(role)
            llm = self._models[name].llm if name is not None else None
        return self._meter.bound(llm, role) if self._meter is not None else llm

    @property
    def limited(self) -> str:
        """"" while models are asked; who is not being asked once a limit is reached."""
        return self._meter.view().limited if self._meter is not None else ""

    def assign(self, role: str, name: str) -> bool:
        """Give a job to a defined model. Returns whether anything changed;
        UnknownChoice for anything that is not a job and a defined model."""
        with self._lock:
            if role not in _ROLE or name not in self._models:
                raise UnknownChoice("not a job and a defined model")
            if self._name_for(role) == name:
                return False
            self._chosen[role] = name
            self._lapsed.pop(role, None)
        if self._remember is not None:
            try:
                self._remember(role, name)
            except sqlite3.Error:
                pass       # it holds for this run; it is just not remembered
        if self.changed is not None:
            self.changed(role)
        return True

    def test(self, name: str) -> bool:
        """Ask a defined model one short question, out of band, and keep whether
        it answered. Returns whether a test was started — not while one is
        running, and not again within TEST_EVERY_SECONDS."""
        with self._lock:
            model = self._models.get(name)
            if model is None or name in self._testing:
                return False
            last = self._checks.get(name)
            if last is not None and self._clock() - last.at < TEST_EVERY_SECONDS:
                return False
            self._testing[name] = self._clock()
        # The operator's own question: counted like any other, never refused.
        asked = self._meter.bound(model.llm, OPERATOR, always=True) if self._meter is not None else model.llm
        threading.Thread(target=self._run_test, args=(name, asked), name="model-test", daemon=True).start()
        return True

    def _run_test(self, name: str, llm: Llm) -> None:
        started = time.monotonic()
        try:
            reply = self._ask(llm)
            ok = type(reply) is str and bool(reply.strip())
        except Exception:
            ok = False
        check = Check(self._clock(), ok, round(time.monotonic() - started, 3))
        with self._lock:
            self._checks[name] = check
            self._testing.pop(name, None)

    def view(self) -> View:
        with self._lock:
            names = {role.key: self._name_for(role.key) for role in ROLES}
            alone = len(self._models) == 1
            roles = []
            for role in ROLES:
                name = names[role.key]
                notes = []
                if role.key in self._lapsed and name is not None:
                    notes.append(f"You had chosen “{self._lapsed[role.key]}”, which is no longer defined; "
                                 f"using {name}.")
                if role.second_opinion and name is not None and name == names["analyst"]:
                    notes.append("The same model as the analyst — a second opinion is worth more from a different "
                                 "one" + (" (define another: MIRAGE_VERIFIER_* or MIRAGE_MODEL_<NAME>_*)."
                                          if alone else "."))
                roles.append(RoleRow(role.key, role.label, role.what, name,
                                     self._models[name].llm.model if name is not None else "",
                                     tuple(other for other in self._ordered() if other != name), " ".join(notes)))
            models = tuple(ModelRow(name, self._models[name].llm.model, self._models[name].where,
                                    bool(self._models[name].llm.api_key), self._models[name].source,
                                    tuple(role.label for role in ROLES if names[role.key] == name),
                                    self._checks.get(name), name in self._testing,
                                    _speaks(self._models[name].llm), self._models[name].llm.effort or "")
                           for name in self._ordered())
        return View(models, tuple(roles), self._problems, self._meter.view() if self._meter is not None else None)

    def _ordered(self) -> list[str]:
        first = [name for name in (MAIN, VERIFIER) if name in self._models]
        return first + sorted(name for name in self._models if name not in first)

    def summary(self) -> str:
        """One line for the terminal at start: who does what."""
        view = self.view()
        if not view.models:
            return "none configured — rules only"
        return "; ".join(f"{row.label} → {row.assigned} ({row.model_id})" for row in view.roles)


_OTHER_JOBS = {OPERATOR: "Your Test button", "lure": "Agent lure text"}


def label_of(role: str) -> str:
    return _ROLE[role].label if role in _ROLE else _OTHER_JOBS.get(role, role)


def _speaks(llm: Llm) -> str:
    return "the Claude Messages API" if llm.api == ANTHROPIC else "an OpenAI-compatible API"


def remembered_assignments(store) -> dict[str, str]:
    with store.session() as db:
        db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        rows = db.execute("SELECT key, value FROM settings WHERE key LIKE ?", (_SETTING + "%",)).fetchall()
    return {str(key)[len(_SETTING):]: str(value) for key, value in rows}


def remember_assignment(store, role: str, name: str) -> None:
    with store.session() as db:
        db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (_SETTING + role, name))
