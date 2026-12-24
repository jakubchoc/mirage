"""The operating mode — one switch for who decides.

  deterministic   Fixed rules only; no model is called. The rule flags, warns and
                  slows on its own, exactly as written. Nothing proposes closing
                  a path: only the operator closes one. Fewer functions, and
                  nothing to hallucinate.
  advisor         The model analyses and proposes; the operator decides. Every
                  consequential action — slowing or decoying an attacker,
                  closing a path — waits for his button.
  autonomous      The model decides and acts, inside the deterministic safety
                  floor (it can never escalate past a confidently-hostile
                  verdict). The operator is alerted at once and can undo at once.

The mode is chosen in the console (three buttons on the main page) and
remembered across restarts. With nothing chosen yet it starts from
MIRAGE_MODE, or from what the older settings imply — and when in doubt from the
more careful mode: a configured model starts as advisor, never as autonomous,
unless the operator asked for that in so many words.

Switching is an act like any other: it goes through the console's guarded POST,
and it is announced on the same channels as an alert.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum

from .directives import DirectiveStore

ENV_MODE = "MIRAGE_MODE"
_SETTING = "operating_mode"


class OperatingMode(Enum):
    DETERMINISTIC = "deterministic"
    ADVISOR = "advisor"
    AUTONOMOUS = "autonomous"


class ModeUnavailable(ValueError):
    """The mode cannot be entered as this MIRAGE is set up (it says why)."""


@dataclass(frozen=True)
class Choice:
    mode: OperatingMode
    label: str
    summary: str          # what MIRAGE does in this mode, in one sentence
    available: bool
    why_not: str = ""


_LABELS = {
    OperatingMode.DETERMINISTIC: (
        "Deterministic",
        "Rules only — no AI takes part in any decision. The rule slows a confirmed attacker by itself; only you close a path."),
    OperatingMode.ADVISOR: (
        "Advisor",
        "AI advises, you decide. Slowing, decoying and closing a path each wait for your button."),
    OperatingMode.AUTONOMOUS: (
        "Autonomous",
        "AI decides and acts — it slows and decoys an attacker on its own, and an agent may close a path "
        "to the attacker without asking; closing it for everyone still waits for you. You are alerted "
        "and can undo at once."),
}
_AUTONOMOUS_EVERYONE = ("AI decides and acts — it slows and decoys an attacker on its own, and an agent may "
                        "close a path, to the attacker or for everyone, without asking. You are alerted "
                        "and can undo at once.")
_NEEDS_MODEL = "needs a model: set MIRAGE_LLM_BASE and MIRAGE_LLM_MODEL"


class ModeSwitch:
    def __init__(self, initial: OperatingMode, *, model_available: bool,
                 apply: Callable[[OperatingMode], None],
                 remember: Callable[[OperatingMode], None] | None = None,
                 agent_closes_everyone: bool = False):
        self._model_available = bool(model_available)
        self._agent_closes_everyone = bool(agent_closes_everyone)
        self._apply = apply
        self._remember = remember
        self._lock = threading.Lock()
        self._current = initial if self._allowed(initial) else OperatingMode.DETERMINISTIC
        self._apply(self._current)

    @property
    def current(self) -> OperatingMode:
        with self._lock:
            return self._current

    def choices(self) -> tuple[Choice, ...]:
        return tuple(Choice(mode, _LABELS[mode][0], self._summary(mode), available=self._allowed(mode),
                            why_not="" if self._allowed(mode) else _NEEDS_MODEL)
                     for mode in OperatingMode)

    def _summary(self, mode: OperatingMode) -> str:
        if mode is OperatingMode.AUTONOMOUS and self._agent_closes_everyone:
            return _AUTONOMOUS_EVERYONE
        return _LABELS[mode][1]

    def set(self, mode: OperatingMode) -> bool:
        """Switch. Returns whether anything changed; ModeUnavailable if it cannot."""
        if not self._allowed(mode):
            raise ModeUnavailable(_NEEDS_MODEL)
        with self._lock:
            if mode is self._current:
                return False
            self._apply(mode)
            self._current = mode
        if self._remember is not None:
            try:
                self._remember(mode)
            except sqlite3.Error:
                pass   # the switch still holds for this run; it is just not remembered
        return True

    def with_current(self, act: Callable[[OperatingMode], None]) -> None:
        """Run `act` with the current mode, holding a switch off meanwhile — for
        something the mode governs that another hand changed (a model reassigned)."""
        with self._lock:
            act(self._current)

    def _allowed(self, mode: OperatingMode) -> bool:
        return mode is not OperatingMode.AUTONOMOUS or self._model_available


def parse(value: str | None) -> OperatingMode | None:
    try:
        return OperatingMode(str(value).strip().lower())
    except ValueError:
        return None


def starting_mode(remembered: OperatingMode | None, model_available: bool,
                  env: Mapping[str, str] = os.environ) -> OperatingMode:
    """Where a fresh `watch` starts: the operator's last choice in the console,
    else MIRAGE_MODE, else what MIRAGE_AUTONOMY / MIRAGE_APPROVAL imply."""
    chosen = remembered or parse(env.get(ENV_MODE))
    if chosen is None:
        autonomous = env.get("MIRAGE_AUTONOMY", "").strip().lower() in (
            "autonomous", "full", "drive", "on", "1", "true")
        supervised = env.get("MIRAGE_APPROVAL", "").strip().lower() in (
            "supervised", "manual", "ask", "on", "1", "true")
        if autonomous and not supervised:
            chosen = OperatingMode.AUTONOMOUS
        elif supervised or model_available:
            chosen = OperatingMode.ADVISOR
        else:
            chosen = OperatingMode.DETERMINISTIC
    if chosen is OperatingMode.AUTONOMOUS and not model_available:
        return OperatingMode.ADVISOR      # asked to let a model drive, but there is none: ask the human
    return chosen


def remembered_mode(store: DirectiveStore) -> OperatingMode | None:
    with store.session() as db:
        db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        row = db.execute("SELECT value FROM settings WHERE key = ?", (_SETTING,)).fetchone()
    return parse(row[0]) if row else None


def remember_mode(store: DirectiveStore, mode: OperatingMode) -> None:
    with store.session() as db:
        db.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (_SETTING, mode.value))
