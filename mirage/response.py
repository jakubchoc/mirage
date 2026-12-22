"""Decide a graded response to a detected actor — warn, then slow, then decoy.

Detection answers "is this an attacker, and why". This module answers "so what
do we do about it". The response is a ladder that escalates with how hostile and
how persistent the actor is:

    OBSERVE  not hostile. Watch only; change nothing.
    WARN     a hostile actor is flagged. Tell the operator. The attacker sees no
             change — silence is power (docs/deception.md §Ethos): a warned
             attacker burns his infrastructure and never bites the bait.
    SLOW     a sustained or returning attacker. Our own responses drop to a
             tarpit pace, burning his time on a surface that leads nowhere.
    DECOY    a committed hostile act (an injection payload, an overwhelming
             enumeration). The actor is routed to an app-native decoy (pillar 2),
             tagged with a keyed token that ties later activity back to him.

Every rung is something our own server does — alert the operator, answer slowly,
serve decoy content. None runs code on, or reaches into, the attacker's machine
(docs/deception.md invariant 5). MIRAGE decides here, out-of-band; the edge
enforces the directive per request.

The active rungs (SLOW, DECOY) are gated by a deterministic false-positive check
(`verdict_confidently_hostile`): if the flag is not confidently hostile — no
attack payload and sub-threshold behaviour — escalation is held at WARN so a
monitor, a crawler, or a user's own agent is never tarpitted or routed to a decoy
on a marginal signal. The gate is verdict-only (no LLM, no I/O) so it is safe in
the decision path; the slower LLM verifier (verifier.py) is the richer second
opinion the operator sees, and can prompt a manual escalation of a held flag.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import TYPE_CHECKING

from .appmodel import AppModel
from .decoy import Decoy, mint
from .detector import Verdict, verdict_confidently_hostile

if TYPE_CHECKING:
    from .approval import ApprovalLedger
    from .engine import Detection

ENV_AUTONOMY = "MIRAGE_AUTONOMY"
SUSTAINED_SCORE = 0.65
COMMITTED_SCORE = 0.80
TARPIT_SECONDS = 8.0

# A single stray payload is not a committed attack — one quoted string in an
# otherwise ordinary session should never route a user to a decoy. DECOY on
# injection asks for a systematic run: at least this fraction of the actor's
# requests carried a real payload.
COMMITTED_PAYLOAD_RATIO = 0.3


class Stance(IntEnum):
    OBSERVE = 0
    WARN = 1
    SLOW = 2
    DECOY = 3


class Autonomy(Enum):
    """The brain's gear selector — who chooses the stance.

    ADVISE (default): the deterministic rule decides; the analyst only annotates
    (its suggestion shows in the console, the rule still acts). AUTONOMOUS: the
    analyst's call drives the response. Either way the deterministic safety floor
    is never removed — a consequential rung still needs a confidently-hostile
    verdict, and supervised approval still gates it — so the brain can de-escalate
    freely but can never escalate past what the rule's gate already permits.
    """
    ADVISE = "advise"
    AUTONOMOUS = "autonomous"


def autonomy_from_env() -> Autonomy:
    raw = os.environ.get(ENV_AUTONOMY, "advise").strip().lower()
    return Autonomy.AUTONOMOUS if raw in ("autonomous", "full", "drive", "on", "1", "true") else Autonomy.ADVISE


@dataclass(frozen=True)
class Response:
    stance: Stance
    actor: str
    reason: str
    delay_seconds: float = 0.0
    decoy: Decoy | None = None
    awaiting: Stance | None = None   # in supervised mode, the stance held for operator approval

    @property
    def label(self) -> str:
        return self.stance.name

    @property
    def awaiting_approval(self) -> bool:
        return self.awaiting is not None


def subject_of(detection: Detection) -> str:
    """Who a decision about this detection is a decision about: the client
    address when the session came from exactly one, else the actor label. The
    label is positional and moves between sessions as the window does; an address
    does not, so an operator's approval stays with the attacker it was given for."""
    sources = detection.sources
    return sources[0] if len(sources) == 1 else detection.actor


@dataclass
class Responder:
    """Turns a detection into a directive the edge enforces.

    Holds the app model and the install secret so it can mint a decoy on demand —
    only at the top rung, never before, so the attacker is given a decoy exactly
    when he has earned one.
    """
    app: AppModel
    secret: bytes
    tarpit_seconds: float = TARPIT_SECONDS
    approvals: ApprovalLedger | None = None
    autonomy: Autonomy = Autonomy.ADVISE
    stance_source: Callable[[str], Stance | None] | None = None

    def respond(self, detection: Detection) -> Response:
        if not detection.verdict.is_attacker:
            return Response(Stance.OBSERVE, detection.actor, "behaves within normal bounds")
        rule_stance = self._escalation(detection)

        stance, driven = rule_stance, False
        if self.autonomy is Autonomy.AUTONOMOUS and self.stance_source is not None:
            brain_stance = self.stance_source(detection.actor)
            if brain_stance is not None:
                stance, driven = brain_stance, True

        # Safety floor (never removed, even when the brain drives): a consequential
        # rung needs a confidently-hostile verdict. The brain may de-escalate freely
        # but can never escalate past what this deterministic gate permits.
        held = stance > Stance.WARN and not verdict_confidently_hostile(detection.verdict)
        if held:
            stance = Stance.WARN

        awaiting = None
        if not held and stance > Stance.WARN and self.approvals is not None:
            if not self.approvals.clear_for(subject_of(detection), stance, self._reason(stance, detection)):
                awaiting = stance
                stance = Stance.WARN

        return Response(
            stance=stance,
            actor=detection.actor,
            reason=self._reason(stance, detection, held, awaiting, driven, rule_stance),
            delay_seconds=self.tarpit_seconds if stance >= Stance.SLOW else 0.0,
            decoy=mint(self.app, detection.actor, self.secret) if stance == Stance.DECOY else None,
            awaiting=awaiting,
        )

    def _escalation(self, detection: Detection) -> Stance:
        if _committed_hostile_act(detection.verdict):
            return Stance.DECOY
        if detection.verdict.score >= SUSTAINED_SCORE or _is_returning(detection):
            return Stance.SLOW
        return Stance.WARN

    def _reason(self, stance: Stance, detection: Detection, held: bool = False,
                awaiting: Stance | None = None, driven: bool = False,
                rule_stance: Stance | None = None) -> str:
        head = detection.verdict.evidence[0] if detection.verdict.evidence else "hostile behavior"
        lead = ""
        if driven:
            diverged = rule_stance is not None and rule_stance != stance and awaiting is None
            lead = (f"analyst-driven (rule said {rule_stance.name}) — " if diverged
                    else "analyst-driven — ")
        if awaiting is not None:
            return (f"{lead}proposes {awaiting.name} — awaiting operator approval; held at warn, "
                    f"the attacker sees no change until you decide ({head})")
        if held:
            return (f"{lead}flagged, but a possible false positive — held at warn for review, "
                    f"no tarpit or decoy until confirmed ({head})")
        if lead:
            return f"{lead}{self._base_reason(stance, detection, head)}"
        return self._base_reason(stance, detection, head)

    def _base_reason(self, stance: Stance, detection: Detection, head: str) -> str:
        if stance is Stance.DECOY:
            return f"committed a hostile act — {head}"
        if stance is Stance.SLOW:
            if _is_returning(detection):
                return f"returning attacker (seen {detection.identity.sightings}x) — {head}"
            return f"sustained attack — {head}"
        return f"flagged attacker — {head}"


def _committed_hostile_act(verdict: Verdict) -> bool:
    if verdict.score >= COMMITTED_SCORE:
        return True
    return verdict.mode == "injection" and any(
        signal.name == "injection_payloads" and signal.strength >= COMMITTED_PAYLOAD_RATIO
        for signal in verdict.signals
    )


def _is_returning(detection: Detection) -> bool:
    return detection.identity is not None and detection.identity.is_returning
