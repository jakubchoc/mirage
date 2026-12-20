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

from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING

from .appmodel import AppModel
from .decoy import Decoy, mint
from .detector import Verdict, verdict_confidently_hostile

if TYPE_CHECKING:
    from .approval import ApprovalLedger
    from .engine import Detection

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

    def respond(self, detection: Detection) -> Response:
        if not detection.verdict.is_attacker:
            return Response(Stance.OBSERVE, detection.actor, "behaves within normal bounds")
        proposed = self._escalation(detection)
        stance = proposed
        held = stance > Stance.WARN and not verdict_confidently_hostile(detection.verdict)
        if held:
            stance = Stance.WARN

        awaiting = None
        if not held and stance > Stance.WARN and self.approvals is not None:
            if not self.approvals.clear_for(detection.actor, stance, self._reason(stance, detection)):
                awaiting = stance
                stance = Stance.WARN

        return Response(
            stance=stance,
            actor=detection.actor,
            reason=self._reason(stance, detection, held, awaiting),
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
                awaiting: Stance | None = None) -> str:
        head = detection.verdict.evidence[0] if detection.verdict.evidence else "hostile behavior"
        if awaiting is not None:
            return (f"proposes {awaiting.name} — awaiting operator approval; held at warn, "
                    f"the attacker sees no change until you decide ({head})")
        if held:
            return (f"flagged, but a possible false positive — held at warn for review, "
                    f"no tarpit or decoy until confirmed ({head})")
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
