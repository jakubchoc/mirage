"""A second, skeptical pass that tries to explain a flag away (false-positive gate).

The blue team's cardinal sin is acting against a real user. ARTEX confirms a red
finding only after an adversarial retest fails to disprove it; MIRAGE mirrors that
on defence. Given a flagged actor and the analyst's read, the verifier argues the
BENIGN case — could a monitoring probe, an uptime checker, a broken-link crawler,
or a user's own AI assistant produce this? — and upholds the flag only when no
plausible innocent account survives. A flag it cannot uphold is marked a possible
false positive, so the operator holds instead of escalating.

It runs out-of-band like the analyst (never in the request path) and can be
pointed at a DIFFERENT model than the analyst (MIRAGE_VERIFIER_*), so the check is
genuinely a second opinion rather than the same model grading its own work. With
no model it falls back to a deterministic heuristic anchored on the signals that
are benign-proof: a decoy touch (no legitimate user touches one) and attack
payloads a normal client never sends.
"""
from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .brain import facts_text
from .detector import has_attack_payload, verdict_confidently_hostile
from .llm import ENV_API, ENV_BASE, ENV_EFFORT, ENV_KEY, ENV_MODEL, Llm, api_for, effort_from

if TYPE_CHECKING:
    from .brain import Assessment
    from .campaign import CampaignContext
    from .incident import Incident

ENV_VERIFIER_BASE = "MIRAGE_VERIFIER_BASE"
ENV_VERIFIER_MODEL = "MIRAGE_VERIFIER_MODEL"
ENV_VERIFIER_KEY = "MIRAGE_VERIFIER_KEY"
ENV_VERIFIER_API = "MIRAGE_VERIFIER_API"
ENV_VERIFIER_EFFORT = "MIRAGE_VERIFIER_EFFORT"

_SYSTEM = (
    "You are a skeptical blue-team reviewer whose only job is to catch FALSE "
    "POSITIVES before the system acts on a flagged actor. You are given the "
    "behavioural evidence and another analyst's read. Argue the BENIGN case as hard "
    "as you can: could a legitimate user, a search crawler, an uptime or security "
    "monitor, a broken-link checker, or a user's own AI assistant produce exactly "
    "this? Uphold the flag ONLY if no plausible innocent account survives the "
    "evidence. A decoy touch or an attack payload a normal client never sends is "
    "benign-proof and should be upheld; marginal 404-heavy browsing alone often is "
    "not. Reply with ONLY a JSON object with keys \"verdict\" (one of "
    "confirmed/false_positive), \"benign_explanation\" (the strongest innocent "
    "account you could find, or \"none\" if there is none), and \"confidence\" (one "
    "of low/medium/high). Be concise."
)


@dataclass(frozen=True)
class Verification:
    upheld: bool               # True: the flag survives (confirmed); False: a possible false positive
    benign_explanation: str    # the strongest innocent account the skeptic found
    confidence: str            # low / medium / high
    source: str                # the model id that reviewed it, or "heuristic"


class Verifier:
    """Reviews incidents and caches per actor, so the second model runs once,
    out-of-band — never on a console refresh or in the request path."""

    def __init__(self, llm: Llm | None = None):
        self._llm = llm
        self._cache: dict[str, Verification] = {}
        self._lock = threading.Lock()

    def use(self, llm: Llm | None) -> None:
        """Change the backend at run time (None: the deterministic heuristic)."""
        with self._lock:
            self._llm = llm
            self._cache.clear()

    def review(self, incident: Incident, assessment: Assessment | None = None,
               campaign: CampaignContext | None = None) -> Verification:
        key = _cache_key(incident)
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            return cached
        result = verify(incident, assessment, self._llm, campaign)
        with self._lock:
            self._cache[key] = result
        return result

    def cached(self, incident: Incident) -> Verification | None:
        with self._lock:
            return self._cache.get(_cache_key(incident))


def verify(incident: Incident, assessment: Assessment | None, llm: Llm | None,
           campaign: CampaignContext | None = None) -> Verification:
    if not incident.detection.verdict.is_attacker:
        return Verification(False, "Not flagged — nothing to uphold.", "high", "heuristic")
    if llm is not None:
        reviewed = _ask(incident, assessment, llm, campaign)
        if reviewed is not None:
            return reviewed
    return _heuristic(incident)


def verifier_from_env() -> Llm | None:
    """Build the verifier's model from MIRAGE_VERIFIER_*, falling back to the main
    MIRAGE_LLM_* backend — so the check can be a different (even stronger) model."""
    base = os.environ.get(ENV_VERIFIER_BASE) or os.environ.get(ENV_BASE)
    model = os.environ.get(ENV_VERIFIER_MODEL) or os.environ.get(ENV_MODEL)
    if not base or not model:
        return None
    api_key = os.environ.get(ENV_VERIFIER_KEY) or os.environ.get(ENV_KEY)
    # The main backend's dialect applies only while the address is the main one's.
    declared = os.environ.get(ENV_VERIFIER_API) or (
        None if os.environ.get(ENV_VERIFIER_BASE) else os.environ.get(ENV_API))
    return Llm(base_url=base, model=model, api_key=api_key, api=api_for(base, declared),
               effort=effort_from(os.environ.get(ENV_VERIFIER_EFFORT) or os.environ.get(ENV_EFFORT)))


def _ask(incident: Incident, assessment: Assessment | None, llm: Llm,
         campaign: CampaignContext | None) -> Verification | None:
    reply = llm.complete(_SYSTEM, _review_facts(incident, assessment, campaign))
    fields = _parse(reply)
    if fields is None:
        return None
    verdict = str(fields.get("verdict", "")).strip().lower()
    return Verification(
        upheld=verdict != "false_positive",
        benign_explanation=str(fields.get("benign_explanation", "")).strip() or "none",
        confidence=_confidence_word(fields.get("confidence", "")),
        source=llm.model,
    )


def _review_facts(incident: Incident, assessment: Assessment | None,
                  campaign: CampaignContext | None) -> str:
    text = facts_text(incident, campaign)
    if assessment is not None:
        text += (f"\nanalyst read: {assessment.summary} intent: {assessment.intent} "
                 f"(confidence {assessment.confidence})")
    return text


def _heuristic(incident: Incident) -> Verification:
    verdict = incident.detection.verdict
    if incident.touches:
        return Verification(True, "None — the actor touched a decoy, which no legitimate user does.",
                            "high", "heuristic")
    if verdict.mode == "injection" or has_attack_payload(verdict):
        return Verification(True, "None — the requests carry attack payloads a normal client never sends.",
                            "high", "heuristic")
    if verdict_confidently_hostile(verdict):
        return Verification(True, "A benign account is unlikely at this strength of automated behaviour.",
                            "medium", "heuristic")
    return Verification(
        False,
        "A monitoring probe, an uptime or security scanner, or a broken-link crawler can also "
        "produce many 404s at machine speed; treat as a possible false positive until the actor "
        "does something a benign client would not (a payload or a decoy touch).",
        "medium", "heuristic")


def _parse(reply: str | None) -> dict | None:
    if not reply:
        return None
    text = reply.strip()
    if text.startswith("```"):
        text = text.split("```", 2)[1].removeprefix("json").strip() if "```" in text[3:] else text.strip("`")
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        fields = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return fields if "verdict" in fields else None


def _confidence_word(value: str) -> str:
    value = str(value).strip().lower()
    return value if value in ("low", "medium", "high") else "medium"


def _cache_key(incident: Incident) -> str:
    response = incident.response
    stance = response.label if response is not None else "none"
    return f"{incident.detection.actor}:{stance}:{len(incident.touches)}"
