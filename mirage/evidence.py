"""Turn what an attacker did into a tamper-evident record fit for a report.

docs/deception.md §6: the output is a forensic package with two layers kept
strictly apart.

  FACTS — what was observed: the requests he made, the bait he touched, the real
  origin he revealed by reusing a decoy credential. Only what the attacker handed
  us by reaching into our own surface; nothing inferred.

  INFERENCE — what MIRAGE concluded: the verdict and the analyst's assessment.
  Opinion, labelled as such, so a reader never mistakes it for fact.

The facts are a hash chain: each entry carries the hash of the one before, so any
later edit — insert, delete, reorder, alter — breaks the chain. The chain head is
signed with the per-install secret (HMAC; Kerckhoffs — the method is public, the
key is the only secret), so the operator can show the record is the one MIRAGE
produced and was not altered afterwards.

Honest limits, carried in the package itself: this proves integrity and gives a
sound LEAD, not an identity — an IP is something a court can subpoena, never a
person. The HMAC signature proves integrity to anyone who holds or trusts the
operator's key; it is not third-party non-repudiation (that needs asymmetric
signing and a timestamping authority — future work).
"""
from __future__ import annotations

import hmac
import json
import time
from dataclasses import dataclass
from hashlib import sha256
from typing import TYPE_CHECKING

from . import detector, knowledge
from .tripwire import TIER_CREDENTIAL, Touch

if TYPE_CHECKING:
    from .brain import Assessment
    from .incident import Incident

_DISCLAIMER = "Interpretation by MIRAGE — opinion, not fact. An IP is a lead, not an identity."


@dataclass(frozen=True)
class Fact:
    seq: int
    at: float
    kind: str          # "request" | "decoy_touch"
    detail: dict
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class Inference:
    actor: str
    mode: str
    score: float
    evidence: tuple[str, ...]
    returning: bool
    assessment: dict | None
    references: tuple[knowledge.Reference, ...] = ()
    disclaimer: str = _DISCLAIMER


@dataclass(frozen=True)
class EvidencePackage:
    case_id: str
    created_at: float
    facts: tuple[Fact, ...]
    inference: Inference
    chain_head: str
    signature: str


def build(incident: Incident, secret: bytes, assessment: Assessment | None = None,
          now: float | None = None) -> EvidencePackage:
    """Assemble a signed, tamper-evident package for one actor's incident."""
    created_at = time.time() if now is None else now
    detection = incident.detection
    facts = _chain(_observed_facts(incident))
    chain_head = facts[-1].entry_hash if facts else ""
    case_id = f"case-{_slug(detection.actor)}-{int(created_at)}"
    classes = detector.payload_classes(detection.requests)
    inference = Inference(
        actor=detection.actor,
        mode=detection.verdict.mode,
        score=detection.verdict.score,
        evidence=tuple(detection.verdict.evidence),
        returning=bool(detection.identity and detection.identity.is_returning),
        assessment=_assessment_dict(assessment),
        references=knowledge.references_for(detection.verdict.mode, classes),
    )
    return EvidencePackage(case_id, created_at, facts, inference, chain_head,
                           _sign(secret, case_id, created_at, chain_head))


def verify(package: EvidencePackage, secret: bytes | None = None) -> tuple[bool, str]:
    """Recompute the hash chain (and, with the key, the signature). The chain is
    checkable by anyone; the signature needs the operator's secret."""
    prev = ""
    for position, fact in enumerate(package.facts):
        if fact.seq != position or fact.prev_hash != prev:
            return False, f"chain broken at entry {position}"
        if _entry_hash(fact.seq, fact.at, fact.kind, fact.detail, fact.prev_hash) != fact.entry_hash:
            return False, f"entry {position} was altered"
        prev = fact.entry_hash
    if prev != package.chain_head:
        return False, "chain head does not match the facts"
    if secret is not None:
        if not hmac.compare_digest(package.signature,
                                   _sign(secret, package.case_id, package.created_at, package.chain_head)):
            return False, "signature does not match (wrong key or tampered)"
        return True, "facts intact and signature valid"
    return True, "facts intact (signature not checked — no key given)"


def to_json(package: EvidencePackage) -> str:
    return json.dumps({
        "case_id": package.case_id,
        "created_at": package.created_at,
        "facts": [{"seq": f.seq, "at": f.at, "kind": f.kind, "detail": f.detail,
                   "prev_hash": f.prev_hash, "entry_hash": f.entry_hash} for f in package.facts],
        "inference": {
            "actor": package.inference.actor,
            "mode": package.inference.mode,
            "score": package.inference.score,
            "evidence": list(package.inference.evidence),
            "returning": package.inference.returning,
            "assessment": package.inference.assessment,
            "references": [knowledge.as_dict(reference) for reference in package.inference.references],
            "disclaimer": package.inference.disclaimer,
        },
        "integrity": {"chain_head": package.chain_head, "signature": package.signature,
                      "algorithm": "sha256 hash chain, HMAC-SHA256 signature"},
    }, indent=2)


def summary(package: EvidencePackage) -> str:
    origin = next((f.detail for f in package.facts
                   if f.kind == "decoy_touch" and f.detail.get("real_origin")), None)
    lines = [
        f"{package.case_id}",
        f"  facts: {len(package.facts)}  (chain head {package.chain_head[:12]}…, signed)",
        f"  inference: {package.inference.mode} score {package.inference.score:.2f}"
        f"{' · returning actor' if package.inference.returning else ''}",
    ]
    if package.inference.references:
        lines.append("  classified as: "
                     + ", ".join(reference.label for reference in package.inference.references))
    if origin:
        lines.append(f"  real origin revealed: {origin.get('source_ip') or 'unknown'} "
                     f"(credential reuse, {origin.get('user_agent') or 'no UA'})")
    else:
        lines.append("  real origin: not yet revealed (no credential reuse)")
    return "\n".join(lines)


def _observed_facts(incident: Incident) -> list[dict]:
    rows = [{"at": request.timestamp, "kind": "request",
             "detail": {"path": request.path, "status": request.status}}
            for request in incident.detection.requests]
    rows += [{"at": touch.ts, "kind": "decoy_touch", "detail": _touch_detail(touch)}
             for touch in incident.touches]
    rows.sort(key=lambda row: row["at"])
    return rows


def _touch_detail(touch: Touch) -> dict:
    return {
        "tier": touch.tier,
        "tier_name": "credential_reuse" if touch.tier == TIER_CREDENTIAL else "decoy_fetch",
        "decoy_token": touch.token,
        "path": touch.path,
        "source_ip": touch.source_ip,
        "user_agent": touch.user_agent,
        "real_origin": touch.is_real_origin,
    }


def _chain(rows: list[dict]) -> tuple[Fact, ...]:
    facts = []
    prev = ""
    for seq, row in enumerate(rows):
        entry = _entry_hash(seq, row["at"], row["kind"], row["detail"], prev)
        facts.append(Fact(seq, row["at"], row["kind"], row["detail"], prev, entry))
        prev = entry
    return tuple(facts)


def _entry_hash(seq: int, at: float, kind: str, detail: dict, prev_hash: str) -> str:
    payload = json.dumps({"seq": seq, "at": at, "kind": kind, "detail": detail, "prev_hash": prev_hash},
                         sort_keys=True, separators=(",", ":"))
    return sha256(payload.encode("utf-8")).hexdigest()


def _sign(secret: bytes, case_id: str, created_at: float, chain_head: str) -> str:
    message = f"{case_id}|{created_at}|{chain_head}".encode("utf-8")
    return hmac.new(secret, message, sha256).hexdigest()


def _assessment_dict(assessment: Assessment | None) -> dict | None:
    if assessment is None:
        return None
    return {"summary": assessment.summary, "intent": assessment.intent,
            "recommendation": assessment.recommendation, "confidence": assessment.confidence,
            "source": assessment.source}


def _slug(actor: str) -> str:
    return "".join(character if character.isalnum() else "-" for character in actor).strip("-")
