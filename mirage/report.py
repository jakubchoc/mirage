"""Render a portable incident report — the deliverable an operator hands to a
human: a colleague, an incident responder, a CERT, or law enforcement.

It mirrors ARTEX's report/quality.go in one deliberate rule: an honest gap is
printed, never silently dropped. A report that hides its own weakness is worth
less than one that states it. So every incident carries a Proof strength section
that says plainly what is confirmed and what is only inferred — above all that an
IP is a lead a court can subpoena, never a person, and that the analyst's read is
opinion, not fact.

The report keeps the evidence package's two layers apart: what was observed
(fact) and what MIRAGE concluded (opinion, labelled). The standard ATT&CK/CWE
references from the knowledge pack head each incident, so the reader can map the
behaviour to the catalogues a SOC already uses.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .brain import Assessment
    from .evidence import EvidencePackage
    from .incident import Incident
    from .verifier import Verification


@dataclass(frozen=True)
class Entry:
    incident: Incident
    package: EvidencePackage
    assessment: Assessment | None = None
    verification: Verification | None = None


@dataclass(frozen=True)
class ProofStrength:
    reach: str          # how far the proof reached
    reach_detail: str
    review: str         # whether a skeptical pass upheld the flag, and on what
    facts_bound: int
    signed: bool


def proof_strength(entry: Entry) -> ProofStrength:
    incident, package, verification = entry.incident, entry.package, entry.verification
    if incident.revealed_origin is not None:
        reach = "real origin revealed"
        reach_detail = "the actor reused a decoy credential, exposing an origin we did not infer"
    elif incident.touches:
        reach = "decoy engaged"
        reach_detail = "the actor fetched a decoy resource no legitimate user is pointed at"
    else:
        reach = "behavioural only"
        reach_detail = "judged from logged request behaviour; no decoy interaction observed yet"

    if verification is None:
        review = "not reviewed"
    elif not verification.upheld:
        review = f"FLAGGED AS A POSSIBLE FALSE POSITIVE by {verification.source}"
    elif verification.source == "heuristic":
        review = "upheld by a deterministic heuristic (no model configured)"
    else:
        review = f"upheld by {verification.source} ({verification.confidence} confidence)"

    return ProofStrength(reach, reach_detail, review, len(package.facts), bool(package.signature))


def render(entries: list[Entry], title: str = "MIRAGE incident report",
           now: float | None = None) -> str:
    created = datetime.fromtimestamp(now, timezone.utc) if now else datetime.now(timezone.utc)
    lines = [
        f"# {title}",
        "",
        f"Generated {created.strftime('%Y-%m-%d %H:%M:%S UTC')} · {len(entries)} "
        f"flagged actor{'s' if len(entries) != 1 else ''}.",
        "",
        "> MIRAGE judges behaviour, not identity. Every verdict below is explained "
        "from what the actor did on our own surface. An IP is a lead a court can "
        "subpoena, never a person.",
        "",
    ]
    for entry in entries:
        lines.extend(_incident_section(entry))
    return "\n".join(lines).rstrip() + "\n"


def _incident_section(entry: Entry) -> list[str]:
    detection = entry.incident.detection
    verdict = detection.verdict
    package = entry.package
    lines = [
        f"## {detection.actor} — {verdict.mode}, score {verdict.score:.2f}"
        f"{' · returning actor' if package.inference.returning else ''}",
        "",
    ]

    if package.inference.references:
        cited = ", ".join(f"[{r.label}]({r.url}) {r.name}" for r in package.inference.references)
        lines += [f"**Classified as:** {cited}", ""]

    lines += ["### Why flagged (observed behaviour)", ""]
    lines += [f"- {line}" for line in verdict.evidence] or ["- (no itemised evidence)"]
    lines.append("")

    strength = proof_strength(entry)
    bound = f"{strength.facts_bound} fact(s)"
    if package.chain_head:
        bound += (f" in a {'signed ' if strength.signed else ''}hash chain "
                  f"(head `{package.chain_head[:12]}…`)")
    lines += [
        "### Proof strength",
        "",
        f"- **Reach:** {strength.reach} — {strength.reach_detail}",
        f"- **Review:** {strength.review}",
        f"- **Evidence bound:** {bound}",
        "- **Honest limits:** this is integrity and a sound lead, not an identity. "
        "The analyst's read below is opinion, not fact.",
        "",
    ]

    if entry.assessment is not None:
        a = entry.assessment
        lines += [
            "### Assessment (opinion — MIRAGE's analyst, not fact)",
            "",
            f"- **Intent:** {a.intent}",
            f"- **Summary:** {a.summary}",
            f"- **Recommended:** {a.recommendation}",
            f"- **Confidence:** {a.confidence} (source: {a.source})",
            "",
        ]

    origin = entry.incident.revealed_origin
    if origin is not None:
        lines += [
            "### Real origin (lead)",
            "",
            f"- The actor reused a decoy credential from `{origin.source_ip or 'unknown'}` "
            f"({origin.user_agent or 'no User-Agent'}).",
            "- A decoy credential is never issued to a real user, so this reuse ties the "
            "exploit attempt back to that origin.",
            "",
        ]

    lines += [f"_Case `{package.case_id}` · signature `{package.signature[:16]}…`_", ""]
    return lines
