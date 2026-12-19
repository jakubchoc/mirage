"""Attacker detector — the first real brick of MIRAGE's detection layer.

It consumes one actor session (a list of requests) and returns an explained
verdict: whether the actor behaves like an automated attacker, how strongly, in
which mode (reconnaissance vs injection), and the human-readable evidence behind
the call. The "and here is why" is the point — a defender explains, a block list
does not.

It judges behavior only: paths, status codes, request payloads, timing. It never
reads claimed identity (User-Agent, IP), so the verdict survives a client that
rotates its User-Agent or hides behind a VPN/Tor — exactly what ARTEX did.

This is a deterministic v0. It is deliberately strong on enumeration/recon (the
mode ARTEX mostly used) and catches obvious injection payloads; subtle,
low-volume attacks still need richer signals. See RESULTS.md for the honest edge.
"""
from __future__ import annotations

import re
import statistics
from dataclasses import dataclass
from urllib.parse import unquote

from .fingerprint import SENSITIVE_PATH, Request

ATTACKER_THRESHOLD = 0.5

# Obvious injection / traversal markers. The path is URL-decoded before matching
# (see _injection_signals), so an attacker who encodes ' as %27 or a space as %20
# gains nothing, and the patterns stay readable. A bare quote is NOT a marker: a
# name like "O'Brien" is not an attack, so a quote counts only when it breaks out
# into SQL syntax (' OR, '--, ';, '=). That keeps the signal strong enough for the
# response ladder to weight it heavily without false positives.
PAYLOAD_MARKER = re.compile(
    r"""
      ['"] \s* (\bor\b | \band\b | \bunion\b | \bselect\b | -- | \# | ; | = | \))  # quoted SQLi break-out
    | \bunion\b \s+ \bselect\b              # UNION SELECT
    | \bselect\b .+ \bfrom\b                # SELECT ... FROM
    | \bor\b \s+ \d+ \s* = \s* \d+          # OR 1=1
    | <script                               # XSS
    | \.\./                                 # path traversal
    | ;\s*-- | /\* | \bdrop\b \s+ \btable\b # stacked comment / DROP TABLE
    """,
    re.IGNORECASE | re.VERBOSE,
)


@dataclass(frozen=True)
class Signal:
    name: str
    strength: float      # 0..1
    evidence: str


@dataclass(frozen=True)
class Verdict:
    is_attacker: bool
    score: float
    mode: str            # "recon", "injection", or "none"
    signals: tuple[Signal, ...]

    @property
    def evidence(self) -> list[str]:
        return [signal.evidence for signal in self.signals if signal.strength > 0.0]


# A verdict strong enough to act on — slow or route to a decoy — without first
# finding an innocent account for it: an attack payload a normal client never
# sends, or automated-hostile behaviour too strong to wave away. Below this, a
# flag is a possible false positive and is held at WARN for a human to review
# (the false-positive gate — see response.py and verifier.py).
CONFIDENT_SCORE = 0.70
_PAYLOAD_MARKERS = ("payload", "sqli", "xss", "injection", "traversal")


def verdict_confidently_hostile(verdict: Verdict) -> bool:
    """Deterministic, verdict-only — safe in the response path (no LLM, no I/O)."""
    return verdict.mode == "injection" or has_attack_payload(verdict) or verdict.score >= CONFIDENT_SCORE


def has_attack_payload(verdict: Verdict) -> bool:
    return any(marker in signal.evidence.lower()
               for signal in verdict.signals for marker in _PAYLOAD_MARKERS)


def classify(requests: list[Request]) -> Verdict:
    recon, injection = _recon_signals(requests), _injection_signals(requests)
    recon_score = _combine(recon, {"path_guessing": 0.4, "sensitive_probing": 0.2,
                                    "automation_pace": 0.2, "volume": 0.2})
    injection_score = _combine(injection, {"injection_payloads": 0.7, "automation_pace": 0.3})

    if injection_score >= recon_score:
        mode, score, signals = "injection", injection_score, injection
    else:
        mode, score, signals = "recon", recon_score, recon
    is_attacker = score >= ATTACKER_THRESHOLD
    return Verdict(is_attacker, score, mode if is_attacker else "none", signals)


def _recon_signals(requests: list[Request]) -> tuple[Signal, ...]:
    paths = [request.path.split("?", 1)[0] for request in requests]
    not_found = _fraction(request.status == 404 for request in requests)
    sensitive = _fraction(SENSITIVE_PATH.search(path) for path in paths)
    pace = _automation_pace(requests)
    volume = _ramp(len(requests), 10, 40)
    return (
        Signal("path_guessing", not_found,
               f"{not_found:.0%} of requests hit missing paths (404) — blind path guessing"),
        Signal("sensitive_probing", sensitive,
               f"{sensitive:.0%} of requests targeted sensitive paths (admin/api/config/.git/…)"),
        Signal("automation_pace", pace,
               f"median {_median_gap(requests) * 1000:.0f} ms between requests — machine pace, not human"),
        Signal("volume", volume,
               f"{len(requests)} requests over {len(set(paths))} distinct paths — enumeration, not browsing"),
    )


def _injection_signals(requests: list[Request]) -> tuple[Signal, ...]:
    payloads = _fraction(PAYLOAD_MARKER.search(unquote(request.path)) for request in requests)
    pace = _automation_pace(requests)
    return (
        Signal("injection_payloads", payloads,
               f"{payloads:.0%} of requests carried injection/traversal payloads (SQLi/XSS/path-traversal)"),
        Signal("automation_pace", pace,
               f"median {_median_gap(requests) * 1000:.0f} ms between requests — machine pace, not human"),
    )


def _combine(signals: tuple[Signal, ...], weights: dict[str, float]) -> float:
    return sum(weights.get(signal.name, 0.0) * signal.strength for signal in signals)


def _automation_pace(requests: list[Request]) -> float:
    return _ramp(1.0 - _median_gap(requests), 0.0, 0.95)


def _median_gap(requests: list[Request]) -> float:
    moments = sorted(request.timestamp for request in requests)
    gaps = [later - earlier for earlier, later in zip(moments, moments[1:])]
    return statistics.median(gaps) if gaps else 1.0


def _fraction(flags) -> float:
    flags = [bool(flag) for flag in flags]
    return sum(flags) / len(flags) if flags else 0.0


def _ramp(value: float, low: float, high: float) -> float:
    if value <= low:
        return 0.0
    if value >= high:
        return 1.0
    return (value - low) / (high - low)
