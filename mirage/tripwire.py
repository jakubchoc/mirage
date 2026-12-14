"""Catch an attacker's touch on a decoy — the zero-false-positive signal.

A decoy path and its token are known only to the one flagged actor they were
minted for (invariant 1). So any request that fetches a decoy path, or carries a
decoy token, is hostile by construction — there is no innocent explanation. The
tripwire is armed with the minted decoys and inspects incoming requests for such
a touch.

Touches are tiered by attribution strength (docs/deception.md §5):

  - TIER_FETCH: the actor fetched the decoy from our surface. Immediate, but the
    source is his session IP — through VPN/Tor, weak for real attribution.
  - TIER_CREDENTIAL: the actor reused the decoy's credentials or visited its
    embedded URL at our fake service. The gold — he typically does this from a
    real machine, outside his opsec bubble, revealing his real origin, and the
    token ties it cryptographically back to the original actor.

This module records the touch; it never acts on the attacker's device. The record
is the raw material the forensic evidence package is later built from.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .decoy import Decoy

TIER_FETCH = 1
TIER_CREDENTIAL = 3

# Request fields scanned for a reused token (credentials, embedded URL host, …).
_TOKEN_CARRYING_FIELDS = ("host", "query", "cookie", "body", "password", "authorization")


@dataclass(frozen=True)
class Touch:
    actor: str
    token: str
    tier: int
    path: str
    source_ip: str
    user_agent: str
    ts: float

    @property
    def is_real_origin(self) -> bool:
        """A credential-reuse touch is the one that reveals the real origin."""
        return self.tier == TIER_CREDENTIAL


@dataclass
class Tripwire:
    decoys_by_path: dict[str, Decoy] = field(default_factory=dict)
    decoys_by_token: dict[str, Decoy] = field(default_factory=dict)
    touches: list[Touch] = field(default_factory=list)

    def arm(self, decoy: Decoy) -> None:
        self.decoys_by_path[decoy.path] = decoy
        self.decoys_by_token[decoy.token] = decoy

    def inspect(self, request: dict) -> Touch | None:
        """Record and return a touch if this request hit a decoy, else None."""
        decoy, tier = self._match(request)
        if decoy is None:
            return None
        touch = Touch(
            actor=decoy.actor,
            token=decoy.token,
            tier=tier,
            path=str(request.get("path", "")),
            source_ip=str(request.get("ip", "")),
            user_agent=str(request.get("ua", "")),
            ts=float(request.get("ts", 0.0)),
        )
        self.touches.append(touch)
        return touch

    def _match(self, request: dict) -> tuple[Decoy | None, int]:
        reused = self._reused_token(request)
        if reused is not None:
            return reused, TIER_CREDENTIAL
        path = str(request.get("path", "")).split("?", 1)[0]
        if path in self.decoys_by_path:
            return self.decoys_by_path[path], TIER_FETCH
        return None, 0

    def _reused_token(self, request: dict) -> Decoy | None:
        haystack = " ".join(str(request.get(field, "")) for field in _TOKEN_CARRYING_FIELDS)
        for token, decoy in self.decoys_by_token.items():
            if token in haystack:
                return decoy
        return None
