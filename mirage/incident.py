"""One attacker's whole story, assembled for the console.

A detection says who and why; a response says what we did about it; a touch says
what the decoy then revealed about him. An Incident binds the three so the UI can
tell the complete story of a single actor — flagged, warned, slowed, lured, and
unmasked — in one place.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .tripwire import Touch

if TYPE_CHECKING:
    from .engine import Detection
    from .response import Response


@dataclass(frozen=True)
class Incident:
    detection: Detection
    response: Response | None = None
    touches: tuple[Touch, ...] = field(default_factory=tuple)

    @property
    def revealed_origin(self) -> Touch | None:
        """The credential-reuse touch that exposed the attacker's real origin."""
        return next((touch for touch in self.touches if touch.is_real_origin), None)
