"""MIRAGE — an autonomous blue-team defender that fights behavior, not identity.

This package is the running detection spine: a live request stream is ingested
(ingest), behavioral clustering recovers candidate actors from it (cluster),
each actor is judged with an explained verdict (detector), and the whole picture
is served as a live console (dashboard, server). The engine ties them together
over a rolling window of recent traffic.

Pillar 1 (behavioral fingerprinting) made runnable. Deception and the autonomous
brain (pillars 2 and 3) plug into this same spine later.
"""
from __future__ import annotations

from .detector import Verdict, classify
from .engine import Detection, Engine, detect
from .fingerprint import Request

__all__ = ["Request", "Verdict", "classify", "Engine", "Detection", "detect"]
