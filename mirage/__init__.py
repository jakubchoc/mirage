"""MIRAGE — an autonomous blue-team defender that fights behavior, not identity.

This package is the running detection spine: a live request stream is ingested
(ingest), behavioral clustering recovers candidate actors from it (cluster),
each actor is judged with an explained verdict (detector), and the whole picture
is served as a live console (dashboard, server). The engine ties them together
over a rolling window of recent traffic.

Pillar 1 (behavioral fingerprinting) made runnable. Deception (pillar 2) begins
here too: learn the defended app (appmodel), then mint an app-native keyed decoy
for each flagged actor (decoy, secret). The autonomous brain (pillar 3) plugs
into this same spine later.
"""
from __future__ import annotations

from .appmodel import AppModel, learn
from .brain import Analyst, Assessment, assess
from .campaign import Campaign, correlate
from .decoy import Decoy, mint
from .detector import Verdict, classify
from .engine import Detection, Engine, detect
from .fingerprint import Request
from .incident import Incident
from .llm import Llm, from_env
from .memory import ActorMemory, Recognition
from .mimicry import body_for
from .response import Responder, Response, Stance
from .secret import load_or_create
from .trap import Trap, serve_trap
from .tripwire import Touch, Tripwire

__all__ = [
    "Request", "Verdict", "classify", "Engine", "Detection", "detect",
    "AppModel", "learn", "Decoy", "mint", "load_or_create",
    "Llm", "from_env", "body_for", "Tripwire", "Touch",
    "ActorMemory", "Recognition", "Responder", "Response", "Stance", "Incident",
    "Trap", "serve_trap", "Analyst", "Assessment", "assess",
    "Campaign", "correlate",
]
