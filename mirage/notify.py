"""Tell the operator when MIRAGE acts — the console is passive, nobody watches it.

A defender that only renders a page helps no one at 3am. When the responder moves
on an actor (warn, slow, decoy), the notifier raises an alert: always a line in
the terminal running `watch`, and — when a webhook is configured — a POST to it
(Slack, Discord and most chat tools accept the same payload). It runs out of band
on the warm thread, never in the request path, and a webhook that fails is logged,
never raised, so a down chat service can never stall the defender.

Alerts fire only on stance >= WARN, i.e. a flag the false-positive gate let
through to an action — never on a bare observation. Each (source, stance) fires
once; an actor escalating warn -> decoy alerts again, a steady one does not. The
grouping key (client IP when grouped, else the actor label) keeps that dedup
stable across the window's recomputes.

Configure with MIRAGE_NOTIFY_WEBHOOK (comma-separate several). No webhook still
prints alerts to the terminal. The payload carries only what the actor did on our
own surface — never anything about the operator.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import TYPE_CHECKING

from .response import Stance

if TYPE_CHECKING:
    from .incident import Incident

Post = Callable[[str, dict], None]
Echo = Callable[[str], None]


class Notifier:
    def __init__(self, webhooks: list[str], post: Post | None = None, echo: Echo | None = None):
        self._webhooks = [url for url in webhooks if url]
        self._post = post or _http_post
        self._echo = echo or print
        self._seen: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        """Whether a remote webhook is configured (terminal alerts fire regardless)."""
        return bool(self._webhooks)

    @property
    def targets(self) -> str:
        return ", ".join(_mask(url) for url in self._webhooks) or "terminal only"

    def announce(self, incidents: list[Incident]) -> None:
        for incident in incidents:
            self._maybe_alert(incident)

    def tell(self, message: str, kind: str, **fields: object) -> None:
        """An alert that is not about one actor: a path was closed, reopened or
        proposed, the operating mode changed. Same channels, same rule — a
        failing webhook is logged, never raised."""
        self._echo(f"ALERT  {message}")
        payload = {"text": message, "content": message, "kind": kind, **fields}
        for url in self._webhooks:
            try:
                self._post(url, payload)
            except Exception as error:
                self._echo(f"notify: webhook {_mask(url)} failed — {error}")

    def _maybe_alert(self, incident: Incident) -> None:
        response = incident.response
        if response is None or response.stance < Stance.WARN:
            return
        key = (incident.detection.source or incident.detection.actor, response.label)
        with self._lock:
            if key in self._seen:
                return
            self._seen.add(key)
        self._emit(incident)

    def _emit(self, incident: Incident) -> None:
        message = alert_line(incident)
        self._echo(f"ALERT  {message}")
        payload = _payload(incident, message)
        for url in self._webhooks:
            try:
                self._post(url, payload)
            except Exception as error:                      # a down webhook must never stall the defender
                self._echo(f"notify: webhook {_mask(url)} failed — {error}")


def notifier_from_env() -> Notifier:
    raw = os.environ.get("MIRAGE_NOTIFY_WEBHOOK", "")
    return Notifier([url.strip() for url in raw.split(",") if url.strip()])


def alert_line(incident: Incident) -> str:
    detection, response = incident.detection, incident.response
    where = f" from {detection.source}" if detection.source else ""
    return (f"{detection.actor}{where} — {response.label.upper()}: "
            f"{detection.verdict.mode} attacker, score {detection.verdict.score:.2f}. {response.reason}")


def _payload(incident: Incident, message: str) -> dict:
    detection = incident.detection
    return {
        "text": message,        # Slack and most webhooks render this
        "content": message,     # Discord renders this
        "actor": detection.actor,
        "source": detection.source,
        "mode": detection.verdict.mode,
        "score": round(detection.verdict.score, 2),
        "stance": incident.response.label,
    }


def _http_post(url: str, payload: dict) -> None:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "MIRAGE"})
    with urllib.request.urlopen(request, timeout=10) as response:
        response.read()


def _mask(url: str) -> str:
    """A webhook URL can carry a secret token in its path — show only the host."""
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}/…" if parts.netloc else "webhook"
