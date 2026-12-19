"""Serve the live detections console over localhost.

A thin read-only HTTP layer: every request recomputes the current detections
from the engine's window and renders the console, so the page is always current
and the browser just auto-refreshes. Bound to localhost — this is an operator's
view of their own instance, not a public surface.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from . import evidence
from .appmodel import AppModel
from .brain import Analyst
from .campaign import context_by_actor
from .dashboard import render
from .engine import Engine
from .mimicry import previews_for
from .secret import load_or_create

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8600
REFRESH_SECONDS = 3
_EVIDENCE_ROUTE = "/evidence/"

# A forensic package is pure hashing (no LLM), but rebuilding it every refresh
# would restamp its signature each time. Cache per actor+state so the previewed
# chain head and signature stay stable between refreshes.
_EVIDENCE_CACHE: dict[str, evidence.EvidencePackage] = {}


def serve(engine: Engine, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
          analyst: Analyst | None = None, app: AppModel | None = None) -> None:
    handler = _make_handler(engine, analyst, app)
    ThreadingHTTPServer((host, port), handler).serve_forever()


def _make_handler(engine: Engine, analyst: Analyst | None,
                  app: AppModel | None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._console()
            elif path.startswith(_EVIDENCE_ROUTE) and path.endswith(".json"):
                self._download(unquote(path[len(_EVIDENCE_ROUTE):-len(".json")]))
            else:
                self.send_error(404)

        def _console(self) -> None:
            incidents = engine.incidents()
            assessments = _assessments(incidents, analyst)
            packages = _evidence_packages(incidents, assessments)
            previews = previews_for(app, incidents) if app is not None else {}
            body = render(incidents, refresh_seconds=REFRESH_SECONDS, assessments=assessments,
                          evidence=packages, decoy_previews=previews, live=True).encode("utf-8")
            self._send(body, "text/html; charset=utf-8")

        def _download(self, actor: str) -> None:
            incidents = engine.incidents()
            package = _evidence_packages(incidents, _assessments(incidents, analyst)).get(actor)
            if package is None:
                self.send_error(404)
                return
            self._send(evidence.to_json(package).encode("utf-8"), "application/json; charset=utf-8",
                       {"Content-Disposition": f'attachment; filename="{package.case_id}.json"'})

        def _send(self, body: bytes, content_type: str, extra: dict | None = None) -> None:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            pass

    return Handler


def _assessments(incidents, analyst: Analyst | None) -> dict | None:
    """Read already-cached assessments only — the render thread never blocks on the LLM.
    The campaign context must match the one _warm cached under, or the key misses."""
    if analyst is None:
        return None
    contexts = context_by_actor(incidents)
    cached = {}
    for incident in incidents:
        assessment = analyst.cached(incident, contexts.get(incident.detection.actor))
        if assessment is not None:
            cached[incident.detection.actor] = assessment
    return cached


def _evidence_packages(incidents, assessments: dict | None) -> dict:
    """Build a signed forensic package per flagged actor, cached and stable."""
    secret = load_or_create()
    packages = {}
    for incident in incidents:
        if not incident.detection.verdict.is_attacker:
            continue
        actor = incident.detection.actor
        stance = incident.response.label if incident.response is not None else "none"
        key = f"{actor}:{stance}:{len(incident.touches)}"
        package = _EVIDENCE_CACHE.get(key)
        if package is None:
            package = evidence.build(incident, secret, assessment=(assessments or {}).get(actor))
            _EVIDENCE_CACHE[key] = package
        packages[actor] = package
    return packages
