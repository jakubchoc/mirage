"""Serve the live detections console over localhost.

A thin read-only HTTP layer: every request recomputes the current detections
from the engine's window and renders the console, so the page is always current
and the browser just auto-refreshes. Bound to localhost — this is an operator's
view of their own instance, not a public surface.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .brain import Analyst
from .campaign import context_by_actor
from .dashboard import render
from .engine import Engine

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8600
REFRESH_SECONDS = 3


def serve(engine: Engine, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT,
          analyst: Analyst | None = None) -> None:
    handler = _make_handler(engine, analyst)
    ThreadingHTTPServer((host, port), handler).serve_forever()


def _make_handler(engine: Engine, analyst: Analyst | None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.split("?", 1)[0] not in ("/", "/index.html"):
                self.send_error(404)
                return
            incidents = engine.incidents()
            assessments = _assessments(incidents, analyst)
            body = render(incidents, refresh_seconds=REFRESH_SECONDS, assessments=assessments).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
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
