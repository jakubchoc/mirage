"""The decoy surface — the fake service that serves bait and springs the trap.

This is the host the attacker reaches when he acts on the bait: fetches a decoy
path, reuses the decoy's credentials, or opens its embedded URL. Every such hit
is a touch — recorded through the shared Tripwire, and hostile by construction,
since only the flagged actor the decoy was minted for knows its path or token.
The surface then serves the decoy's believable body and stalls, so the attacker
keeps digging into a fake that leads nowhere while we record his real origin.

It serves our own content and records only what the attacker hands us by reaching
out — it never runs anything on his machine (docs/deception.md invariants 4-5).
Bound to localhost for local testing; in a real deployment the operator points a
public host at it — the host the bait's embedded URL names.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .decoy import Decoy
from .response import TARPIT_SECONDS
from .tripwire import Tripwire

DEFAULT_TRAP_HOST = "127.0.0.1"
DEFAULT_TRAP_PORT = 8601

_NOT_FOUND = "Not Found"


@dataclass(frozen=True)
class Served:
    status: int
    body: str
    delay_seconds: float


@dataclass
class Trap:
    """Serves armed decoys and records any touch into the shared tripwire."""
    tripwire: Tripwire
    tarpit_seconds: float = TARPIT_SECONDS
    _bodies_by_token: dict[str, str] = field(default_factory=dict)
    _bodies_by_path: dict[str, str] = field(default_factory=dict)

    def arm(self, decoy: Decoy, body: str) -> None:
        self.tripwire.arm(decoy)
        self._bodies_by_token[decoy.token] = body
        self._bodies_by_path[decoy.path] = body

    def respond(self, request: dict) -> Served:
        """A touch is served the believable body and stalled; anything else 404s."""
        touch = self.tripwire.inspect(request)
        if touch is None:
            return Served(404, _NOT_FOUND, 0.0)
        body = self._bodies_by_token.get(touch.token) or self._bodies_by_path.get(touch.path, "")
        return Served(200, body, self.tarpit_seconds)


def serve_trap(trap: Trap, host: str = DEFAULT_TRAP_HOST, port: int = DEFAULT_TRAP_PORT) -> None:
    ThreadingHTTPServer((host, port), _make_handler(trap)).serve_forever()


def _make_handler(trap: Trap) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self._serve()

        def do_POST(self) -> None:
            self._serve()

        def _serve(self) -> None:
            served = trap.respond(self._request())
            if served.delay_seconds:
                time.sleep(served.delay_seconds)
            body = served.body.encode("utf-8")
            self.send_response(served.status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _request(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            path, _, query = self.path.partition("?")
            return {
                "path": path,
                "query": query,
                "host": self.headers.get("Host", ""),
                "cookie": self.headers.get("Cookie", ""),
                "authorization": self.headers.get("Authorization", ""),
                "body": body,
                "ip": self.client_address[0],
                "ua": self.headers.get("User-Agent", ""),
                "ts": time.time(),
            }

        def log_message(self, *args: object) -> None:
            pass

    return Handler
