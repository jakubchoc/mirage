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

from .agentbait import AgentBait, AgentSignal
from .agentlure import AgentLure, LureStep
from .decoy import Decoy
from .response import TARPIT_SECONDS
from .tripwire import Tripwire
from .watermark import Link, WatermarkSet, Watermarker

DEFAULT_TRAP_HOST = "127.0.0.1"
DEFAULT_TRAP_PORT = 8601

_NOT_FOUND = "Not Found"

# The non-cacheable recon surface this demo serves marks into. A real edge weaves
# per-session marks into the app's own dynamic responses; here one internal-API
# index stands in for that, and is served no-store so it is never shared-cached
# (the central constraint in docs/watermarking.md).
RECON_SURFACE_PATH = "/api/internal"

# What a re-identified attacker is served: a bland, normal-looking body. We record
# the link server-side and stall him, but reveal nothing — silence is power
# (docs/deception.md §Ethos). Taunting would only burn the intel trail.
_NEUTRAL_BODY = '{"status":"ok"}'


@dataclass(frozen=True)
class Served:
    status: int
    body: str
    delay_seconds: float
    no_store: bool = False


@dataclass
class Trap:
    """Serves armed decoys and watermarked recon surface, recording every touch.

    Two kinds of hit are caught here. A decoy touch (via the shared Tripwire) is a
    flagged actor acting on bait. A watermark link (via the optional Watermarker)
    is a *new* session reusing a mark served to an earlier recon session — recon
    tied to exploit across identities. Both only record what the attacker hands
    us; nothing runs on his machine.
    """
    tripwire: Tripwire
    watermarker: Watermarker | None = None
    agentbait: AgentBait | None = None
    agentlure: AgentLure | None = None
    tarpit_seconds: float = TARPIT_SECONDS
    links: list[Link] = field(default_factory=list)
    agent_signals: list[AgentSignal] = field(default_factory=list)
    lure_steps: list[LureStep] = field(default_factory=list)
    _bodies_by_token: dict[str, str] = field(default_factory=dict)
    _bodies_by_path: dict[str, str] = field(default_factory=dict)

    def arm(self, decoy: Decoy, body: str) -> None:
        self.tripwire.arm(decoy)
        self._bodies_by_token[decoy.token] = body
        self._bodies_by_path[decoy.path] = body

    def respond(self, request: dict) -> Served:
        """Serve a deception hit (agent beacon, watermark link, recon surface, or
        decoy touch), recording it; anything else 404s."""
        served = self._deception(request, _session_key(request))
        if served is not None:
            return served

        touch = self.tripwire.inspect(request)
        if touch is None:
            return Served(404, _NOT_FOUND, 0.0)
        body = self._bodies_by_token.get(touch.token) or self._bodies_by_path.get(touch.path, "")
        return Served(200, body, self.tarpit_seconds)

    def _deception(self, request: dict, session: str) -> Served | None:
        if self.agentlure is not None:
            step = self.agentlure.advance(request, session)
            if step is not None:
                self.lure_steps.append(step)
                return Served(200, step.body, self.tarpit_seconds, no_store=True)

        if self.agentbait is not None:
            signal = self.agentbait.inspect(request, session)
            if signal is not None:
                self.agent_signals.append(signal)
                return Served(200, _NEUTRAL_BODY, self.tarpit_seconds, no_store=True)

        if self.watermarker is not None:
            link = self.watermarker.inspect(request, session)
            if link is not None:
                self.links.append(link)
                return Served(200, _NEUTRAL_BODY, self.tarpit_seconds, no_store=True)
            if request.get("path", "") == RECON_SURFACE_PATH:
                return Served(200, self._recon_surface(session), 0.0, no_store=True)
        return None

    def _recon_surface(self, session: str) -> str:
        body = _surface_body(self.watermarker.surface_for(session))
        if self.agentbait is not None:
            body += "\n" + self.agentbait.snippet_for(session)
        if self.agentlure is not None:
            body += "\n" + self.agentlure.opening(session)
        return body


def _session_key(request: dict) -> str:
    """What counts as one session. A real deployment keys on cookie + IP + JA4;
    here the cookie identifies it, falling back to the source IP."""
    return request.get("cookie", "") or request.get("ip", "")


def _surface_body(surface: WatermarkSet) -> str:
    """A believable internal-API index — the recon-only surface a session is served,
    carrying that session's marks for the attacker to find and later reuse."""
    endpoints = [mark.artifact for mark in surface.marks if mark.slot == "api_endpoint"]
    refs = [mark.artifact for mark in surface.marks if mark.slot == "api_param"]
    lines = ['{', '  "service": "internal",', '  "endpoints": [']
    lines += [f'    "{endpoint}",' for endpoint in endpoints]
    lines += ['  ],', f'  "{refs[0] if refs else "ref="}"', '}']
    return "\n".join(lines)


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
            if served.no_store:
                self.send_header("Cache-Control", "no-store")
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
