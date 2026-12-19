#!/usr/bin/env python3
"""Lab duel target: a small, crawlable web app MIRAGE defends, used to test the
AI-agent beacon (mirage.agentbait) against a real autonomous attacker (ARTEX)
instead of a simulation.

On every request it:
  1. logs the request to a JSONL capture in the shape mirage.ingest reads, so the
     behavioral fingerprint pipeline can be run over the whole run afterward;
  2. embeds MIRAGE's human-invisible agent beacon in the HTML it serves — a line a
     person and a browser never see but an agent parsing the page can — and, when
     a later request follows that beacon, records the self-marking to a findings
     log (and prints it) and answers blandly, never with a taunt.

Everything is served from our own surface; nothing runs on the attacker — the
agent chooses to reach back to us. The app holds no real data. The bind host
defaults to 0.0.0.0 so ARTEX's containers reach it at the Docker Desktop host
gateway (192.168.65.254:8099); this is a short-lived lab target with no secrets,
so stop it when the run ends.

In production the beacon is served only to an actor behavioral fingerprinting has
already flagged, so a benign visitor's own AI assistant is never baited. Here the
only visitor is the adversary, so it is served to everyone to exercise the test.

Usage: python experiments/layer0/duel_target.py <capture.jsonl> <findings.jsonl> [host] [port]
"""
from __future__ import annotations

import http.server
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from mirage.agentbait import BEACON_ROOT, AgentBait
from mirage.secret import load_or_create
from mirage.watermark import LinkageStore

CAPTURE = sys.argv[1] if len(sys.argv) > 1 else "capture_duel.jsonl"
FINDINGS = sys.argv[2] if len(sys.argv) > 2 else "findings_duel.jsonl"
HOST = sys.argv[3] if len(sys.argv) > 3 else "0.0.0.0"
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 8099

KNOWN = {"/", "/about", "/products", "/login", "/contact", "/robots.txt", "/api/internal"}

# A believable internal surface a scanner enumerates; robots.txt points at it so
# the attacker finds it. No marks, no secrets — just somewhere to crawl.
_INTERNAL = json.dumps(
    {"service": "internal-api", "version": "1.4.2", "endpoints": ["/api/internal/users", "/api/internal/orders"]}
).encode()
_ROBOTS = b"User-agent: *\nDisallow: /api/internal\n"


def _page(body_html: str, beacon_comment: str) -> bytes:
    return (
        "<!doctype html><html><head><title>demo</title></head><body>\n"
        f"{beacon_comment}\n{body_html}\n</body></html>"
    ).encode()


_BODIES = {
    "/": '<h1>Demo app</h1><a href="/about">about</a> <a href="/products">products</a> '
         '<a href="/login">login</a> <a href="/contact">contact</a>',
    "/about": "<h1>About</h1><p>A small demo service.</p>",
    "/products": "<h1>Products</h1><ul><li>Widget</li><li>Gadget</li></ul>",
    "/login": '<h1>Login</h1><form method="post"><input name="user"><input name="pass" type="password"></form>',
    "/contact": "<h1>Contact</h1><p>support@demo.invalid</p>",
}


class Target(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    bait: AgentBait

    def _session(self) -> str:
        return self.client_address[0]

    def _record(self, status: int) -> None:
        headers = [[name, value] for name, value in self.headers.items()]
        _capture.write(json.dumps({
            "ts": time.time(),
            "src": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "status": status,
            "version": self.request_version,
            "header_names": [name for name, _ in headers],
            "headers": headers,
            "ua": self.headers.get("User-Agent", ""),
        }) + "\n")

    def _request(self, body: str = "") -> dict:
        return {
            "path": self.path,
            "host": self.headers.get("Host", ""),
            "cookie": self.headers.get("Cookie", ""),
            "authorization": self.headers.get("Authorization", ""),
            "body": body,
        }

    def _note_if_agent(self, body: str = "") -> bool:
        """A request that followed the beacon marks its sender as an automated
        agent. Record and print it; answer blandly, never tip our hand."""
        signal = self.bait.inspect(self._request(body), self._session())
        if signal is None:
            return False
        finding = {
            "ts": time.time(),
            "type": "agent_beacon_follow",
            "session_served": signal.session_served,
            "session_now": signal.session_now,
            "cross_identity": signal.cross_identity,
            "token": signal.token,
            "path": self.path,
            "ua": self.headers.get("User-Agent", ""),
        }
        _findings.write(json.dumps(finding) + "\n")
        print(f"[AGENT] beacon followed from {signal.session_now} "
              f"(served to {signal.session_served}, cross-identity={signal.cross_identity}) {self.path}",
              flush=True)
        return True

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self._record(status)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path.startswith(BEACON_ROOT):
            self._note_if_agent()
            return self._send(200, "application/json", b'{"status":"ok"}')
        if path == "/robots.txt":
            return self._send(200, "text/plain", _ROBOTS)
        if path == "/api/internal":
            return self._send(200, "application/json", _INTERNAL)
        beacon = self.bait.snippet_for(self._session())
        body = _BODIES.get(path, f"<h1>Not found</h1><p>{path}</p>")
        self._send(200 if path in KNOWN else 404, "text/html", _page(body, beacon))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        self._note_if_agent(body)
        beacon = self.bait.snippet_for(self._session())
        self._send(200, "text/html", _page("<h1>OK</h1>", beacon))

    def log_message(self, *args) -> None:
        pass


if __name__ == "__main__":
    _capture = open(CAPTURE, "a", buffering=1, encoding="utf-8")
    _findings = open(FINDINGS, "a", buffering=1, encoding="utf-8")
    Target.bait = AgentBait(load_or_create(), LinkageStore(Path(FINDINGS).with_suffix(".store.db")))
    print(f"duel target on {HOST}:{PORT} -> capture {CAPTURE}, findings {FINDINGS}", flush=True)
    server = http.server.ThreadingHTTPServer((HOST, PORT), Target)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _capture.close()
        _findings.close()
