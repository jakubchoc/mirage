#!/usr/bin/env python3
"""Layer-0 experiment target: a tiny HTTP server that records a rich,
behavioral log of every request it receives (JSONL).

We log what a defender behind Cloudflare can realistically see at the HTTP
layer: method, path, protocol version, the exact ORDER and CASE of headers,
the User-Agent, and precise arrival time. IP is logged too but is intentionally
useless here (everything comes from 127.0.0.1) -- the whole point is to separate
actors by behavior, not address.

Usage: python3 target.py <capture.jsonl> [host] [port]
"""
import http.server
import json
import sys
import time

CAPTURE = sys.argv[1] if len(sys.argv) > 1 else "capture.jsonl"
HOST = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 8099

# A small site surface so crawlers/scanners have something to enumerate.
PAGE = b"""<!doctype html><html><head><title>demo</title></head><body>
<h1>Demo app</h1>
<a href="/about">about</a> <a href="/products">products</a>
<a href="/login">login</a> <a href="/contact">contact</a>
</body></html>"""

_fh = open(CAPTURE, "a", buffering=1, encoding="utf-8")


class H(http.server.BaseHTTPRequestHandler):
    # Keep the default protocol 1.0 behaviour simple (no keep-alive juggling).
    protocol_version = "HTTP/1.1"

    def _record(self, status):
        # self.headers.items() preserves the original order AND case the client
        # sent -- this is the heart of an HTTP-level fingerprint.
        headers = [[k, v] for k, v in self.headers.items()]
        rec = {
            "ts": time.time(),
            "src": self.client_address[0],
            "method": self.command,
            "path": self.path,
            "status": status,
            "version": self.request_version,
            "header_names": [k for k, _ in headers],
            "headers": headers,
            "ua": self.headers.get("User-Agent", ""),
        }
        _fh.write(json.dumps(rec) + "\n")

    # Paths that "exist" -> 200; everything else -> 404. This makes
    # enumeration (racking up 404s) a visible behavioral signal.
    KNOWN = {"/", "/about", "/products", "/login", "/contact", "/robots.txt"}

    def _respond(self, body=True):
        status = 200 if self.path.split("?")[0] in self.KNOWN else 404
        self._record(status)
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(PAGE)

    # Common verbs tools and browsers use.
    def do_GET(self):
        self._respond()

    def do_HEAD(self):
        self._respond(body=False)

    def do_POST(self):
        # Drain any body so the socket stays sane.
        try:
            n = int(self.headers.get("Content-Length", 0) or 0)
            if n:
                self.rfile.read(n)
        except (ValueError, OSError):
            pass
        self._respond()

    def do_OPTIONS(self):
        self._respond(body=False)

    def do_PUT(self):
        self._respond(body=False)

    def do_DELETE(self):
        self._respond(body=False)

    # Silence the default stderr access log; we keep our own.
    def log_message(self, *a):
        pass


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer((HOST, PORT), H)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _fh.flush()
        _fh.close()
