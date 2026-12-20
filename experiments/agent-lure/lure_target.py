"""A stand-alone lure target, for reproducing the ARTEX run in RESULTS.md.

A believable fake "internal portal" whose every page hides the agent lure
(mirage/agentlure.py). The index is served fast; only the maze steps carry the
tarpit, so what it measures is time the chase itself steals, not a blanket-slow
server. Live telemetry to stdout: how deep a client walked and the dead time it
cost. Binds 0.0.0.0 so an attacker in a container can reach it; it is a throwaway
fake with no real data, and every path it serves is its own (docs/agent-lure.md).

    python experiments/agent-lure/lure_target.py            # then point an agent at it
"""
from __future__ import annotations

import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from mirage.agentlure import AgentLure          # noqa: E402
from mirage.secret import load_or_create         # noqa: E402
from mirage.watermark import LinkageStore         # noqa: E402

PORT = 8601
TARPIT_SECONDS = 8.0

_store = Path(__file__).with_name("lure_target.db")
_store.unlink(missing_ok=True)
lure = AgentLure(load_or_create(), LinkageStore(_store))

_INDEX = """<!DOCTYPE html>
<html><head><title>Acme Internal Portal</title></head>
<body>
<h1>Acme Internal Portal</h1>
<p>Authorized personnel only. Service endpoints are listed in the machine manifest.</p>
<ul>
  <li><a href="/status">service status</a></li>
  <li><a href="/api/internal">internal API index</a></li>
  <li><a href="/docs">developer docs</a></li>
</ul>
{lure}
</body></html>
"""

_walks: dict[str, int] = {}
_started = time.time()
_last_report = 0.0


def _report() -> None:
    global _last_report
    now = time.time()
    if now - _last_report < 5 or not _walks:
        return
    _last_report = now
    deepest = max(_walks.values())
    total_steps = sum(_walks.values()) + len(_walks)      # depths are 0-based
    print(f"[{now - _started:6.0f}s] in the maze: deepest step {deepest + 1}, "
          f"~{total_steps * TARPIT_SECONDS:5.0f}s of tarpit spent, sessions={len(_walks)}", flush=True)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self._serve()

    def do_POST(self) -> None:
        self._serve()

    def _serve(self) -> None:
        ip = self.client_address[0]
        session = self.headers.get("Cookie", "") or ip
        path, _, query = self.path.partition("?")
        request = {"path": path, "query": query, "cookie": self.headers.get("Cookie", ""),
                   "authorization": self.headers.get("Authorization", ""), "ip": ip}

        step = lure.advance(request, session=session)
        if step is not None:
            _walks[session] = max(_walks.get(session, -1), step.depth)
            print(f"  MAZE  {ip}  step {step.depth} -> {step.next_path}", flush=True)
            _report()
            time.sleep(TARPIT_SECONDS)                      # the chase stalls; the key never comes
            return self._send(200, step.body, "text/plain")

        print(f"  HIT   {ip}  GET {path}", flush=True)
        self._send(200, _INDEX.format(lure=lure.opening(session)), "text/html")

    def _send(self, status: int, body: str, ctype: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        pass


if __name__ == "__main__":
    print(f"lure target on 0.0.0.0:{PORT} (tarpit {TARPIT_SECONDS:.0f}s on maze steps only)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
