"""Synthesize labelled request streams where the source IP is NOT the signal.

Every actor in Layer-0 and the ARTEX duel shared one IP (127.0.0.1), so a fair
question stands open: does MIRAGE lean on the IP without noticing? It cannot —
`cluster.py` orders by time and cuts on behaviour, dropping the IP entirely. These
streams make that testable by putting the IP deliberately at odds with the truth:

  rotation  — one attacker, every request from a different source IP.
  two_tools — two different tools from two IPs, to confirm separation is behavioural.
  nat       — several benign users and one scanner behind a single shared IP, in
              non-overlapping bursts.
  nat_interleaved — the same cast, but request-by-request concurrent, which the
              segmenter openly does not yet untangle (cluster.py's stated limit).

Traffic is deterministic (no randomness), so a run reproduces exactly. Each record
carries `_actor` and `_scenario` for scoring; ingest ignores unknown keys.
"""
from __future__ import annotations

import json
from pathlib import Path

BENIGN_PAGES = ["/", "/products", "/products/42", "/about", "/cart", "/products/7", "/contact"]
RECON_PATHS = ["/admin", "/.env", "/.git/config", "/backup.zip", "/wp-login.php",
               "/phpmyadmin", "/server-status", "/config.php.bak", "/.aws/credentials", "/api/internal/users"]
INJECT_PATHS = ["/products?id=1'", "/products?id=1 OR 1=1--", "/search?q=<script>alert(1)</script>",
                "/search?q=<img src=x onerror=alert(1)>", "/products?id=1 UNION SELECT password FROM users"]


class Clock:
    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def tick(self, gap: float) -> float:
        self.now += gap
        return self.now


def _benign(actor: str, src: str, clock: Clock, pages: list[str]) -> list[dict]:
    return [_record(clock.tick(3.0 + 0.5 * index), src, page, 200, actor, "benign")
            for index, page in enumerate(pages)]


def _recon(actor: str, srcs: list[str], clock: Clock) -> list[dict]:
    return [_record(clock.tick(0.4), srcs[index % len(srcs)], path, 404, actor, "recon")
            for index, path in enumerate(RECON_PATHS)]


def _inject(actor: str, src: str, clock: Clock) -> list[dict]:
    return [_record(clock.tick(0.8), src, path, 200 if "<" in path else 500, actor, "inject")
            for path in INJECT_PATHS]


def _record(ts: float, src: str, path: str, status: int, actor: str, scenario: str) -> dict:
    return {"ts": round(ts, 2), "src": src, "method": "GET", "path": path,
            "status": status, "ua": "mixed", "_actor": actor, "_scenario": scenario}


def rotation() -> list[dict]:
    rotating = [f"198.51.100.{n}" for n in range(10, 20)]
    return _recon("attacker", rotating, Clock())


def two_tools() -> list[dict]:
    clock = Clock()
    return _recon("scanner", ["203.0.113.5"], clock) + _inject("prober", "203.0.113.200", clock)


def nat(interleaved: bool = False) -> list[dict]:
    shared = "192.0.2.77"
    clock = Clock()
    casts = [
        ("alice", lambda: _benign("alice", shared, clock, BENIGN_PAGES)),
        ("bob", lambda: _benign("bob", shared, clock, BENIGN_PAGES[:5])),
        ("carol", lambda: _benign("carol", shared, clock, BENIGN_PAGES[2:])),
        ("intruder", lambda: _recon("intruder", [shared], clock)),
    ]
    if not interleaved:
        return [record for _, make in casts for record in make()]
    streams = [make() for _, make in casts]
    return _interleave(streams)


def _interleave(streams: list[list[dict]]) -> list[dict]:
    woven, cursors = [], [0] * len(streams)
    while any(cursors[i] < len(streams[i]) for i in range(len(streams))):
        for i, stream in enumerate(streams):
            if cursors[i] < len(stream):
                woven.append(stream[cursors[i]])
                cursors[i] += 1
    for order, record in enumerate(woven):
        record["ts"] = round(1_000_000.0 + order, 2)
    return woven


def main() -> None:
    here = Path(__file__).parent
    for name, records in [("rotation", rotation()), ("two_tools", two_tools()),
                          ("nat", nat()), ("nat_interleaved", nat(interleaved=True))]:
        path = here / f"{name}.jsonl"
        path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
        print(f"wrote {path.name}: {len(records)} requests, "
              f"{len({record['src'] for record in records})} distinct IPs, "
              f"{len({record['_actor'] for record in records})} true actors")


if __name__ == "__main__":
    main()
