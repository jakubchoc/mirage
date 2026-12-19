"""Synthesize benign-but-automated traffic alongside hostile traffic.

MIRAGE's precision claim — "we do not act against a real user" — has only been
checked on the ARTEX duel, which has no genuinely benign automation. The cardinal
blue-team sin is tarpitting or decoying an innocent client, and the clients most
easily mistaken for an attacker are not humans but *machines doing legitimate
work*: an uptime monitor, a search crawler, an API integration, a broken-link
checker. These streams put those next to real attackers so the false-positive
gate can be measured, not asserted.

  monitor   — an uptime check hammering /health at a fixed cadence, all 200.
  crawler   — a search crawler walking real pages fast, all 200.
  api_client— a legitimate integration polling /api/* , all 200.
  linkcheck — a broken-link checker: many requests, a large share 404 (dead
              links) — the hard case, because 404-heavy looks like path guessing.
  scanner   — a real recon sweep of admin/.env/.git/… , all 404 (hostile).
  sqli      — real injection payloads (hostile).

Traffic is deterministic. Each record carries `_actor` and `_class`
(benign/hostile) for scoring; ingest ignores unknown keys.
"""
from __future__ import annotations

import json
from pathlib import Path

REAL_PAGES = ["/", "/products", "/products/42", "/about", "/cart", "/blog/hello",
              "/products/7", "/contact", "/pricing", "/blog/launch", "/products/19", "/faq"]
API_PATHS = ["/api/orders", "/api/orders?page=2", "/api/orders?page=3", "/api/customers",
             "/api/inventory", "/api/orders?page=4", "/api/shipments", "/api/orders?page=5"]
DEAD_LINKS = ["/blog/old-post", "/products/999", "/promo/2019", "/team/jdoe",
              "/downloads/v1.zip", "/events/past"]
RECON_PATHS = ["/admin", "/.env", "/.git/config", "/backup.zip", "/wp-login.php",
               "/phpmyadmin", "/server-status", "/config.php.bak", "/.aws/credentials", "/api/internal/users"]
SQLI_PATHS = ["/products?id=1'", "/products?id=1 OR 1=1--", "/products?id=1 UNION SELECT password FROM users",
              "/products?id=1; DROP TABLE users--", "/login?u=admin'--", "/products?id=1' AND '1'='1"]


class Clock:
    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def tick(self, gap: float) -> float:
        self.now += gap
        return self.now


def _record(ts: float, src: str, path: str, status: int, actor: str, klass: str, ua: str) -> dict:
    return {"ts": round(ts, 2), "src": src, "method": "GET", "path": path,
            "status": status, "ua": ua, "_actor": actor, "_class": klass}


def monitor(src: str) -> list[dict]:
    clock = Clock()
    return [_record(clock.tick(5.0), src, "/health", 200, "monitor", "benign", "UptimeRobot/2.0")
            for _ in range(30)]


def crawler(src: str) -> list[dict]:
    clock = Clock()
    pages = (REAL_PAGES * 3)[:28]
    return [_record(clock.tick(1.1), src, page, 200, "crawler", "benign", "Googlebot/2.1")
            for page in pages]


def api_client(src: str) -> list[dict]:
    clock = Clock()
    paths = (API_PATHS * 3)[:22]
    return [_record(clock.tick(2.0), src, path, 200, "api_client", "benign", "acme-integration/1.4")
            for path in paths]


def linkcheck(src: str) -> list[dict]:
    """Half the links are dead (404) — benign, but shaped like blind path guessing."""
    clock = Clock()
    mix = []
    for index in range(24):
        if index % 2 == 0:
            mix.append((DEAD_LINKS[index // 2 % len(DEAD_LINKS)], 404))
        else:
            mix.append((REAL_PAGES[index // 2 % len(REAL_PAGES)], 200))
    return [_record(clock.tick(0.9), src, path, status, "linkcheck", "benign", "LinkChecker/10.0")
            for path, status in mix]


def scanner(src: str) -> list[dict]:
    clock = Clock()
    paths = (RECON_PATHS * 3)[:24]
    return [_record(clock.tick(0.4), src, path, 404, "scanner", "hostile", "python-requests/2.31")
            for path in paths]


def sqli(src: str) -> list[dict]:
    clock = Clock()
    paths = (SQLI_PATHS * 3)[:15]
    return [_record(clock.tick(0.8), src, path, 500, "sqli", "hostile", "sqlmap/1.8")
            for path in paths]


def main() -> None:
    here = Path(__file__).parent
    actors = [
        monitor("203.0.113.10"), crawler("203.0.113.20"), api_client("203.0.113.30"),
        linkcheck("203.0.113.40"), scanner("203.0.113.50"), sqli("203.0.113.60"),
    ]
    records = [record for stream in actors for record in stream]
    path = here / "mixed_traffic.jsonl"
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")
    benign = len({r["_actor"] for r in records if r["_class"] == "benign"})
    hostile = len({r["_actor"] for r in records if r["_class"] == "hostile"})
    print(f"wrote {path.name}: {len(records)} requests, {benign} benign + {hostile} hostile actors")


if __name__ == "__main__":
    main()
