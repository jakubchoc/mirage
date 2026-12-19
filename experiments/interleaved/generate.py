"""Write a synthetic nginx access log: one attacker and one human browsing at the
same time, their requests interleaved line by line — the shape of real traffic.

This is the case the lab never had: on localhost every actor arrived in its own
time-burst, so behavior-over-time alone pulled them apart. Here two visitors
overlap moment to moment, which is why a grouping key is needed. The target is
always our own synthetic log — no real site, no real data.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ATTACKER_IP, BENIGN_IP = "198.51.100.23", "203.0.113.90"   # reserved documentation ranges
ATTACKER_UA, BENIGN_UA = "sqlmap/1.7", "Mozilla/5.0 (browser)"

ATTACKER_PATHS = [
    "/admin/config", "/admin/backup.sql", "/admin/users", "/.git/config",
    "/wp-login.php", "/api/keys",
    "/login?u=' OR 1=1--", "/s?q=<img src=x onerror=alert(1)>", "/f?p=../../etc/passwd",
]
BENIGN_PATHS = ["/", "/products", "/products/42", "/cart", "/about", "/contact"]


def _line(ip: str, moment: datetime, uri: str, status: int, agent: str) -> str:
    stamp = moment.strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{ip} - - [{stamp}] "GET {uri} HTTP/1.1" {status} 512 "-" "{agent}"'


def generate(path: Path, seed: int = 7) -> int:
    random.seed(seed)
    moment = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone(timedelta(hours=1)))
    lines = []
    for turn in range(9):
        status = 404 if turn < 6 else 200           # recon mostly misses, then finds
        lines.append(_line(ATTACKER_IP, moment, ATTACKER_PATHS[turn], status, ATTACKER_UA))
        moment += timedelta(milliseconds=120)        # machine pace
        lines.append(_line(BENIGN_IP, moment, BENIGN_PATHS[turn % len(BENIGN_PATHS)], 200, BENIGN_UA))
        moment += timedelta(seconds=random.uniform(4, 9))   # human think-time
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


if __name__ == "__main__":
    log = Path(__file__).with_name("access.log")
    print(f"wrote {generate(log)} lines to {log.name}")
