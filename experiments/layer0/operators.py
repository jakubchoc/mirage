"""Synthetic operators for the resolution experiments.

An operator is a behavioral profile; generate_session turns it into a noisy
session of requests, so repeated draws form a realistic cloud rather than a
single point. jitter scales the observation noise.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from fingerprint import Request

SENSITIVE_PATHS = ("/admin", "/login", "/.git/config", "/.env",
                   "/wp-admin", "/api/v1/users", "/config", "/secret")
BENIGN_FOUND = ("/", "/about", "/products", "/contact", "/robots.txt")
BENIGN_MISSING = ("/old", "/test", "/tmp", "/uploads", "/db", "/index.php", "/home", "/news")


@dataclass(frozen=True)
class Operator:
    request_count: float
    pace_seconds: float
    sensitive_ratio: float
    missing_ratio: float


AGGRESSIVE_SCANNER = Operator(request_count=22, pace_seconds=0.08, sensitive_ratio=0.60, missing_ratio=0.80)
CAUTIOUS_PROBER = Operator(request_count=5, pace_seconds=0.80, sensitive_ratio=0.20, missing_ratio=0.10)


def blend(base: Operator, target: Operator, toward: float) -> Operator:
    def mix(start: float, end: float) -> float:
        return start + (end - start) * toward

    return Operator(
        mix(base.request_count, target.request_count),
        mix(base.pace_seconds, target.pace_seconds),
        mix(base.sensitive_ratio, target.sensitive_ratio),
        mix(base.missing_ratio, target.missing_ratio),
    )


def generate_session(operator: Operator, rng: random.Random, jitter: float = 0.4) -> list[Request]:
    count = max(2, round(rng.gauss(operator.request_count, operator.request_count * jitter * 0.5)))
    clock = 0.0
    session = []
    for _ in range(count):
        path = _choose_path(operator, rng)
        clock += max(0.0, rng.gauss(operator.pace_seconds, operator.pace_seconds * jitter))
        session.append(Request(path, 200 if path in BENIGN_FOUND else 404, clock))
    return session


def _choose_path(operator: Operator, rng: random.Random) -> str:
    if rng.random() < operator.sensitive_ratio:
        return rng.choice(SENSITIVE_PATHS)
    if rng.random() < operator.missing_ratio:
        return rng.choice(BENIGN_MISSING)
    return rng.choice(BENIGN_FOUND)
