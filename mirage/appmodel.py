"""Learn the defended application from its own traffic.

Before MIRAGE can plant a believable decoy it has to understand the app it is
defending: what its real surface looks like, how it names things, which stack it
runs. A decoy only disappears into the system if it is drawn from this model —
never a random string, never a generic honeypot path (see docs/deception.md).

This is the learn phase, and nothing more. It builds an AppModel from a request
log: the real surface (paths the app actually served), the vocabulary and naming
convention it uses, structural and stack hints, and — as intel — what attackers
have been guessing at. Decoy generation itself is deliberately NOT here: that
must be per-install-keyed and AI-generated, and is its own brick.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from .ingest import Record

# Stack signatures read only from the app's REAL surface (200s). Reading them
# from probed 404s would let an attacker's guesses (a /wp-login.php probe on a
# site that is not WordPress) rewrite the model.
_STACK_SIGNS = (
    (re.compile(r"\.php($|[/?])", re.IGNORECASE), "PHP"),
    (re.compile(r"/wp-(admin|content|login|includes)", re.IGNORECASE), "WordPress"),
    (re.compile(r"\.aspx?($|[/?])", re.IGNORECASE), "ASP.NET"),
    (re.compile(r"\.jsp($|[/?])", re.IGNORECASE), "Java/JSP"),
    (re.compile(r"(^|/)api(/|$)|/v\d+(/|$)|\.json($|[/?])", re.IGNORECASE), "JSON API"),
    (re.compile(r"\.html?($|[/?])", re.IGNORECASE), "static HTML"),
)


STACK_NAMES = frozenset(name for _, name in _STACK_SIGNS)
NAMINGS = frozenset({"kebab-case", "snake_case", "camelCase", "lowercase"})


@dataclass(frozen=True)
class AppModel:
    known_paths: list[str]            # the real surface — paths the app served (200)
    vocabulary: list[tuple[str, int]] # the app's own path segments, by frequency
    naming: str                       # inferred convention: lower / kebab / snake / camel
    stack_hints: list[str]            # technology guessed from the real surface
    max_depth: int                    # deepest real path, in segments
    uses_query: bool                  # does the real surface use query strings
    probed_paths: list[tuple[str, int]]  # intel: top paths attackers guessed (404)
    sample_size: int

    def summary(self) -> str:
        vocab = ", ".join(f"{segment} ({count})" for segment, count in self.vocabulary) or "—"
        probed = "\n".join(f"    {path}  ×{count}" for path, count in self.probed_paths) or "    —"
        stack = ", ".join(self.stack_hints) or "unknown"
        surface = "\n".join(f"    {path}" for path in self.known_paths) or "    —"
        return (
            f"App model (from {self.sample_size} requests)\n"
            f"  real surface ({len(self.known_paths)} paths):\n{surface}\n"
            f"  naming convention : {self.naming}\n"
            f"  vocabulary        : {vocab}\n"
            f"  stack hints       : {stack}\n"
            f"  max depth         : {self.max_depth} segments\n"
            f"  uses query strings: {self.uses_query}\n"
            f"  top probed (attacker guesses):\n{probed}"
        )


def learn(records: list[Record]) -> AppModel:
    served: Counter[str] = Counter()
    probed: Counter[str] = Counter()
    uses_query = False
    for record in records:
        raw = record.get("path", "")
        path = raw.split("?", 1)[0]
        if "?" in raw:
            uses_query = True
        status = record.get("status", 200)
        if status == 200:
            served[path] += 1
        elif status == 404:
            probed[path] += 1

    known_paths = sorted(served)
    return AppModel(
        known_paths=known_paths,
        vocabulary=_vocabulary(known_paths),
        naming=_infer_naming(known_paths),
        stack_hints=_infer_stack(known_paths),
        max_depth=max((path.rstrip("/").count("/") for path in known_paths), default=0),
        uses_query=uses_query,
        probed_paths=probed.most_common(10),
        sample_size=len(records),
    )


def _segments(paths: list[str]) -> list[str]:
    return [segment for path in paths for segment in path.strip("/").split("/") if segment]


def _vocabulary(paths: list[str]) -> list[tuple[str, int]]:
    return Counter(_segments(paths)).most_common(12)


def _infer_naming(paths: list[str]) -> str:
    segments = _segments(paths)
    if not segments:
        return "unknown"
    if any("-" in segment for segment in segments):
        return "kebab-case"
    if any("_" in segment for segment in segments):
        return "snake_case"
    if any(segment != segment.lower() and segment != segment.upper() for segment in segments):
        return "camelCase"
    return "lowercase"


def _infer_stack(known_paths: list[str]) -> list[str]:
    hints = []
    for pattern, name in _STACK_SIGNS:
        if any(pattern.search(path) for path in known_paths) and name not in hints:
            hints.append(name)
    return hints
