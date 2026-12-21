"""Knowledge watermarking — link an attacker's exploit back to his recon.

Design and honest prior-art in docs/watermarking.md. The thesis: identify an
attacker by *what he knows*, not how he behaves. Each recon session is served a
functionally identical app whose recon-only surface carries a secret-keyed mark
unique to that session. When a later request — from a new IP, over Tor, with a
different tool — reuses a mark, we know which recon session it came from, with a
cryptographic match rather than a behavioral guess.

Scope of this v0 (deliberately narrow, see the doc):
  - we mark only the NON-CACHEABLE recon surface — opaque identifiers woven into
    per-session dynamic responses (an internal API path, a reference parameter's
    value, an object id, an error-correlation token), never a cacheable static
    asset, because a CDN that cached one session's copy would mislink everyone,
  - a mark is a keyed opaque token in a slot-appropriate, app-native shell, so it
    is indistinguishable from a real internal identifier,
  - recognition is by stored lookup, not by reversing the token: minting records
    (token -> origin session); a later request carrying a known token from a
    different session is the link.

Like the keyed decoy (deception.md), behavioral fingerprinting is only the router
that decides who is served a marked surface; the mark, not behavior, is the proof.
Nothing here runs on the attacker's machine — he reveals the link himself by
reusing what he learned.
"""
from __future__ import annotations

import hmac
import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .appmodel import AppModel

DEFAULT_DB = Path.home() / ".mirage" / "watermarks.db"
DEFAULT_RETENTION_DAYS = 90
_RETENTION_INTERVAL = 3600
_LOG = logging.getLogger(__name__)

# Recon-only surface we mark. Each is served inside a per-session dynamic
# response, never a cacheable static asset (see the CDN constraint in the doc).
RECON_SLOTS = ("api_endpoint", "api_param", "object_id", "error_token")

_TOKEN_HEX = 16
_TOKEN_PATTERN = re.compile(rf"[0-9a-f]{{{_TOKEN_HEX}}}")


@dataclass(frozen=True)
class Mark:
    slot: str        # which recon-only surface this mark lives in
    token: str       # the keyed opaque identifier we recognize later
    artifact: str    # the app-native shell the token is served inside
    session: str     # the recon session this mark was minted for


@dataclass(frozen=True)
class WatermarkSet:
    session: str
    marks: tuple[Mark, ...]

    def tokens(self) -> set[str]:
        return {mark.token for mark in self.marks}


@dataclass(frozen=True)
class Origin:
    session: str
    slot: str


@dataclass(frozen=True)
class Link:
    """A mark minted for one recon session, reused by another — knowledge carried
    across identities. The two sessions are the same actor."""
    token: str
    slot: str
    recon_session: str
    exploit_session: str


class Watermarker:
    def __init__(self, app: AppModel, secret: bytes, store: LinkageStore):
        self._app = app
        self._secret = secret
        self._store = store

    def surface_for(self, session: str, now: float | None = None) -> WatermarkSet:
        """Mint the recon-only marked surface for a session and record each mark.

        Deterministic per session: the same session served again sees the same
        surface — a real internal identifier does not appear and vanish.
        """
        now = time.time() if now is None else now
        marks = []
        for slot in RECON_SLOTS:
            token = _token(self._secret, session, slot)
            marks.append(Mark(slot, token, _artifact(self._app, slot, token), session))
            self._store.record(token, session, slot, now)
        return WatermarkSet(session, tuple(marks))

    def inspect(self, request: dict, session: str) -> Link | None:
        """A request carrying a mark minted for a DIFFERENT session is the link."""
        for token in tokens_in(request):
            origin = self._store.origin(token)
            if origin is not None and origin.session != session:
                return Link(token, origin.slot, origin.session, session)
        return None


class LinkageStore:
    """Persist (mark -> origin session). SQLite, like the rest of the store —
    one file, no server, true to the simple-install rule."""

    def __init__(self, path: Path | str = DEFAULT_DB):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS marks ("
            " token TEXT PRIMARY KEY,"
            " session TEXT NOT NULL,"
            " slot TEXT NOT NULL,"
            " served_at REAL NOT NULL)"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS marks_served_at_idx ON marks (served_at)"
        )
        self._db.commit()

    def prune(self, before: float) -> int:
        """Delete marks last served strictly before the supplied Unix timestamp."""
        with self._lock, self._db:
            cursor = self._db.execute(
                "DELETE FROM marks WHERE served_at < ?", (before,)
            )
            return cursor.rowcount

    def record(self, token: str, session: str, slot: str, now: float) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO marks (token, session, slot, served_at) VALUES (?, ?, ?, ?)",
                (token, session, slot, now),
            )
            self._db.commit()

    def origin(self, token: str) -> Origin | None:
        with self._lock:
            row = self._db.execute(
                "SELECT session, slot FROM marks WHERE token = ?", (token,)
            ).fetchone()
        return Origin(row[0], row[1]) if row else None

    def close(self) -> None:
        with self._lock:
            self._db.close()


def retention_days_from_env() -> int:
    """Read the edge's retention policy; zero preserves marks indefinitely."""
    raw = os.environ.get("MIRAGE_WATERMARK_TTL_DAYS", str(DEFAULT_RETENTION_DAYS))
    try:
        days = int(raw)
        if days < 0:
            raise ValueError
        # Reject values too large for a floating-point Unix timestamp cutoff.
        float(days * 86400)
    except (ValueError, OverflowError):
        raise ValueError(
            "MIRAGE_WATERMARK_TTL_DAYS must be a non-negative integer"
        ) from None
    return days


def _prune_expired(store: LinkageStore, days: int) -> None:
    try:
        store.prune(before=time.time() - days * 86400)
    except sqlite3.Error:
        # A transient database failure must not stop the edge or future cleanup.
        _LOG.exception("Watermark retention cleanup failed")


def _retention_loop(store: LinkageStore, days: int, stop: threading.Event) -> None:
    while not stop.wait(_RETENTION_INTERVAL):
        _prune_expired(store, days)


@contextmanager
def maintain_retention(store: LinkageStore, days: int):
    """Prune on entry and hourly thereafter, stopping the worker on exit."""
    if days == 0:
        yield
        return
    if days < 0:
        raise ValueError("retention days must be non-negative")

    _prune_expired(store, days)
    stop = threading.Event()
    worker = threading.Thread(target=_retention_loop, args=(store, days, stop),
                              name="watermark-retention", daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join()


def _token(secret: bytes, session: str, slot: str) -> str:
    return hmac.new(secret, f"watermark:{session}:{slot}".encode(), sha256).hexdigest()[:_TOKEN_HEX]


def _artifact(app: AppModel, slot: str, token: str) -> str:
    """Wrap the opaque token in a slot-appropriate, app-native shell. Only the
    token is recognized later; the shell is what makes it look like a real
    internal identifier woven into a per-session response."""
    if slot == "api_endpoint":
        return f"{_api_stem(app)}/{token}"
    if slot == "api_param":
        return f"{_ref_param(app)}={token}"
    if slot == "error_token":
        return f"error_id: {token}"
    return token  # object_id — an opaque id is native as-is


def _api_stem(app: AppModel) -> str:
    for segment, _ in app.vocabulary:
        if segment in ("api", "internal", "v1", "v2") and "." not in segment:
            return f"/{segment}"
    return "/api/internal" if "JSON API" in app.stack_hints else "/internal"


def _ref_param(app: AppModel) -> str:
    joiner = {"snake_case": "_", "kebab-case": "-"}.get(app.naming, "")
    return f"session{joiner}ref" if joiner else "sessionRef" if app.naming == "camelCase" else "ref"


def tokens_in(request: dict) -> set[str]:
    """Every token-shaped string anywhere the attacker might echo a mark back."""
    haystack = " ".join(
        str(request.get(field, ""))
        for field in ("path", "query", "host", "cookie", "authorization", "body")
    )
    return set(_TOKEN_PATTERN.findall(haystack.lower()))
