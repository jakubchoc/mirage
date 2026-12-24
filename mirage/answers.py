"""What the app answered — the part of a response MIRAGE keeps.

To tell that an attack got somewhere, MIRAGE has to look at what the app sent
back, not only at what was asked. The edge sees every response on its way out;
of each one it records three things in the request log, and nothing else:

  bytes   the size of the body the app sent;
  ms      how long the app took to answer;
  signs   names of tell-tale patterns found in the body — "sql_error",
          "stack_trace", ... (SIGNS below).

It never records the body, or any piece of it. A response can carry exactly the
data an attacker is after; a defender that copied it into its own log would be
the next thing worth breaking into. A sign is a name from a fixed list, so the
log cannot be made to carry content — not even by an app that echoes an
attacker's input back.

A sign is a hint, not a finding. An app that reflects input can be made to print
"Traceback (most recent call last)" on demand, so an attacker can forge one; and
honest pages mention SQL too. Whatever reads a sign has to weigh it with what was
asked, and treat it as attacker-influenced input.

The edge helps with the plainest forgery: when the text that makes a sign was in
the request itself (its target, headers or body, as sent or percent-decoded), the
sign is logged as an "echo" as well. That is a reason to doubt it, never a reason
to drop it — dropping it would let an attacker hide a real error by sending its
text along. It does not catch input the app decodes some other way (JSON escapes,
base64), so a sign without an echo is still not proof of where the text came from.

The log is input as well: `answer_of` validates what it reads, so a planted
line cannot introduce a sign that does not exist or a size that makes no sense.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes

# Only the start of a body is searched: an error page says what went wrong at
# the top, and the search must cost the same whatever the app decides to send.
SCAN_BYTES = 64 * 1024
MAX_SIZE = 1 << 40
MAX_MS = 3_600_000.0
# How much of each part of a request is compared with what the app sent back.
ASKED_BYTES = 16 * 1024
_DECODE_ROUNDS = 3

# name -> what it means, in the words the console uses. The order is the order shown.
SIGNS = {
    "sql_error": "database error text",
    "stack_trace": "stack trace",
    "debug_page": "framework debug page",
    "file_content": "system file contents",
    "secret_material": "key material",
    "command_output": "shell command output",
    "directory_listing": "directory listing",
    "path_disclosure": "server file paths",
}

# Flat alternations over a bounded prefix, bounded repeats only: the text being
# searched is partly the attacker's (apps echo input), so no pattern may be one
# he can make slow.
_PATTERNS = (
    ("sql_error", re.compile(
        rb"you have an error in your sql syntax|sqlstate\[|ora-\d{5}|pg::syntaxerror|psycopg2\.errors"
        rb"|sqlite3\.operationalerror|sqlite_error|unterminated quoted string|unclosed quotation mark"
        rb"|syntax error at or near|quoted string not properly terminated|mysql_fetch_|mysqli_sql_exception"
        rb"|microsoft ole db provider for sql server|odbc sql server driver|pdoexception|com\.mysql\.jdbc"
        rb"|org\.postgresql\.util\.psqlexception|sqlalchemy\.exc\.|near \"[^\"\n]{0,40}\": syntax error",
        re.IGNORECASE)),
    ("stack_trace", re.compile(
        rb"traceback \(most recent call last\)|exception in thread \"|goroutine \d{1,9} \[running\]"
        rb"|\bat [\w.$]{3,120}\([\w$]{1,60}\.(?:java|kt|scala):\d{1,7}\)"
        rb"|\bat [^\n()]{1,120} \([^\n()]{1,200}\.(?:js|mjs|ts):\d{1,7}:\d{1,7}\)"
        rb"|\bsystem\.[a-z]{3,40}exception\b|php (?:fatal error|parse error|warning|notice):"
        rb"|\bpanic: runtime error",
        re.IGNORECASE)),
    ("debug_page", re.compile(
        rb"werkzeug debugger|you're seeing this error because you have <code>debug = true</code>"
        rb"|whoops, looks like something went wrong|whoops! there was an error"
        rb"|<title>phpinfo\(\)</title>|rails\.root: |<h2>application trace</h2>|symfony exception",
        re.IGNORECASE)),
    ("file_content", re.compile(
        rb"root:[x*]:0:0:|daemon:[x*]:1:1:|\[boot loader\]|; for 16-bit app support", re.IGNORECASE)),
    ("secret_material", re.compile(
        rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b"
        rb"|aws_secret_access_key")),
    ("command_output", re.compile(
        rb"\buid=\d{1,10}\([\w.-]{1,32}\) gid=\d{1,10}\([\w.-]{1,32}\)"
        rb"|volume serial number is [0-9a-f]{4}-[0-9a-f]{4}", re.IGNORECASE)),
    ("directory_listing", re.compile(
        rb"<title>index of /|<h1>index of /|directory listing for /|\[to parent directory\]", re.IGNORECASE)),
    ("path_disclosure", re.compile(
        rb"/var/www/[\w./-]{2,200}|/home/[\w.-]{1,32}/[\w./-]{2,200}|/usr/(?:local/)?lib/python[\d.]{1,6}/"
        rb"|\b[a-z]:\\(?:inetpub|users|windows)\\[\w.\\ -]{2,200}|/app/node_modules/",
        re.IGNORECASE)),
)
# Bodies that are not text to read: searching them finds only accidents.
_OPAQUE_TYPES = ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/zip",
                 "application/gzip", "application/pdf", "application/wasm", "application/x-tar")


@dataclass(frozen=True)
class Answer:
    size: int                        # bytes of body the app sent
    ms: float                        # how long it took to answer
    signs: tuple[str, ...] = ()      # names from SIGNS, in that order
    echoed: tuple[str, ...] = ()     # those of them whose text the request itself carried

    def fields(self) -> dict:
        """What goes into the request log: two numbers and lists of names."""
        record = {"bytes": self.size, "ms": self.ms}
        if self.signs:
            record["signs"] = list(self.signs)
        if self.echoed:
            record["echo"] = list(self.echoed)
        return record


def said(target: str, headers: Iterable[str] = (), body: bytes = b"") -> tuple[bytes, ...]:
    """What a client sent, in the spellings an app is likely to hand back: each
    part as sent and percent-decoded. Bounded, so comparing costs the same
    whatever he sends."""
    parts = (target.encode("utf-8", "replace"), "\n".join(headers).encode("utf-8", "replace"), bytes(body))
    readings: list[bytes] = []
    for part in parts:
        current = part[:ASKED_BYTES]
        if not current:
            continue
        readings.append(current)
        for _ in range(_DECODE_ROUNDS):
            decoded = unquote_to_bytes(current.replace(b"+", b" "))
            if decoded == current:
                break
            readings.append(decoded)
            current = decoded
    return tuple(readings)


def observe(headers: Iterable[tuple[str, str]], body: bytes, seconds: float,
            asked: Iterable[bytes] = ()) -> Answer:
    """What to keep of one response the app sent. The body is read here and
    dropped: only its size and the names of what it showed leave this function.
    `asked` is what the client sent (see `said`): a sign whose text is in there
    too is marked as an echo."""
    content_type = content_encoding = ""
    for name, value in headers:
        lowered = name.lower()
        if lowered == "content-type":
            content_type = value.lower()
        elif lowered == "content-encoding":
            content_encoding = value.strip().lower()
    readable = (content_encoding in ("", "identity")
                and not any(content_type.startswith(opaque) for opaque in _OPAQUE_TYPES))
    signs = signs_in(body) if readable else ()
    echoed: tuple[str, ...] = ()
    if signs:
        asked = tuple(asked)
        echoed = tuple(name for name, pattern in _PATTERNS
                       if name in signs and any(pattern.search(reading) for reading in asked))
    return Answer(len(body), round(min(max(seconds, 0.0) * 1000.0, MAX_MS), 1), signs, echoed)


def signs_in(body: bytes) -> tuple[str, ...]:
    head = bytes(body[:SCAN_BYTES])
    return tuple(name for name, pattern in _PATTERNS if pattern.search(head))


def answer_of(record: dict) -> Answer | None:
    """The answer a log line carries, validated — or None when it carries none
    (a log that did not come from the edge, or a request the edge answered itself)."""
    size, ms = record.get("bytes"), record.get("ms")
    if type(size) is not int or not 0 <= size <= MAX_SIZE:
        return None
    if type(ms) not in (int, float) or not 0 <= ms <= MAX_MS:
        return None
    named = record.get("signs")
    found = {sign for sign in named if type(sign) is str} if type(named) is list else set()
    echo = record.get("echo")
    repeated = {sign for sign in echo if type(sign) is str} if type(echo) is list else set()
    signs = tuple(name for name in SIGNS if name in found)
    return Answer(size, float(ms), signs, tuple(name for name in signs if name in repeated))


def describe(signs: Iterable[str]) -> tuple[str, ...]:
    """The console's words for these signs, in the fixed order."""
    found = set(signs)
    return tuple(text for name, text in SIGNS.items() if name in found)
