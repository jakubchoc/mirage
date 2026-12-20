"""Attacker detector — the first real brick of MIRAGE's detection layer.

It consumes one actor session (a list of requests) and returns an explained
verdict: whether the actor behaves like an automated attacker, how strongly, in
which mode (reconnaissance vs injection), and the human-readable evidence behind
the call. The "and here is why" is the point — a defender explains, a block list
does not.

It judges behavior only: paths, status codes, request payloads, timing. It never
reads claimed identity (User-Agent, IP), so the verdict survives a client that
rotates its User-Agent or hides behind a VPN/Tor — exactly what ARTEX did.

This is a deterministic v0. It is deliberately strong on enumeration/recon (the
mode ARTEX mostly used) and matches injection payloads by class — SQLi, XSS,
path-traversal, (conservatively) command-injection, plus Log4Shell/JNDI, SSTI
and NoSQL — after normalising the path (decoded twice to defeat double-encoding,
with a query-string '+' read as the space it stands for) so the browser-default
evasion 1'+OR+1=1 and double-encoded payloads gain nothing. A subtle, low-volume
attack of a single unusual shape can still slip the behavioural score; see
RESULTS.md for the honest edge.
"""
from __future__ import annotations

import re
import statistics
from dataclasses import dataclass
from urllib.parse import unquote, unquote_plus

from .fingerprint import SENSITIVE_PATH, Request

ATTACKER_THRESHOLD = 0.5

# Injection payloads, split by class so the evidence can name what it found. A
# path is URL-decoded twice before matching (see _payload_classes), so an attacker
# who encodes — or double-encodes — the payload gains nothing. A bare quote is NOT
# a marker: a name like "O'Brien" is not an attack, so a quote counts only when it
# breaks out into SQL syntax. The command-injection patterns stay deliberately
# conservative (distinctive shell binaries and metacharacters only), because a URL
# is full of innocent ';', '&' and '|' — precision over recall for that class.
_SQLI = re.compile(
    r"""
      ['"] \s* (\bor\b | \band\b | \bunion\b | \bselect\b | -- | \# | ; | = | \))  # quoted break-out
    | \bunion\b \s+ (\ball\b \s+)? \bselect\b    # UNION [ALL] SELECT
    | \bselect\b .+ \bfrom\b                      # SELECT ... FROM
    | \bor\b \s+ \d+ \s* = \s* \d+                # OR 1=1
    | \bdrop\b \s+ \btable\b                      # DROP TABLE
    | \b(sleep|benchmark|pg_sleep) \s* \(         # time-based blind
    | \bwaitfor\b \s+ \bdelay\b                   # time-based blind (MSSQL)
    | \binformation_schema\b | \bxp_cmdshell\b    # schema probing / MSSQL RCE
    """,
    re.IGNORECASE | re.VERBOSE,
)
_XSS = re.compile(
    r"""
      < \s* /? \s* (script|img|svg|iframe|body|object|embed|video|audio|details|marquee|form|input|style|link|meta|base|math)
    | \b on[a-z]{3,} \s* =              # event handler: onerror= onload= onmouseover=
    | javascript \s* :                  # javascript: URI
    | \b data \s* : \s* text/html       # data: URI payload
    """,
    re.IGNORECASE | re.VERBOSE,
)
_TRAVERSAL = re.compile(
    r"""
      \.\. [\\/]                        # ../ or ..\
    | /etc/ (passwd|shadow)             # unix secrets
    | \b (boot|win) \. ini \b           # windows secrets
    | /proc/self/ | \\windows\\         # process / windows paths
    """,
    re.IGNORECASE | re.VERBOSE,
)
_CMDI = re.compile(
    r"""
      [;|&`] \s* (wget|curl|netcat|bash|ping|nslookup|powershell|whoami|uname|/bin/)\b  # metachar + distinctive binary
    | \$ \(                             # $(...) command substitution
    | ` [^`]+ `                         # `command`
    | \|\|                              # || command chaining
    | \b netcat?\b .+ \b-e\b            # nc -e / netcat -e
    """,
    re.IGNORECASE | re.VERBOSE,
)
# Log4Shell and its obfuscations: the literal ${jndi:...} lookup, and the nested
# ${lower:j}... lookups used to smuggle it past a naive ${jndi filter. Distinctive
# enough that a query string essentially never carries one by accident.
_LOG4SHELL = re.compile(
    r"""
      \$\{ \s* jndi \s* :                                              # ${jndi:ldap://...}
    | \$\{ \s* (lower|upper|env|sys|java|date|main|ctx|base64) \s* :   # ${lower:j}... nested-lookup obfuscation
    """,
    re.IGNORECASE | re.VERBOSE,
)
# Server-side template injection: the classic arithmetic probe ({{7*7}}, ${7*7},
# #{7*7}, <%= 7*7 %>) an attacker fires to see the engine evaluate it, and the
# Jinja/Twig object-access probes. The arithmetic needs two numbers around an
# operator, so an ordinary {{ placeholder }} does not fire.
_SSTI = re.compile(
    r"""
      \{\{ \s* \d+ \s* [-+*/%] \s* \d+                                 # {{7*7}} arithmetic probe
    | \$\{ \s* \d+ \s* [-+*/%] \s* \d+                                 # ${7*7}
    | \#\{ \s* \d+ \s* [-+*/%] \s* \d+                                 # #{7*7} (Ruby / Freemarker)
    | <% .*? = .*? %>                                                  # <%= 7*7 %> (ERB / JSP)
    | \{\{ .*? (config|self|request|cycler|joiner|lipsum|__class__|__globals__)  # Jinja/Twig object probe
    """,
    re.IGNORECASE | re.VERBOSE,
)
# NoSQL (Mongo-style) injection: operator smuggling via parameter pollution
# (user[$ne]=), as a quoted JSON operator ("$ne":), or the $where sink.
_NOSQL = re.compile(
    r"""
      \[ \s* \$ (ne|gt|lt|gte|lte|eq|regex|where|exists|in|nin|or|and) \s* \]  # user[$ne]= parameter pollution
    | ["'] \$ (ne|gt|lt|gte|lte|regex|where|exists|in|nin|or|and) ["']         # {"$ne": ...} JSON operator
    | \$where \b                                                              # $where:'...'
    """,
    re.IGNORECASE | re.VERBOSE,
)
_PAYLOAD_CLASSES = (("SQLi", _SQLI), ("XSS", _XSS),
                    ("path-traversal", _TRAVERSAL), ("command-injection", _CMDI),
                    ("log4shell", _LOG4SHELL), ("SSTI", _SSTI), ("NoSQL", _NOSQL))


def _decode(path: str) -> str:
    """Normalise a path for payload matching. Decode twice to defeat double-
    encoding (%2527 -> %27 -> '), and read a query-string '+' as the space it
    encodes, so the browser-default evasion 1'+OR+1=1 reads as 1' OR 1=1. A
    literal plus arrives percent-encoded (%2B) and survives; a '+' in the path
    itself (c++-tips) is left alone."""
    head, separator, query = path.partition("?")
    head = unquote(unquote(head))
    if not separator:
        return head
    return f"{head}?{unquote_plus(unquote_plus(query))}"


def _payload_classes(path: str) -> set[str]:
    decoded = _decode(path)
    return {name for name, pattern in _PAYLOAD_CLASSES if pattern.search(decoded)}


def payload_classes(requests: list[Request]) -> set[str]:
    """Every injection class observed across a session — the public view of the
    per-request matcher, for callers that annotate or report a verdict (e.g. the
    evidence package, which maps the classes to standard CWE/ATT&CK references)."""
    found: set[str] = set()
    for request in requests:
        found |= _payload_classes(request.path)
    return found


@dataclass(frozen=True)
class Signal:
    name: str
    strength: float      # 0..1
    evidence: str


@dataclass(frozen=True)
class Verdict:
    is_attacker: bool
    score: float
    mode: str            # "recon", "injection", or "none"
    signals: tuple[Signal, ...]

    @property
    def evidence(self) -> list[str]:
        return [signal.evidence for signal in self.signals if signal.strength > 0.0]


# A verdict strong enough to act on — slow or route to a decoy — without first
# finding an innocent account for it: an attack payload a normal client never
# sends, or automated-hostile behaviour too strong to wave away. Below this, a
# flag is a possible false positive and is held at WARN for a human to review
# (the false-positive gate — see response.py and verifier.py).
CONFIDENT_SCORE = 0.70


def verdict_confidently_hostile(verdict: Verdict) -> bool:
    """Deterministic, verdict-only — safe in the response path (no LLM, no I/O)."""
    return verdict.mode == "injection" or has_attack_payload(verdict) or verdict.score >= CONFIDENT_SCORE


def has_attack_payload(verdict: Verdict) -> bool:
    """A real injection payload was observed — judged on signal strength, not on
    the evidence text, so it stays true to what was actually matched."""
    return any(signal.name == "injection_payloads" and signal.strength > 0.0
               for signal in verdict.signals)


def classify(requests: list[Request]) -> Verdict:
    recon, injection = _recon_signals(requests), _injection_signals(requests)
    recon_score = _combine(recon, {"path_guessing": 0.4, "sensitive_probing": 0.2,
                                    "automation_pace": 0.2, "volume": 0.2})
    injection_score = _combine(injection, {"injection_payloads": 0.7, "automation_pace": 0.3})

    if injection_score >= recon_score:
        mode, score, signals = "injection", injection_score, injection
    else:
        mode, score, signals = "recon", recon_score, recon
    is_attacker = score >= ATTACKER_THRESHOLD
    return Verdict(is_attacker, score, mode if is_attacker else "none", signals)


def _recon_signals(requests: list[Request]) -> tuple[Signal, ...]:
    paths = [request.path.split("?", 1)[0] for request in requests]
    not_found = _fraction(request.status == 404 for request in requests)
    sensitive = _fraction(SENSITIVE_PATH.search(path) for path in paths)
    pace = _automation_pace(requests)
    volume = _ramp(len(requests), 10, 40)
    return (
        Signal("path_guessing", not_found,
               f"{not_found:.0%} of requests hit missing paths (404) — blind path guessing"),
        Signal("sensitive_probing", sensitive,
               f"{sensitive:.0%} of requests targeted sensitive paths (admin/api/config/.git/…)"),
        Signal("automation_pace", pace,
               f"median {_median_gap(requests) * 1000:.0f} ms between requests — machine pace, not human"),
        Signal("volume", volume,
               f"{len(requests)} requests over {len(set(paths))} distinct paths — enumeration, not browsing"),
    )


def _injection_signals(requests: list[Request]) -> tuple[Signal, ...]:
    hits = [_payload_classes(request.path) for request in requests]
    payloads = _fraction(bool(classes) for classes in hits)
    found = sorted(set().union(*hits)) if hits else []
    detail = ", ".join(found) if found else "none"
    pace = _automation_pace(requests)
    return (
        Signal("injection_payloads", payloads,
               f"{payloads:.0%} of requests carried injection payloads ({detail})"),
        Signal("automation_pace", pace,
               f"median {_median_gap(requests) * 1000:.0f} ms between requests — machine pace, not human"),
    )


def _combine(signals: tuple[Signal, ...], weights: dict[str, float]) -> float:
    return sum(weights.get(signal.name, 0.0) * signal.strength for signal in signals)


def _automation_pace(requests: list[Request]) -> float:
    return _ramp(1.0 - _median_gap(requests), 0.0, 0.95)


def _median_gap(requests: list[Request]) -> float:
    moments = sorted(request.timestamp for request in requests)
    gaps = [later - earlier for earlier, later in zip(moments, moments[1:])]
    return statistics.median(gaps) if gaps else 1.0


def _fraction(flags) -> float:
    flags = [bool(flag) for flag in flags]
    return sum(flags) / len(flags) if flags else 0.0


def _ramp(value: float, low: float, high: float) -> float:
    if value <= low:
        return 0.0
    if value >= high:
        return 1.0
    return (value - low) / (high - low)
