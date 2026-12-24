"""Did an attack get through? — reading the app's answers for a hole.

The detector says who is attacking. This module says where one of them got
somewhere: a request from a flagged session, and an answer that shows the app
acted on what it was sent. That pair is a hole the attacker has found, and it is
the moment to close the path to him (mirage.closures) rather than only slow him
down. Any request of a flagged session counts, whatever it carried — the first
probe that pays off is a lone quote, which no payload pattern would call an attack.

What counts as the app acting on it (mirage.answers supplies the signs):

  database error text                  the input reached a query           SQL injection
  system file contents, key material   the input chose the file            file read
  shell command output                 the input reached a shell           command injection

Those are CONFIRMED when a flagged session's request got one, the text was not
in the request itself, and no visitor's request to the same path gets it too.
Whose request it was goes by address, not by session: the segmenter cuts one
client's traffic into stretches and some of an attacker's look calm. So every
request from an address a flagged session came from is read as his, and a
visitor is a calm session from an address no flagged session came from — an
attacker's quiet stretches can neither hide a probe nor vouch for the page.
(Behind a shared address a colleague's request is read as his too. That costs
little: a shared address is never named, so the finding can only become a
question for the operator.)
Everything weaker is only SUSPECTED:

  - one of the signs above, but the request carried the text, or visitors get it too;
  - a stack trace or a debug page (the request broke the code — not proof it was used);
  - an attack payload answered with several times more than the path ever sends a visitor.

Nothing here is dropped for being doubtful — a doubt lowers a finding to
suspected, it never hides it. Otherwise an attacker who has read this file could
make a real hole invisible by planting the doubt himself.

What follows from a finding is decided in one place, `HoleWatch`, and it is
deliberately narrow, because a sign is something an attacker can provoke:

  confirmed, fresh, and his address can be named   ask to close the path TO HIM —
                                                   closed at once in the autonomous
                                                   mode, a proposal otherwise;
  anything else                                    a proposal, in every mode.

So the worst a forged sign can do without a human is close a path to the client
that forged it. Closing a path for everyone always waits for the operator here.

What it cannot see: a hole that answers quietly (blind injection, a login
bypass), a response it could not read (compressed, binary, past the first 64 kB),
and anything on a path the edge is not in front of. A session that is not flagged
is never read as a finding, whatever the app answered it: this module does not
decide who is an attacker, only what an attacker got.
"""
from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from urllib.parse import parse_qsl, unquote_plus

from .answers import SIGNS, Answer
from .attribution import addresses_of, nameable
from .closures import DEFAULT_MINUTES, Closures, Outcome, State
from .detector import payload_classes
from .directives import HOLD_MARKS
from .fingerprint import Request
from .incident import Incident
from .paths import canonical
from .skeptic import Case, Review, Skeptic, Tally

# sign -> the weakness it shows when a request carrying an attack gets it
# (named as the detector names payload classes, so the fix and the CWE follow).
_PROOF = {
    "sql_error": "SQLi",
    "file_content": "path-traversal",
    "secret_material": "path-traversal",
    "command_output": "command-injection",
}
# The request broke the code that handled it. Worth a look, proof of nothing.
_BREAKAGE = ("stack_trace", "debug_page")
LARGER = "larger"

_KINDS = {
    "SQLi": "SQL injection",
    "path-traversal": "file read",
    "command-injection": "command injection",
    "XSS": "cross-site scripting",
    "SSTI": "template injection",
    "NoSQL": "NoSQL injection",
    "log4shell": "Log4Shell",
}

# An answer counts as "far more than the path sends" at this many times the
# largest answer a visitor got there, and at least this many bytes more — and
# only once enough visitors' answers are in view to know what the path sends.
LARGER_TIMES = 4
LARGER_BYTES = 512
USUAL_ANSWERS = 3

# Input a visitor does not send: quoting, shell and markup characters, traversal,
# SQL comments. A request without any of it "looks like any visitor's".
_SPECIAL = re.compile(r"""['"`<>;|$(){}\\\x00-\x1f]|\.\.[/\\]|--|/\*""")
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,32}")
_ROUTE = re.compile(r"/[A-Za-z0-9_./-]{0,79}")
_WHOLE_INPUT_IN_PATH = ("", "GET", "HEAD")

BY = "MIRAGE, from the app's answers"
FRESH_SECONDS = 600.0      # a finding older than this is reported, not acted on
MAX_WAITING = 8            # proposals of ours left undecided at once


@dataclass(frozen=True)
class Hole:
    path: str                      # the path, as a closure would name it
    kind: str                      # a detector payload class ("SQLi", ...); "" when none can be named
    confirmed: bool
    tells: tuple[str, ...]         # what the answers showed: sign names, and LARGER
    doubts: tuple[str, ...]        # why it is only suspected; empty when confirmed
    requests: int                  # the attacker's requests whose answer showed it
    first_seen: float
    last_seen: float
    actors: tuple[str, ...]        # the flagged sessions that found it
    addresses: tuple[str, ...]     # the attacker's addresses a closure may name; may be empty
    case: Case | None = None       # the same finding as numbers, for the second look (mirage.skeptic)

    @property
    def reason(self) -> str:
        """One line for the operator: what was found and on what grounds."""
        name = _KINDS.get(self.kind, self.kind) or "weakness"
        count = f"{self.requests} of the attacker's requests"
        shown = ", ".join(SIGNS[tell] for tell in self.tells if tell in SIGNS)
        if self.confirmed:
            return f"{name[0].upper()}{name[1:]}: the app answered {count} with {shown}"
        if shown:
            grounds = f"the app answered {count} with {shown}"
        else:
            grounds = f"the app answered {count} with far more than this path sends a visitor"
        return f"Suspected {name}: {grounds} ({'; '.join(self.doubts)})"


@dataclass(frozen=True)
class _Shot:
    incident: Incident
    request: Request
    answer: Answer
    classes: frozenset[str]


def find(incidents: list[Incident]) -> list[Hole]:
    """The holes the attackers in view have found, confirmed ones first, most
    recent first. Pure: it reads the incidents and decides nothing."""
    shots: dict[str, list[_Shot]] = {}
    usual: dict[str, list[Request]] = {}
    flagged_from: dict[str, list[Incident]] = {}       # address -> the flagged sessions seen from it
    for incident in incidents:
        if incident.detection.verdict.is_attacker:
            for source in incident.detection.sources:
                flagged_from.setdefault(source, []).append(incident)
    for incident in incidents:
        sources = incident.detection.sources
        held = any(request.enforced in HOLD_MARKS for request in incident.detection.requests)
        # His: a flagged session, or a calm stretch from an address a flagged session came from.
        flagged = incident.detection.verdict.is_attacker or (
            bool(sources) and all(source in flagged_from for source in sources))
        for request in incident.detection.requests:
            # No answer: the edge answered this one itself (refused, closed), or the
            # log did not come from the edge. A request it only held still reached the app.
            if request.answer is None:
                continue
            path = _route(request.path)
            if path is None:
                continue
            if flagged:
                shots.setdefault(path, []).append(
                    _Shot(incident, request, request.answer, frozenset(payload_classes([request]))))
            elif not held and request.src not in flagged_from:
                usual.setdefault(path, []).append(request)
    holes = [hole for path, fired in shots.items()
             if (hole := _judge(path, fired, usual.get(path, []), incidents, flagged_from)) is not None]
    holes.sort(key=lambda hole: (not hole.confirmed, -hole.last_seen, hole.path))
    return holes


def _route(path: str) -> str | None:
    """The path a request was for, in the one spelling a closure uses."""
    try:
        return canonical(path.split("?", 1)[0].split("#", 1)[0]).split("?", 1)[0] or "/"
    except ValueError:
        return None


def _judge(path: str, fired: list[_Shot], usual: list[Request],
           incidents: list[Incident], flagged_from: dict[str, list[Incident]]) -> Hole | None:
    seen_by_visitors = {sign for request in usual for sign in request.answer.signs}
    sizes = [request.answer.size for request in usual if 200 <= request.status < 300]
    ceiling = max(sizes) if len(sizes) >= USUAL_ANSWERS else None

    clean: list[_Shot] = []        # a proof sign nothing casts doubt on
    doubted: list[_Shot] = []      # a proof sign, but echoed or seen by visitors too
    broke: list[_Shot] = []        # only a failure
    larger: list[_Shot] = []       # only far more than the path sends
    echoed = shared = False
    for shot in fired:
        signs = set(shot.answer.signs)
        proof = signs & _PROOF.keys()
        if proof:
            sound = proof - set(shot.answer.echoed) - seen_by_visitors
            if sound:
                clean.append(shot)
            else:
                doubted.append(shot)
                echoed = echoed or bool(proof & set(shot.answer.echoed))
                shared = shared or bool(proof & seen_by_visitors)
        elif signs & set(_BREAKAGE) - set(shot.answer.echoed) - seen_by_visitors:
            broke.append(shot)
        elif (shot.classes and ceiling is not None and 200 <= shot.request.status < 300
              and shot.answer.size >= ceiling * LARGER_TIMES and shot.answer.size >= ceiling + LARGER_BYTES):
            larger.append(shot)

    confirmed = bool(clean)
    telling = clean if confirmed else (doubted or broke or larger)
    if not telling:
        return None
    doubts: list[str] = []
    if not confirmed:
        if doubted:
            if echoed:
                doubts.append("the requests carried that text, so the app may only be repeating it")
            if shared:
                doubts.append("visitors to this path get it too, so the page may just be broken")
        elif broke:
            doubts.append("a failure alone does not show the input was used")
        else:
            doubts.append(f"size alone proves nothing; visitors get at most {ceiling} bytes here")

    found = {sign for shot in telling for sign in shot.answer.signs}
    if confirmed or doubted:
        tells = tuple(sign for sign in SIGNS if sign in found and sign in _PROOF)
        kind = _kind_for(tells, telling)
    elif broke:
        tells = tuple(sign for sign in SIGNS if sign in found and sign in _BREAKAGE)
        kind = _commonest(telling)
    else:
        tells = (LARGER,)
        kind = _commonest(telling)
    sessions = list({id(shot.incident): shot.incident for shot in telling}.values())
    # Who to name: the flagged sessions that found it, and for a calm stretch the
    # flagged sessions from the same address.
    behind = {id(found): found for incident in sessions
              for found in ([incident] if incident.detection.verdict.is_attacker else
                            [flagged for source in incident.detection.sources
                             for flagged in flagged_from.get(source, [])])}
    named = nameable(behind.values(), incidents)
    rests_on = set(tells) & SIGNS.keys()
    sorts: dict[str, list[tuple[int, Answer]]] = {"probing": [], "ordinary": [], "unseen": []}
    for shot in fired:
        sorts[_input(shot)].append((shot.request.status, shot.answer))
    case = Case(
        path, kind, confirmed, tells, tuple(sign for sign in SIGNS if sign in found),
        _tally(sorts["probing"], rests_on), _tally(sorts["ordinary"], rests_on), _tally(sorts["unseen"], rests_on),
        _tally([(request.status, request.answer) for request in usual], rests_on),
        path if usual and _ROUTE.fullmatch(path) else "", _parameters(telling, usual))
    return Hole(
        path, kind, confirmed, tells, tuple(doubts), len(telling),
        min(shot.request.timestamp for shot in telling), max(shot.request.timestamp for shot in telling),
        tuple(sorted({incident.detection.actor for incident in sessions})),
        addresses_of(named, incidents) if named else (), case)


def _decoded(text: str) -> str:
    current = text
    for _ in range(3):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def _input(shot: _Shot) -> str:
    """Did this request carry special input, look like any visitor's, or keep
    its input where the log cannot see it (a body)?"""
    if shot.classes or _SPECIAL.search(_decoded(shot.request.path)):
        return "probing"
    return "ordinary" if shot.request.method in _WHOLE_INPUT_IN_PATH else "unseen"


def _tally(pairs: list[tuple[int, Answer]], rests_on: set[str]) -> Tally:
    if not pairs:
        return Tally()
    counts: dict[int, int] = {}
    for status, _ in pairs:
        counts[status] = counts.get(status, 0) + 1
    return Tally(len(pairs), sum(1 for _, answer in pairs if rests_on & set(answer.signs)),
                 sum(1 for _, answer in pairs if rests_on & set(answer.echoed)),
                 tuple(sorted(counts.items(), key=lambda item: (-item[1], item[0]))),
                 min(answer.size for _, answer in pairs), max(answer.size for _, answer in pairs))


def _given(path: str) -> dict[str, str]:
    return {name: _decoded(value) for name, value in parse_qsl(path.partition("?")[2], keep_blank_values=True)}


def _parameters(telling: list[_Shot], usual: list[Request]) -> tuple[str, ...]:
    """The parameters he filled with special input — named only when visitors'
    own requests use them here too, so the name cannot be text he invented."""
    known = {name for request in usual for name in _given(request.path)}
    filled: set[str] = set()
    for shot in telling:
        given = _given(shot.request.path)
        special = {name for name, value in given.items() if _SPECIAL.search(value)}
        filled |= special or (set(given) if shot.classes else set())
    return tuple(sorted(name for name in filled if name in known and _NAME.fullmatch(name)))[:6]


def _kind_for(tells: tuple[str, ...], telling: list[_Shot]) -> str:
    kind = _PROOF[tells[0]]
    # File contents fetched by a request that carried a shell command: the shell did it.
    if kind == "path-traversal" and any("command-injection" in shot.classes for shot in telling):
        return "command-injection"
    return kind


def _commonest(telling: list[_Shot]) -> str:
    counts: dict[str, int] = {}
    for shot in telling:
        for name in shot.classes:
            counts[name] = counts.get(name, 0) + 1
    return min(counts, key=lambda name: (-counts[name], name)) if counts else ""


def _reason(hole: Hole, review: Review) -> str:
    """The finding in one line, with how the second look went once it is in."""
    if not hole.confirmed or review.pending:
        return hole.reason
    who = "second look" if review.model else "the rule's second look (no model answered)"
    return f"{hole.reason} — {who} {'agrees' if review.upheld else 'doubts it'}"


class HoleWatch:
    """Turns findings into requests to close a path — the only thing in MIRAGE
    that asks on its own. It goes through `Closures.request`, so the operating
    mode, the operator's earlier word and the announcements all apply to it as
    to any other asker; on top of that it holds itself to the rule at the top of
    this module. Call `poll` from one background loop."""

    def __init__(self, closures: Closures, tell: Callable[..., None] | None = None, *,
                 minutes: float = DEFAULT_MINUTES, clock: Callable[[], float] = time.time,
                 skeptic: Skeptic | None = None):
        self._closures = closures
        self._tell = tell
        self._minutes = minutes
        self._clock = clock
        self._skeptic = skeptic or Skeptic()       # with no model: the rule's second look alone
        self._asked: dict[str, tuple[Hole, bool]] = {}
        self._said: set[str] = set()
        self._closed: set[str] = set()             # paths this watch closed by itself
        self._late: set[str] = set()               # ... whose late doubt the operator was told of
        self._seen: dict[str, tuple[Hole, Review]] = {}
        self._lock = threading.Lock()

    def pending(self) -> bool:
        """Is a second look still out? Then it is worth looking again soon."""
        with self._lock:
            return any(review.pending for _, review in self._seen.values())

    def reviews(self) -> dict[str, Review]:
        """The second look at each finding in view, by path — for the console."""
        with self._lock:
            return {path: review for path, (_, review) in self._seen.items()}

    def poll(self, incidents: list[Incident]) -> list[tuple[Hole, Outcome]]:
        """Ask about every finding that has something new to it. Returns what was
        asked this time and how it was answered."""
        holes = find(incidents)
        for path in self._asked.keys() - {hole.path for hole in holes}:
            del self._asked[path]              # out of view; if he comes back it is news again
            self._closed.discard(path)
            self._late.discard(path)
        seen: dict[str, tuple[Hole, Review]] = {}
        try:
            return self._ask_about(holes, seen)
        finally:
            with self._lock:
                self._seen = seen

    def _ask_about(self, holes: list[Hole], seen: dict[str, tuple[Hole, Review]]) -> list[tuple[Hole, Outcome]]:
        if not holes:
            return []
        active = self._closures.active()
        waiting = {proposal.path for proposal in self._closures.proposals()
                   if proposal.state is State.PROPOSED and proposal.by == BY}
        asked: list[tuple[Hole, Outcome]] = []
        for hole in holes:
            before = self._asked.get(hole.path)
            if before is not None and before[0].addresses and not hole.addresses:
                # He was named when this was first asked about; that naming stands even
                # if his address has since begun to look shared.
                hole = replace(hole, addresses=before[0].addresses)
            review = self._skeptic.look(hole.case)
            seen[hole.path] = (hole, review)
            self._late_doubt(hole, review, active)
            acts = (hole.confirmed and bool(hole.addresses)
                    and self._clock() - hole.last_seen <= FRESH_SECONDS)
            if acts and review.pending and self._closures.agent_may_act:
                continue                       # about to act by itself: the second look comes first
            # Certain only when the second look upholds it; a doubt makes it a question.
            certain = acts and review.upheld and not review.pending
            if not self._news(hole, certain):
                continue
            if any(closure.covers(hole.path) and (not closure.addresses
                                                  or set(closure.addresses) & set(hole.addresses))
                   for closure in active):
                self._asked[hole.path] = (hole, certain)   # already closed, to everyone or to him
                continue
            closes = certain and self._closures.agent_may_act
            if not closes and hole.path not in waiting and len(waiting) >= MAX_WAITING:
                continue                       # the operator has enough to decide; ask again later
            try:
                answer = self._closures.request(hole.path, reason=_reason(hole, review), by=BY,
                                                minutes=self._minutes, addresses=hole.addresses,
                                                certain=certain)
            except ValueError as error:        # the root, or a path no closure can name
                self._cannot_close(hole, error)
                self._asked[hole.path] = (hole, certain)
                continue
            self._asked[hole.path] = (hole, certain)
            if answer.outcome is Outcome.CLOSED:
                self._closed.add(hole.path)
            if answer.outcome is Outcome.PROPOSED:
                waiting.add(hole.path)
            asked.append((hole, answer.outcome))
        return asked

    def _late_doubt(self, hole: Hole, review: Review, active) -> None:
        """The model answered after the path was closed on the rule's check, and
        it doubts the finding. The closure stands — it is bounded, it reaches only
        him, and a model that is wrong must not reopen a real hole — but the
        operator is told at once, and the button that undoes it is his."""
        if (hole.path not in self._closed or hole.path in self._late or review.pending
                or not review.model or review.model_holds is not False):
            return
        if not any(closure.covers(hole.path) and closure.addresses for closure in active):
            return
        self._late.add(hole.path)
        if self._tell is not None:
            self._tell(f"SECOND LOOK DOUBTS {hole.path}: the model ({review.model}) answered after the path was "
                       f"closed to the attacker, and doubts the finding — {review.model_says} The path stays "
                       f"closed until it expires; reopen it in the console if you agree.",
                       "hole_doubted_late", path=hole.path, model=review.model)

    def _news(self, hole: Hole, certain: bool) -> bool:
        if hole.path not in self._asked:
            return True
        before, was_certain = self._asked[hole.path]
        return (hole.last_seen > before.last_seen
                or (hole.confirmed and not before.confirmed)
                or (certain and not was_certain)        # the second look came in, and it holds
                or bool(set(hole.addresses) - set(before.addresses)))

    def _cannot_close(self, hole: Hole, error: ValueError) -> None:
        if self._tell is None or hole.path in self._said:
            return
        self._said.add(hole.path)
        self._tell(f"HOLE FOUND at {hole.path} — {hole.reason}. MIRAGE cannot close this path at the "
                   f"edge ({error}); it has to be fixed in the app.", "hole_unclosable", path=hole.path,
                   confirmed=hole.confirmed, addresses=list(hole.addresses))
