"""Which client addresses belong to one attacker.

A path closed "to the attacker" has to be closed to all of him: he rarely comes
from one address. MIRAGE links an address to an attacker on these grounds:

  his own session     the address a flagged session came from;
  the same behaviour  another flagged session whose fingerprint is within the bar
                      MIRAGE uses to call a returning actor the same one
                      (memory.RECOGNITION_THRESHOLD, on fixed scales — it errs
                      toward "someone new"). It is a behavioural link: it names
                      the tool and the way it is driven, so it can join two
                      people running the same tool the same way — which is why it
                      only ever joins sessions that are themselves flagged as
                      attacks. The fingerprints compared are of what each did
                      before MIRAGE touched it: a request the edge held or
                      refused has our timing and our status, not his.

And one ground that belongs to a closure rather than to a person (`going_after`):

  the same hole       an address whose flagged session asks for the very path the
                      closure is on. Whoever he is — the attacker on a new
                      address, his second machine, someone else who found the
                      same hole — a path closed "to the attacker" is closed to
                      him too. This is the link that does not depend on judging
                      two sessions alike, and so the one that keeps a closure on
                      an attacker who changes address and carries on.

Three guards, because closing a path to the wrong address is the failure that
matters here:

  one address per session   only a session that came from a single address lends
                            that address. A session segmented by behaviour alone
                            (no `watch --group-by ip`) can mix an attacker with a
                            visitor; it links nobody.
  no shared addresses       an address that also carries normal traffic worth
                            protecting (an office NAT, a shared proxy) is never
                            added — the rule the actuator uses before it slows.
  no decoy touches          an address that touched a decoy is not linked to the
                            actor the decoy was minted for: a bystander's browser
                            can be lured into fetching a URL, and actor labels are
                            positional. The evidence package records such a touch;
                            a closure does not act on it.

What this cannot do is name an address before it has done anything: a fresh
address gets its first few requests through, until its session is flagged and
linked. An attacker with many addresses therefore gets a few requests per
address. Closing the path for everyone is the reach that does not depend on
attribution.
"""
from __future__ import annotations

from collections.abc import Iterable

from .directives import HOLD_MARKS, normalize_client
from .fingerprint import Vector, distance, extract_features, rescale
from .incident import Incident
from .memory import RECOGNITION_THRESHOLD
from .paths import interpretations

# A benign request this close before an address's first hostile one is most
# likely the attacker himself arriving, not a neighbour (as in mirage.actuator).
LEAD_IN_SECONDS = 120.0
# A fingerprint of fewer requests than this says too little to call two sessions one attacker.
# (MIRAGE starts holding an attacker within a few requests, so what he did untouched is short.)
MIN_REQUESTS = 4


def attackers(incidents: list[Incident]) -> list[frozenset[str]]:
    """The flagged sessions in view, joined into attackers: each a set of the
    addresses attributed to one of them. Addresses that also carry normal
    traffic are left out."""
    hostile = [incident for incident in incidents if incident.detection.verdict.is_attacker]
    if not hostile:
        return []
    hostile = [incident for incident in hostile if _address(incident) is not None]
    own = [{_address(incident)} for incident in hostile]
    parent = list(range(len(hostile)))

    def find(node: int) -> int:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def join(one: int, other: int) -> None:
        parent[find(one)] = find(other)

    first_with: dict[str, int] = {}
    for index, addresses in enumerate(own):
        for address in addresses:
            if address in first_with:
                join(index, first_with[address])
            else:
                first_with[address] = index
    prints = [_fingerprint(incident) for incident in hostile]
    for one in range(len(hostile)):
        for other in range(one + 1, len(hostile)):
            if (prints[one] is not None and prints[other] is not None
                    and distance(prints[one], prints[other]) <= RECOGNITION_THRESHOLD):
                join(one, other)

    shared = _shared_addresses(incidents, hostile)
    groups: dict[int, set[str]] = {}
    for index, addresses in enumerate(own):
        groups.setdefault(find(index), set()).update(addresses - shared)
    return [frozenset(addresses) for addresses in groups.values() if addresses]


def addresses_of(known: Iterable[str], incidents: list[Incident]) -> tuple[str, ...]:
    """Every address of the attacker(s) these addresses belong to, as attributed
    now. The known ones are kept as given — someone decided on them."""
    found = {client for client in map(normalize_client, known) if client is not None}
    for group in attackers(incidents):
        if group & found:
            found |= group
    return tuple(sorted(found))


def nameable(sessions: Iterable[Incident], incidents: list[Incident]) -> tuple[str, ...]:
    """The addresses a closure may name for these flagged sessions: each one's
    single address, never one that also carries normal traffic. Empty when none
    of them can be named — then only closing for everyone is left, and that is
    the operator's call."""
    found = {address for incident in sessions if incident.detection.verdict.is_attacker
             and (address := _address(incident)) is not None}
    if not found:
        return ()
    hostile = [incident for incident in incidents if incident.detection.verdict.is_attacker]
    return tuple(sorted(found - _shared_addresses(incidents, hostile)))


def going_after(closure, incidents: list[Incident]) -> set[str]:
    """Addresses whose flagged session asked for the path this closure is on —
    under any spelling a router might accept. Addresses that also carry normal
    traffic are left out."""
    hostile = [incident for incident in incidents if incident.detection.verdict.is_attacker]
    found: set[str] = set()
    for incident in hostile:
        address = _address(incident)
        if address is not None and any(
                closure.covers(reading) for request in incident.detection.requests
                for reading in interpretations(request.path.split("?", 1)[0])):
            found.add(address)
    return found - _shared_addresses(incidents, hostile) if found else found


def follow(closures, incidents: list[Incident]) -> int:
    """Let each attacker's closure follow him: add the addresses now attributed
    to him, and any flagged address going after the same path, for the time the
    closure has left. Returns how many were added."""
    added = 0
    for closure in closures.active():
        if closure.addresses:
            wider = set(addresses_of(closure.addresses, incidents)) | going_after(closure, incidents)
            wider -= set(closure.addresses)
            if wider:
                added += len(closures.widen(closure, wider))
    return added


def _fingerprint(incident: Incident) -> Vector | None:
    """How this session behaved while nothing of ours was shaping it, on the fixed
    scales — or None when that is too little to go by."""
    untouched = [request for request in incident.detection.requests if not request.enforced]
    if len(untouched) < MIN_REQUESTS:
        return None
    return rescale(extract_features(untouched))


def _address(incident: Incident) -> str | None:
    """The one client address a session came from — None when it came from
    several, or from none we can read as an address."""
    sources = incident.detection.sources
    return normalize_client(sources[0]) if len(sources) == 1 else None


def _shared_addresses(incidents: list[Incident], hostile: list[Incident]) -> set[str]:
    first_hostile: dict[str, float] = {}
    for incident in hostile:
        for request in incident.detection.requests:
            address = normalize_client(request.src)
            if address is not None:
                first_hostile[address] = min(first_hostile.get(address, request.timestamp), request.timestamp)
    shared: set[str] = set()
    for incident in incidents:
        requests = incident.detection.requests
        if incident.detection.verdict.is_attacker or any(r.enforced in HOLD_MARKS for r in requests):
            continue
        for request in requests:
            address = normalize_client(request.src)
            if request.enforced or address not in first_hostile:
                continue
            began = first_hostile[address]
            if request.timestamp > began or request.timestamp < began - LEAD_IN_SECONDS:
                shared.add(address)
    return shared
