"""Correlate flagged actors into campaigns — who is one operation.

The detector judges each actor alone, but a real attack is rarely one session: an
operator sweeps from several IPs, a botnet shares a playbook. This links flagged
actors whose behavioral fingerprints are close enough to be the same hand, so the
operator sees one campaign instead of a scatter of unrelated-looking rows.

It is the brain's "correlate" step, done the honest way — pure behavior, the same
standardized fingerprint distance the memory uses, single-linkage so a chain of
similar actors is one group. A lone actor is not a campaign; only groups of two
or more are reported. Linkage is a lead, not proof — different operators can run
the same tool — so the console presents it as a hint, never a verdict.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .fingerprint import distance, extract_features, standardize

if TYPE_CHECKING:
    from .incident import Incident

# Standardized-distance bar for linking two actors into one campaign. Looser than
# the same-actor recognition bar (distinct sessions of one operation vary more
# than repeat sightings of one actor), tight enough that unrelated actors — which
# sit well above ~2.3 apart — stay separate. Wants tuning on real coordinated
# traffic, like every threshold here.
CAMPAIGN_THRESHOLD = 1.5


@dataclass(frozen=True)
class Campaign:
    label: str
    actors: tuple[str, ...]

    @property
    def size(self) -> int:
        return len(self.actors)


@dataclass(frozen=True)
class CampaignContext:
    """One actor's view of its campaign — the label it shares and its peers. This
    is what the brain needs to reason about an operation rather than a lone actor."""
    label: str
    peers: tuple[str, ...]

    @property
    def size(self) -> int:
        return len(self.peers) + 1


def correlate(incidents: list[Incident], threshold: float = CAMPAIGN_THRESHOLD) -> list[Campaign]:
    attackers = [incident.detection for incident in incidents if incident.detection.verdict.is_attacker]
    if len(attackers) < 2:
        return []
    scaled = standardize([extract_features(detection.requests) for detection in attackers])
    campaigns = []
    for index, members in enumerate(_link(scaled, threshold)):
        if len(members) >= 2:
            campaigns.append(Campaign(_label(index), tuple(attackers[member].actor for member in members)))
    return campaigns


def labels_by_actor(campaigns: list[Campaign]) -> dict[str, str]:
    return {actor: campaign.label for campaign in campaigns for actor in campaign.actors}


def context_by_actor(incidents: list[Incident],
                     threshold: float = CAMPAIGN_THRESHOLD) -> dict[str, CampaignContext]:
    """Map each campaigned actor to its own view of the operation, for the brain.
    A lone actor is absent from the map — it has no campaign to reason about."""
    contexts: dict[str, CampaignContext] = {}
    for campaign in correlate(incidents, threshold):
        for actor in campaign.actors:
            peers = tuple(other for other in campaign.actors if other != actor)
            contexts[actor] = CampaignContext(campaign.label, peers)
    return contexts


def _link(vectors: list[dict], threshold: float) -> list[list[int]]:
    parent = list(range(len(vectors)))

    def find(node: int) -> int:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for i in range(len(vectors)):
        for j in range(i + 1, len(vectors)):
            if distance(vectors[i], vectors[j]) <= threshold:
                parent[find(i)] = find(j)

    groups: dict[int, list[int]] = {}
    for node in range(len(vectors)):
        groups.setdefault(find(node), []).append(node)
    return list(groups.values())


def _label(index: int) -> str:
    return chr(ord("A") + index) if index < 26 else str(index + 1)
