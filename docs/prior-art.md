# Prior art — where MIRAGE sits, honestly

MIRAGE is not the first system to fingerprint attacker behaviour, plant decoys,
or try to tell an automated agent from a human. Each of its pillars has mature,
often commercial, prior art — some of it a decade old and operating at a scale
MIRAGE will never see. This page says plainly what already exists, what MIRAGE
borrows, where it genuinely differs, and what it does **not** claim to be. If you
need a production-grade product today, several of the systems below are it;
MIRAGE is a small, self-hosted, open-source take with a narrower shape.

The vendor material cited here is marketing, and some sources are dated
(2014–2019); treat ownership, pricing, and current capability as things to verify
rather than facts settled by this page.

## Honeytokens and canary tokens — pillar 2 (decoys)

The closest relative to MIRAGE's decoy is the **honeytoken**: a planted artifact
whose only purpose is to raise an alert when someone touches it. **Thinkst**
popularised this with the free [canarytokens.org](https://canarytokens.org/guide/getting-started)
and its commercial [Canary](https://canary.tools) appliance. Each token carries a
unique callback (DNS, HTTP, or credential use) that fires on access; token types
include fake Office documents, URLs dropped in READMEs and wikis, and AWS
credentials that alert when used. The free tier is hosted by Thinkst; the Canary
product is listed around $7,500/year for five appliances.

One documented caveat matters for MIRAGE: Thinkst-hosted tokens have **known,
catalogue-able fingerprints**, so high-stakes deployments are advised to
self-host ([Dark Reading](https://darkreading.com/emerging-tech/credential-canaries-create-minefield-for-attackers)).

**What MIRAGE borrows:** the core "alert-on-access, zero-false-positive" idea —
nobody legitimate touches a decoy, so a touch is signal (`tripwire.py`).

**Where it differs:** MIRAGE's decoy is minted **per flagged actor**, keyed by a
**per-install secret**, and shaped to be **app-native** (it learns the real app's
routes and naming in `appmodel.py`). There is no fixed, catalogue-able token; the
decoy is different every time and blends into *this* server. And it is delivered
only to a session the behavioural fingerprint already flagged hostile — a benign
visitor is never shown bait.

## Distributed deception platforms — pillar 2 at enterprise scale

Beyond single tokens, a generation of **distributed deception** platforms scatter
decoy credentials, hosts, and data across a whole enterprise network: **Illusive**
(agentless "Shadow" decoys; it learned naming conventions and predicted attack
paths — [KuppingerCole](https://www.kuppingercole.com/research/ev80426/illusive-platform)),
**Attivo** ThreatDefend, and **TrapX** DeceptionGrid, all surveyed in
[Dark Reading](https://www.darkreading.com/attacks-breaches/deceit-as-a-defense-against-cyberattacks/d/d-id/1322453)
and the [deception technology](https://www.wikipedia.org/wiki/Deception_technology) overview.

Notably, the standalone-deception category has consolidated: **SentinelOne
acquired Attivo** (March 2022) and **Proofpoint acquired Illusive** (announced
[12 Dec 2022](https://www.proofpoint.com/us/newsroom/press-releases/proofpoint-signs-definitive-agreement-acquire-illusive),
closed 27 Dec 2022), a deal [Dark Reading](https://darkreading.com/cyberattacks-data-breaches/proofpoint-nabs-illusive-signaling-sunset-deception-tech)
read as deception being absorbed into broader platforms rather than standing alone.

**Where MIRAGE differs:** it is deliberately *not* a network-wide deception grid.
It defends **one application at its edge**, self-hosted, with no cloud and no
agents to deploy. Illusive's "learn the environment so decoys blend in" is exactly
what `appmodel.py` does — but Illusive did it first, at network scale, years ago.
MIRAGE's bet is that a tiny, auditable, single-app version is worth having as open
source precisely because the standalone products have been rolled up and priced
for enterprises.

## Polymorphic anti-automation — the edge and the watermark

**Shape Security** (now **F5**) is the closest prior art to MIRAGE's *edge* and
*watermark*. Shape runs a Layer-7 scriptable reverse proxy (the Shape Defense
Engine), collects client signals via injected JavaScript, and scores automation
with cloud ML, sharing intelligence across its customer base
([F5 DevCentral](https://devcentral.f5.com/s/articles/What-is-Shape-Security)).
Its 2014 ShapeShifter introduced **real-time polymorphism** — continuously
rewriting a site's front-end code so bots and scripts break while real users,
who never touch that code, are unaffected
([Vice](https://www.vice.com/en/article/how-the-shapeshifter-botwall-uses-morphing-code-to-kill-ddos-attacks)).
How much of that rotating-code design survives in current F5 Shape products, I
could not confirm.

**Where MIRAGE differs:** the goal is not to *block* bots at web scale. MIRAGE's
edge weaves a **per-session mark** into the app's own responses so that a later
exploit can be **linked back to the recon that produced it** (`watermark.py`) —
attribution, not denial. It is single-tenant and self-hosted: no client JS
required, no cloud, and explicitly **no cross-customer data sharing** (a privacy
line MIRAGE keeps). Honestly: Shape is a mature product defending the largest
sites in the world; MIRAGE is a prototype. The polymorphism idea — a mechanism
that is public but produces something different every time — is one MIRAGE learns
from directly (see [deception.md](deception.md) on keeping the *method* open and
only the per-install key secret).

## Telling an AI agent from a human — the agentbait beacon

The newest and most directly relevant prior art is detecting **autonomous LLM
agents**. **Palisade Research's LLM Agent Honeypot**
([arXiv:2410.13919](https://arxiv.org/html/2410.13919v2)) augments an SSH honeypot
with prompt-injection and timing analysis to pick LLM-driven attackers out of
813k interaction attempts; **timing** is their main separator (an LLM answers a
planted instruction far faster than a human reads it). Others build the same idea
over HTTP — a [reverse-prompt-injection honeypot](https://itnext.io/catching-ai-red-teamers-in-the-wild-using-reverse-prompt-injection-as-a-honeypot-detection-36e2f3327611)
on Beelzebub with semantic canaries + behavioural analysis + active injection —
and a 2026 "honeytools" paper ([arXiv:2605.11026](https://arxiv.org/pdf/2605.11026))
plants trap triggers in agent-visible data that a hidden-instruction-following
agent almost always touches, using the touches as classifier labels.

**What MIRAGE borrows:** the central insight that an automated agent will act on
text a human would ignore, so a planted instruction becomes a tripwire
(`agentbait.py`).

**Where it differs — and the ethical line:** MIRAGE's beacon only ever asks the
agent to perform a **benign GET of a well-known path on our own surface**. It
never asks the agent to run anything on its own side, never injects an executable
payload, and treats a follow as a **signal, not proof** — a benign user's own AI
assistant can trip it, so it never auto-escalates to a decoy on that basis alone.
Palisade did agent-detection-by-injection first, in the wild, and measured the
false-positive risk carefully (a human *can* comply with the prompt); MIRAGE's
contribution is the restraint and the way the beacon-follow combines with the
behavioural fingerprint and the watermark, not a claim to have invented the idea.
Both they and MIRAGE leave the same open question unanswered: a determined agent
can learn to avoid a known beacon — which is exactly why MIRAGE keeps the beacon
per-install-keyed and non-constant rather than a fixed string to grep for.

## What MIRAGE does not claim

- Not a replacement for Thinkst Canary, F5 Shape, or an enterprise deception grid
  — those are production systems at a scale MIRAGE does not target.
- Not novel in its building blocks. Honeytokens, behavioural fingerprinting,
  polymorphic delivery, and prompt-injection agent-detection all predate it.
- Not a bot-blocker or a WAF. It observes, marks, and attributes; blocking is left
  to whatever already fronts the app.

MIRAGE's wager is in the **combination and the shape**: one small, auditable,
open-source, self-hosted system that fingerprints behaviour, mints app-native
per-actor decoys, links exploit back to recon, and flags automated agents — with
a hard rule that every action happens on the defender's own surface and never on
the attacker's machine ([deception.md](deception.md)).
