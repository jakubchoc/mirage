# MIRAGE *(working name — placeholder, will change)*

**An open-source, self-hosted autonomous blue-team defender.**

It doesn't chase an attacker's identity — it **marks** him: behavioral
fingerprinting routes *who* is worth a decoy, a keyed decoy token re-identifies
him across IP/VPN/Tor, and an autonomous AI brain reasons over the incident.
Think of it as the **blue sibling of [ARTEX](https://github.com/jakubchoc/ARTEX)**
(autonomous red team) — same spirit, opposite side: OSS, self-hosted,
bring-your-own-LLM.

> Status: **all three pillars now have running code** in [`mirage/`](mirage/) —
> the detection spine, keyed deception with delivery, and an advisory AI brain.
> This document is the original concept; see the [README](README.md) and
> `CLAUDE.md` for the current state and the reframed thesis (the mark proves
> identity; the fingerprint only routes).

---

## The problem

Attackers hide behind VPS → VPN → Tor. By the time traffic reaches you, the
source IP is worthless:

- You **cannot** get their real identity — it's both a technical wall (that's
  what those layers are *for*) and illegal to chase back (hack-back).
- **Blocking the IP is useless** — it rotates. You ban one, ten more appear.

Most defensive tooling is still built around IPs and signatures. That loses.

## The thesis

You will never get the attacker's identity. But they **must interact with your
system**, and *how* they operate — request sequences, timing rhythm, tooling
artifacts, logical patterns — leaves a **stable fingerprint that survives IP,
VPN and Tor churn**.

> **Don't chase the person. Fight the behavior.**

This is the one lever left on the defender's side of the wall — and nobody has
built it well, open-source, for small/self-hosting operators.

---

## Three pillars

1. **Behavioral fingerprinting** — turns *how* a client behaves into a stable
   `actor-hash` and clusters actors. Signal comes from the HTTP/application layer
   (path sequences, timing, parameter patterns) plus any edge-provided enrichment
   (Cloudflare JA4 / bot score / ASN). Survives IP/VPN/Tor changes.
   - *Key quality bar:* **stable** (same actor → same hash across IP changes) and
     **separable** (different actors → different hashes). If this fails, nothing
     else matters — so we prove it first.

2. **Deception** — a believable fake surface woven into the real app: honey
   endpoints, honey-credentials, canary tokens, and (later) a full decoy
   environment ("fishbowl"). A touch on the fake surface is a **zero-false-positive**
   hostile signal — no legitimate user ever goes there.
   - **Attribution via beaconing (wanted):** planted bait (a canary token — a fake
     `passwords.xlsx`, API key, "backup") that **calls home with the attacker's
     IP/User-Agent/time when they open it**. Because the attacker takes it
     themselves and often opens the loot outside their opsec bubble (on their
     real machine), this is one of the few *legal* ways to pierce the
     VPS/VPN/Tor attribution wall. It also feeds the behavioral fingerprint
     (pillar 1). This is a capability we explicitly want to build.
   - **Full canary/deception design:** [`docs/deception.md`](docs/deception.md) —
     keyed per-actor mimicry (AI-generated, indistinguishable, never the same),
     token-pinned delivery to only the flagged actor, and a forensic evidence
     package for law enforcement. Hard line: the bait never executes on the
     attacker's machine; everything we learn comes from him contacting us.

3. **Autonomous brain (AI)** — the defender that *reasons*: correlates signals
   with history, forms a hypothesis ("returning targeted actor, in recon, likely
   to hit auth next"), decides a response, and learns. A defensive planner/worker
   loop — the mirror image of ARTEX.

---

## What it does *(LIVING SECTION — we are still expanding this)*

### Illustrative scenario
1. Attacker probes the app from a Tor/VPS IP (IP is useless).
2. Fingerprint engine: "not a browser, this is tooling" → assigns `actor A1`,
   marks *suspicious*.
3. `A1` touches a fake `/admin` endpoint → **100% hostile, zero false positive**
   → *confirmed*.
4. Brain correlates: `A1`'s fingerprint matches an actor seen 3 weeks ago on a
   different IP → hypothesis: returning targeted actor, recon phase.
5. Response: honey-cred "works" → `A1` dropped into an isolated decoy; real auth
   (Keycloak) pre-emptively protected for anything matching `A1`; canary planted
   in the fake "backup" `A1` downloads. Legit users notice nothing.
6. Measure & learn: time-to-detect, attacker time wasted in decoy, full TTP
   captured, fingerprint updated for instant response next time.

### Capability menu *(to be decided — this is what we keep discussing)*
- **Detection scope:** recon/scanning · credential attacks · web-exploit attempts
  (SQLi/XSS/etc.) · API abuse · scraping · account takeover — *which are in v1?*
- **Response actions:** alert-only ▸ challenge/block-by-fingerprint (via edge) ▸
  serve decoy ▸ tarpit ▸ feed fake data — *how aggressive, and auto vs. approve?*
- **Deception depth:** lightweight (honey endpoints/tokens) ▸ full decoy env.
- **Autonomy level:** fully autonomous vs. propose-then-human-approve
  (ARTEX-style approval gates) — a core trust decision.
- **Operator UX:** dashboard of actors + incident timelines; "ask the brain what
  actor A1 is doing" in natural language; exportable incident reports.

> **Framing that makes it matter:** a defense that spends the attacker's most
> finite resource — **time**. We measure cost-to-attacker and intel-gained, not
> just "detected / not detected."

---

## Architecture

**Core principle: separate the fast path from the slow path.**

```
Client ─► Cloudflare (edge) ──────────────► Origin app
             │  fast path: deterministic enforcement
             │  (block / challenge / decoy) in microseconds
             │
             │  logs + signals (Logpush / Worker)
             ▼
        MIRAGE (self-hosted)  ── slow path, seconds, AI allowed
          • sensor (feature extraction)   ◄── deterministic
          • fingerprint engine            ◄── classic ML / stats
          • deception triggers            ◄── deterministic, zero-FP
          • brain (reasoning, decisions)  ◄── LLM
          • actuator ──► Cloudflare API (enforce decision at edge)
          • memory (actor profiles, TTP, timelines)
```

- The **LLM is never in the inline request path** (too slow). It updates the
  rules the fast path enforces.
- Cloudflare *is* the fast path — we are the intelligence layer on top of it.

## Where the AI is (and isn't)

| Layer | Tech | Why |
|---|---|---|
| Inline feature extraction, deception triggers, known-fingerprint response | **Deterministic** | speed + reliability; zero false positives by construction |
| Actor clustering, anomaly, similarity | **Classic ML / stats** | can start rule-based, grow into ML |
| Reasoning about novel situations, decoy generation, incident explanation | **LLM** | the actual differentiator; runs off the hot path |

The craft is knowing which ~20% is AI. Put AI inline and you kill the product.

---

## Deployment & install *(must be simple)*

- **Self-hosted**, one `docker compose up` — same model as ARTEX. No SaaS, no
  agent in the app, no code changes. **All data stays on the operator's infra.**
- **Bring-your-own-LLM:** point the brain at a local model (Qwen/Ollama) or an
  API key — exactly like ARTEX.
- **Cloudflare as the entry point to *your own* instance:** Logpush → your MIRAGE
  endpoint (simplest, passive), or a Worker → your instance (real-time). Your CF
  API token, used to enforce decisions back at the edge.
- **No Cloudflare?** later: generic log connector (nginx / ALB access logs).
- **For our own testing:** we read the lab target's logs directly — no CF plumbing
  needed.

## How it's tested

A defender is only as good as what you throw at it, *with labels*. So: a
reproducible lab, not the real server.

- **Target:** Juice Shop + Keycloak in Docker (repeatable, known).
- **Red:** **ARTEX** (autonomous, improvising adversary) + a few scripted tools
  (deterministic ground truth).
- **Benign:** synthetic legit users (Playwright) — the **false-positive test**,
  the most important and most-skipped.
- **Metrics:** time-to-detect, false-positive rate, deception hit / dwell time,
  fingerprint stability & separation, asset protection.
- **Discipline:** baseline → change → compare, and **replicate** (runs are noisy).
- **De-risk first:** before building the system, prove the fingerprint is stable
  and separable on replayed traffic (Layer 0). Days of work; saves months.

## Prior art & how we differ

| Project | What it is | Gap we fill |
|---|---|---|
| **CrowdSec** (OSS) | behavioral detection + community **IP** sharing + enforcers | IP/scenario-based; **no deception, no actor-fingerprint beyond IP, no LLM brain** |
| **OpenCanary / Thinkst** | deception / honeypots | one pillar only; not autonomous, no fingerprinting |
| **Zeek / Suricata / Wazuh** | network analysis / SIEM | building blocks, not an autonomous defender |
| **AISLE** (proprietary) | AI that finds unknown vulns to fix | different lane (find-and-fix bugs); closed-source, commercial |

**Novelty = the fusion**: behavioral *actor* fingerprinting + deception +
autonomous LLM brain, **open-source and self-hosted**, defending by behavior
instead of IP.

## Community fingerprint sharing *(the OSS superpower)*

CrowdSec shares **IPs** (which rot fast). We can let deployments **opt in to share
behavioral fingerprints / TTPs** — which survive IP/VPN/Tor churn. The more
deployments, the better *everyone's* attacker database. A legal, ethical network
effect (sharing attack *behavior*, never attacking anyone). Opt-in only.

---

## Roadmap

- **MVP (prove the thesis):** fingerprint engine + one deception trigger +
  minimal brain, in front of Juice Shop, tested against ARTEX. Proves "behavior
  survives IP churn and triggers zero-FP deception."
- **V1 (the demo):** all three pillars together; the red/blue duel; measurable.
- **Beyond:** Cloudflare integration, community fingerprint DB, GCP deployment,
  operator UI, self-hosted enterprise option.

## Open questions

- **Name** (MIRAGE is a placeholder).
- **License:** AGPL (keeps it open even if run as a service) vs MIT/Apache (max
  adoption). Leaning AGPL given the "public, community, not selling" goal.
- **Autonomy level for v1:** act autonomously, or propose-and-approve?
- **v1 detection scope:** which attack classes first?
