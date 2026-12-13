# MIRAGE *(working name — placeholder)*

**An open-source, self-hosted autonomous blue-team defender.**

MIRAGE fights attackers by their **behavior, not their identity**. Attackers
hide behind VPS → VPN → Tor, so their IP is worthless and chasing it is both
walled and illegal. But they *must* interact with your system, and *how* they
behave leaves a stable fingerprint that survives IP/VPN/Tor churn.

> **Don't chase the person. Fight the behavior.**

It is the **blue sibling of [ARTEX](https://github.com/jakubchoc/ARTEX)**
(autonomous red team): same spirit, opposite side — OSS, self-hosted,
bring-your-own-LLM. Not a product; a public repo.

## Three pillars
1. **Behavioral fingerprinting** — a stable `actor-hash` from how a client
   behaves (request sequences, timing, header order, tool artifacts), robust to
   IP changes.
2. **Deception** — a believable fake surface woven into the app; a touch on it
   is a zero-false-positive hostile signal.
3. **Autonomous AI brain** — correlates, hypothesizes, decides a response, and
   learns. Defensive planner/worker, the mirror of ARTEX.

## Status
**Concept + de-risk experiments.** No production code yet — we prove the core
assumption before building anything: is a behavioral fingerprint stable (same
actor → same signature) and separable (different actors → different signatures)
enough to be useful?

So far **Gates 0–9 pass** (full write-up in
[`experiments/layer0/RESULTS.md`](experiments/layer0/RESULTS.md)):

| Gate | Question | Result |
|------|----------|--------|
| 0–3  | Are fingerprints distinct, stable, and separable under stress? | yes, with honest resolution limits |
| 4    | Do real tools separate through one pipeline? | yes |
| 5    | Is **ARTEX** (real adaptive adversary) distinguishable from a human? | yes |
| 6    | Can a detector turn a fingerprint into an *explained* verdict? | yes |
| 7–8  | Can we recover actors from an **unlabeled** log stream? | behavioral clustering: 97% purity, 100% recall |
| 9    | Does the fingerprint survive a real **Cloudflare** edge? | path/status untouched; raw timing is CF's casualty |

Every actor tested — including ARTEX — shares one IP (`127.0.0.1`); separation
is purely behavioral.

- Full concept and roadmap: [`CONCEPT.md`](CONCEPT.md)

## Repository layout
```
CONCEPT.md              the full concept (problem, pillars, architecture, roadmap)
CLAUDE.md               working conventions for this repo
experiments/
  layer0/               fingerprint de-risk experiments (Gates 0-9)
    target.py           logging HTTP target under test
    run*.sh             capture scripts (actors hit the target, logged to JSONL)
    *.jsonl / *.csv     captured traffic and ground-truth labels (scoring only)

    fingerprint.py      behavioral feature vectors + weighted distance
    sessionize.py       coarse idle-gap split of a flat log stream
    cluster.py          behavioral clustering: un-blend concurrent actors
    detector.py         fingerprint -> {is_attacker, score, mode, evidence}
    dashboard.py        render verdicts as a minimal HTML dashboard

    *_demo.py           end-to-end demos, scored against labels
    artex_compare.py    ARTEX-vs-lab-actor comparison (Gate 5)
    cf_replay.py        replay sequences direct vs through Cloudflare (Gate 9)
    cf_compare.py       origin-observed fingerprint shift under Cloudflare
    RESULTS.md          per-gate findings, with honest caveats
```

## License
Copyright (C) 2026 jakubchoc

**GNU AGPL-3.0** — see [`LICENSE`](LICENSE). Copyleft that holds even when the
software is run as a network service, which fits a self-hosted defender: anyone
who offers MIRAGE to others must share their changes back.
