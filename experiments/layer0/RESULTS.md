# Layer-0 experiments — results

**Goal:** de-risk the single assumption MIRAGE stands on, *before* building
anything: is a behavioral fingerprint **stable** (same actor → same signature)
and **separable** (different actors → different signatures)?

All actors run in Kali on localhost, so they **share IP 127.0.0.1** — anything
that separates them is pure behavior, never address.

---

## Gate 0 — different tools → distinct, stable fingerprints

**Setup** (`run.sh` + `analyze.py`): drive real clients against the logging
target — a browser-like curl, plain curl, wget, python-urllib, nmap, nikto —
and repeat the browser and curl actors to test stability. Fingerprint =
hash of (HTTP header order+case, UA family, method set).

**Result: PASS.**
- Stability: browser and curl each run twice → **identical** fingerprint both times.
- Separation: 5 distinct actors → **5 distinct fingerprints, no collisions**.
- Each client has a visibly different header order (e.g. python-urllib sends
  `Accept-Encoding` first; nikto sends `Sec-Fetch-*` first).

**Key insight:** nikto **spoofed a Chrome User-Agent** but its header order plus
its behavior (99 requests, 92 paths, ~0.04s pacing) still gave it away. Behavior
beats the claimed identity.

**Caveat:** nmap produced no traffic — it was invoked without `-sV`, so the
`http-*` NSE scripts never fired. (Not a fingerprint problem; a driver bug.)

---

## Gate 1 — same tool, different operator

**Setup** (`run_gate1.sh` + `analyze_gate1.py`): three operators that **all use
curl** (so the client-level fingerprint collides by construction), differing
only in behavior; each run twice with mild variation.
- `broad_recon` — wide, fast enumeration, many 404s
- `targeted` — straight for sensitive endpoints, deliberate pacing
- `browser` — a few real pages, human pacing

Behavioral feature vector: request count, distinct paths, 404 ratio,
sensitive-path ratio, median gap, burstiness, mean path depth. Compared by
normalized Euclidean distance (fuzzy, not an exact hash).

**Result: PASS.**
- Client fingerprint collided to **1** across all 6 operators (the problem is real).
- Nearest-neighbour re-identification: **6/6 (100%)** — each session's closest
  other session is the same operator.
- Avg within-operator distance **0.44** vs cross-operator **1.89** (~4.3× margin).

**Caveats (results are "too clean"):**
1. Operators were deliberately very different; real operators overlap more. This
   shows behavior separates *clearly-different* operators, not yet *similar* ones.
2. Small sample (2 runs per operator).
3. Sessionization used ground-truth labels; production must sessionize/cluster
   **without** labels.
4. Mild circularity — features were hand-picked to match how the operators differ.

---

## What this does / doesn't prove

Proven: the pipeline works, and behavior separates actors even when IP (Gate 0 &
1) and the client fingerprint (Gate 1) are identical.

Still open (these decide real usefulness):
- **Similar operators** — push operators to be gradually more alike and find
  where the fingerprint breaks.
- **Unlabeled sessionization** — group requests into actors without ground truth.
- **A real adaptive adversary** — ARTEX as the red side (needs the Docker stack).
- **Behind Cloudflare** — does the signal survive CF header normalization?

---

## Gate 2 — push until it breaks (resolution)

**Setup** (`fingerprint.py` + `resolution_test.py`): synthetic, network-free so
we can control similarity precisely. One operator is fixed (aggressive scanner);
the other is slid toward it in steps. At each step, 8 independent sessions per
operator are generated with per-session noise, and we measure nearest-neighbour
re-identification.

**Result:** re-identification stayed at **100%** from similarity 0.0 through
0.90, and only collapsed to **56% (≈ chance)** when the two operators became
**literally identical** (similarity 1.0). The margin shrank smoothly as they
converged (within-distance rose, between-distance fell), and the method
correctly failed to chance at full identity — a good sanity check.

**Caveats (still a generous test):**
1. Operators differ on all four axes at once; convergence collapses them
   together. The harder case — operators that differ on only ONE subtle axis —
   is untested.
2. Noise is modest (15% on count, 40% on pacing); real sessions are noisier.
3. Two classes, 8 samples, one seed.

### Gate 2b — per-axis resolution (the sharper, honest test)

**Setup** (`resolution_per_axis.py` + shared `operators.py`): hold the operator
fixed on three axes, vary only one, sweep that axis under higher noise
(jitter 0.6), 12 sessions each.

**Result (humbling, as intended):** a single axis is usually NOT enough.
- `request_count`: not separable even at +16 (12 vs 28 requests) — max 71%.
- `pace_seconds`: separable only at a large +0.4s gap (96%).
- `sensitive_ratio` / `missing_ratio`: never reached 90% in range (max ~88%).

**What this teaches:**
1. **No single feature is a fingerprint.** The earlier 100% came from operators
   differing on all axes at once, so weak signals stacked. Isolate one subtle
   axis and it sinks below the noise.
2. **Equal-weighted distance hurts:** when only 1 of 6 features carries signal,
   the other 5 add noise that drowns it. This motivates **learned feature
   weighting** — the first place classic ML (not an LLM) earns its keep.
3. **12 samples / one seed is too noisy** — the numbers bounce non-monotonically
   (pace +0.05 → 75%, +0.10 → 58%). Replicate before believing, as the ARTEX
   benchmark warns.

**Conclusion so far:** behavioral fingerprinting works when actors differ across
several dimensions (which genuinely different operators do), but it is blind to a
single subtle difference. To push further it needs richer features and weighting,
not more faith in any one feature.

**Step (1) done — 40-seed averaging:** the curves became smooth and monotonic
(the earlier bounce was noise), confirming the conclusion. Per-axis resolution
is genuinely weak: only `sensitive_ratio` reached >=90% (at +0.5); `request_count`
and `missing_ratio` never did within range; `pace` hit 88% at +0.4. Single runs
varied wildly (gap 0 ranged 21%-83%), vindicating averaging. The signal is real
but weak per-axis — discriminating power must come from combining axes (plus
feature weighting and more samples), not any single feature.

### Gate 3 — feature weighting (recovering diluted signal)

**Setup** (`feature_weighting.py`, weights in `fingerprint.feature_weights`):
estimate a per-feature weight from a calibration pool as the inverse of each
feature's within-actor noise (how much it wobbles between sessions of the same
actor), then compare equal vs weighted re-identification across the per-axis
sweep, averaged over 40 seeds. Weights use only within-actor noise, never which
axis the test varies; in production that noise comes from repeat benign visitors.

**Calibrated weights:** not_found_ratio 5.0, median_gap 5.0, sensitive_ratio 3.6,
request_count 2.9, mean_depth 1.6, burstiness 1.2 — burstiness is the noisiest
feature and is correctly trusted least.

**Result:** weighting helps exactly where the discriminative signal sits in a
low-noise feature, and is neutral otherwise — no overclaiming.
- `pace` (+0.4 gap): 84% -> 91% (+7) — crossed the separable threshold.
- `missing_ratio` (+0.5): 73% -> 80% (+7).
- `sensitive_ratio`: ~unchanged (already strong).
- `request_count`: ~0 (intrinsically weak signal; correctly not rescued).

**Conclusion of the synthetic de-risk:** the core assumption holds — behavioral
fingerprinting separates actors, the method degrades gracefully, single features
are weak but combine, and principled unsupervised weighting gives real, modest
gains. Further synthetic tuning has diminishing returns and risks circularity
(operators are hand-made). The honest next frontier is real data.

### Gate 4 — real tools through the shared pipeline

**Setup** (`run_realtools.sh` + `capture_analysis.py`): capture genuine client
traffic (browser-like curl, manual recon, wget crawler, python api client, nikto,
nmap `-sV --script http-enum`), three sessions each, and run it through the real
`fingerprint.py` pipeline (equal and weighted).

**Two bugs this caught (skepticism paid off):**
1. `run_seg_if` passed the tool name as an argument, so nikto/nmap never ran —
   fixed to shift the binary check off before dispatch.
2. `feature_weights` exploded (a within-actor variance near 0 gave a ~1e6 weight,
   so `between` distance read 3093). Fixed with a `NOISE_PRIOR` (0.25) that bounds
   weights to ~0.8..4 — a real robustness fix production needs anyway.

**Result (after fixes):** 6 real actors, re-identification equal 100% / weighted
100%, within/between 0.03/3.71 (equal) and 0.05/7.42 (weighted) — stable, huge
margin.

**Caveat:** this is the easy case again, now on real data — the tools differ
drastically (browser 5 requests vs nmap 2215). It confirms the pipeline works on
real traffic and the weighting is numerically stable, but does NOT test similar
operators. That still needs ARTEX or real human sessions.

**Next steps:** (1) ARTEX as a real *adaptive* adversary (needs the Docker stack
+ an LLM endpoint) — the honest hard test; (2) robustness behind Cloudflare header
normalization (use the Pi, which sits behind Cloudflare); (3) unlabeled
sessionization (grouping requests into actors without ground truth).

### Gate 5 — ARTEX as a real adaptive adversary

**Setup:** the autonomous attacker ARTEX (sibling project, driven by **Claude
Haiku 5.5** over the Anthropic API) was pointed at the logging target and given a
web-assessment goal. It planned its own recon, spawned sandboxed workers, and ran
a live discovery sweep through its egress proxy. We captured every request
(`capture_artex.jsonl`, **557** requests in the sweep) and compared ARTEX against
the Gate-4 real-tool actors via `artex_compare.py` (same `fingerprint.py`
pipeline). The sweep was split into 6 contiguous chunks so ARTEX has within-actor
sessions of its own.

**ARTEX's behavioral signature** (per ~92-request chunk): not_found_ratio **0.71**,
burstiness **6.38** (very bunched), median gap **0.01 s**, sensitive_ratio 0.31,
GET-only, 281 distinct paths across the sweep (`/admin`, `/administrator`,
`/api/users`, `/api/v1`, `/dashboard`, …). Unmistakable automated enumeration.

**The headline — identity lies, behavior doesn't:** across the sweep ARTEX varied
its HTTP client — `curl/7.88.1` (271), `Python-urllib/3.11` (99), `curl/8.24.0`,
`Go-http-client/1.1`. So User-Agent / client fingerprint is **useless** as
identity here (one adversary, four clients). Behavior still separated it cleanly.

**Result:**
- **Stable:** all 6 ARTEX chunks nearest-match each other. Re-identification reads
  50%, which is the *structural ceiling* of this set — the 6 Gate-4 actors are
  single-session (a singleton has no same-label neighbor and can never score), so
  only the 6 ARTEX chunks are eligible, and they went **6/6**.
- **Separable:** weighted distance from the ARTEX centroid — nearest is
  `manual_recon` **4.66**, then `sqli_probe` 4.91, `xss_probe` 5.35, `crawler`
  5.90; the human **`browser` is 8.86** (almost the farthest), `api_client` 9.29.
  ARTEX sits among the scanners, far from the human.
- within/between **1.73 / 6.60** weighted — within-actor ~4× tighter than between.

**What it proves:** the core MIRAGE thesis holds on a **real autonomous LLM
adversary**, not just synthetic or hand-driven actors — its claimed identity
rotated, its behavior did not, and the behavior placed it firmly in attacker space.

**Caveats:**
1. One run, one model (Haiku), one goal, one target — not yet varied across
   models/goals/targets, and ARTEX is only one adversary archetype.
2. Gate-4 actors are single-session, so the 50% re-id is a ceiling, not a score;
   the real signals are ARTEX self-consistency (6/6) and within/between margin.
3. ARTEX ran through its egress proxy; behavioral features (path, status, timing)
   are unaffected, but raw transport-level signals (TLS/header order) would differ
   in a direct capture.
4. Still localhost; Cloudflare normalization (next step) remains untested.

**Operational note (Docker Desktop):** ARTEX + local Qwen could not drive the
planner (too weak for the tool-calling protocol); Haiku did it on the first try.
The desktop overlay also has a storage split (panel on a named volume, workers
bind-mounted from an empty host path) that left worker working directories
missing; worked around by pre-creating them on the host-bind path. The proper fix
is a consistent data location — left for later; it does not affect these results.

### Gate 6 — detector: fingerprint → explained verdict

**Setup** (`detector.py` + `detector_demo.py`): the first real detection brick.
`classify(session)` turns a behavioral fingerprint into a verdict —
`{is_attacker, score, mode, evidence[]}` — judging behavior only (paths, status,
payloads, pacing), never identity. Two attack modes scored separately and maxed:
**recon** (404 path-guessing + sensitive paths + pace + volume) and **injection**
(SQLi/XSS/traversal payload markers + pace). Threshold 0.5.

**Result (over every Layer-0 actor + the 6 ARTEX chunks):**
- Benign clean: `browser` 0.08, `crawler` 0.25.
- **All 6 ARTEX chunks flagged** (0.64–0.86), each with evidence, e.g. *"58% of
  requests hit missing paths (404) — blind path guessing; median 10 ms —
  machine pace; 92 requests over 52 distinct paths — enumeration."*
- Tools flagged: `manual_recon` 0.72, `sqli_probe` 0.88 (injection), `api_client`
  0.77.

**Honest v0 edges:**
1. `xss_probe` slipped to 0.47 (just under) — low-volume injection with few marked
   requests is weak; needs a stronger payload signal or per-request flagging.
2. `api_client` flagged 0.77 — arguably correct (it hit only 404ing API paths, i.e.
   probing) but could be a false positive for a benign API consumer hitting a
   wrong base path. Thresholds are untuned on one dataset.
3. Deterministic, hand-set weights on one dataset — not yet learned or validated
   across runs. The value here is the explained-verdict **interface**, not the
   exact numbers.

### Gate 7 — unlabeled sessionization → end-to-end pipeline

**Setup** (`sessionize.py` + `pipeline_demo.py`): every gate so far used
ground-truth labels to form sessions. Production gets a flat request stream and
must group it into actors itself. v0 sessionizer: sort by time, start a new
session after an idle gap longer than a threshold ("sessionization by timeout",
the classic first approximation). Then the full path runs unlabeled: raw stream →
sessionize → `classify` → verdict.

**Result (707 requests = real tools + ARTEX, merged, unlabelled):** the pipeline
runs end to end and produced 2 sessions. Session #1 (553 req) was the ARTEX sweep,
cleanly isolated and flagged recon. Session #0 (150 req) was **every Layer-0 tool
blended into one block** — because they ran within seconds of each other, the
idle-gap split could not tell them apart, so the benign `browser` was swallowed
into a block that reads "attacker". Both sessions flagged — but #0 is a grouping
*failure*, not a win.

**What this proves / doesn't:**
- Proven: the whole detection path works without labels, and idle-gap
  sessionization cleanly separates activity that is **separated in time** (the
  two capture runs split correctly).
- Not solved: actors **close in time or interleaved** get merged — a benign
  client next to a scanner is absorbed and mislabelled. Pure idle-gap is too
  coarse.

**Next brick:** behavioral clustering for sessionization (group by behavior, and
by source/cookie/TLS hints where present), so concurrent actors separate instead
of blending. That is the honest hard part of making MIRAGE real.

### Gate 8 — behavioral clustering un-blends temporally-close actors

**Setup** (`cluster.py` + `cluster_demo.py`): the direct answer to Gate 7's one
failure. Instead of cutting the stream where the clock pauses, cut it where
*behavior* shifts. Per request we take four identity-free signals — missed (404),
reached for a sensitive path, path depth, and pace (gap to the previous request)
— standardize them across the stream, then walk it holding a running profile of
the current segment and open a boundary when the behavior just ahead diverges
from that profile beyond a threshold. Ground-truth labels are used only to score
the result; the clusterer never sees them.

**Result (same 150-request blend of 6 Layer-0 actors that Gate 7 collapsed):**

| method                 | segments | purity | recall |
|------------------------|---------:|-------:|-------:|
| idle-gap baseline      |        1 |    71% |    17% |
| behavioral clustering  |       19 |    97% |   100% |

Purity = fraction of each segment belonging to its majority actor; recall =
fraction of true actors that own the majority of some segment. The idle-gap
baseline is the Gate 7 blob: one session, benign `browser` buried, only the
dominant actor "recovered". Behavioral clustering **isolates all six actors**
(recall 100%) at 97% purity — `browser` comes out as its own segment instead of
being swallowed by scanners. (97%/19 segments is with the payload-shape features
below; the coarse four-feature version scored 90%/14.)

**What this proves / doesn't:**
- Proven: behavior alone separates actors that share an IP *and* run seconds
  apart — exactly the case idle-gap cannot touch. The core un-blending works.
- Over-segmentation: 19 segments for 6 actors (one scanner's long run drifts and
  splits). For a defender this is the **safe** failure direction — it never hides
  an attacker inside a larger group; at worst it raises the same actor as a few
  alerts. Threshold trades it off: t=1.0 → 27 segments at 99% purity, t=3.0 → 8
  at 96%; t=2.0 is the default balance (100% recall, 97% purity).
- Same-*kind* actors: first cut, `sqli_probe` and `xss_probe` shared one mixed
  22-request segment (both are injection; the coarse features saw only "deep,
  parameterized"). Fixed by adding two per-request payload-shape features —
  `sql_marker` (quote, UNION/SELECT, DROP TABLE, OR, `--`) and `xss_marker`
  (`<script>`, `<img>`, `<svg>`, `onerror=`, `javascript:`, `alert(`), both on the
  URL-decoded path so encoding buys the attacker nothing. The two injectors now
  split into pure segments; only the single boundary request straddles. Purity
  rose 90% → **97%** at unchanged 100% recall.
- Fingerprint re-stitching of over-cut pieces (`merge_segments`) does **not**
  work and is off by default: on short segments the within-actor and
  between-actor fingerprint distances overlap, so no radius both folds a split
  actor and keeps distinct same-family actors apart. A real fix needs less
  over-cutting at the source or a weak non-behavioral stitch hint (header
  set/order, TCP/TLS) — never behavior alone.

Both follow-ups are now done: payload-shape features (a) landed above (90%→97%),
and the dashboard (b) runs the live unlabeled path (`dashboard.py`:
stream→cluster→classify→cards, sessions named only `session NN`).

### Gate 9 — does the fingerprint survive a real Cloudflare edge?

**Setup** (`cf_replay.py` + `cf_compare.py`): the one frontier that needed real
infra. We stood up a disposable Cloudflare quick tunnel (`cloudflared tunnel
--url`) in front of the local `target.py`, then replayed the *same* six actor
sequences — identical paths, identical original inter-arrival gaps — twice: once
straight at the origin, once through the CF edge. Any difference the origin then
logs is Cloudflare's doing, not attacker variation. The reframing that set this
up: our features are header-free (path, status, timing), so "header
normalization" was never the risk — CF's *transport* (proxy latency, request
dropping, status rewriting) is.

**Result (origin-observed, direct vs via-CF):**

| signal                         | survived CF? |
|--------------------------------|--------------|
| request count (per actor)      | yes — identical; nothing dropped, coalesced, or cached |
| status / 404-rate              | yes — identical to the percent; paths and statuses passed through |
| timing (median_gap, burstiness)| **no** — CF's ~150 ms proxy RTT floors fast pacing |

Standardized fingerprint shift Cloudflare introduced: recon/benign actors
`browser` 0.44, `crawler` 0.36, `api_client` 0.49, `manual_recon` 0.57 — all
**stable** (<1.0). The two fast injectors **moved**: `sqli_probe` 1.88,
`xss_probe` 2.11. They ran at 6–7 ms with burstiness ~1.0 directly; through CF
that normalized to ~150 ms and burstiness ~0.33 — a proxy cannot deliver a
sub-10 ms burst, so the part of their signature that lived in raw pacing was
erased.

**What this proves / doesn't:**
- Proven: path, status, and volume — the backbone of `detector.py` (404-rate,
  sensitive paths, SQL/XSS payload shape) — pass through Cloudflare untouched. The
  detector's verdict is unaffected by the edge.
- Proven: the header worry was moot; we never used headers.
- Caveat / design rule: raw timing features (`median_gap`, `burstiness`, `pace`)
  are unreliable behind CF and must be down-weighted or dropped there — lean on
  path/status/payload behavior (which the detector already does; timing is a
  minor term). Clustering, which uses `pace`, degrades on timing behind CF but
  still has not_found/sensitive/depth/sql/xss markers to cut on.
- Not tested: this quick tunnel has no WAF, bot-management, or caching active, so
  only CF's transport layer was exercised. A full CF zone could drop/serve
  requests (changing counts) or inject challenges (changing status); that needs
  a real zone (the Pi) and remains open.
