# Knowledge watermarking — recon→exploit linkage

> **Status: v0 built.** `mirage/watermark.py` mints the per-session marks and
> detects a carried mark (`Watermarker`, `LinkageStore`); `python -m mirage
> watermark` shows it; `trap.py` serves a session its marked recon surface and
> catches the link live. Still pending: integration with a **real edge**, so the
> marks are woven into the defended app's own responses rather than the trap's
> stand-in internal-API index. The honest prior-art position below is unchanged.

## The idea

Identify an attacker by **what he knows**, not by how he behaves.

An attack has two phases that usually run from different infrastructure:
**reconnaissance** (map the app, read its JavaScript, find hidden endpoints and
parameters) and **exploitation** (hit what recon found, often from a fresh IP,
a new VPN exit, or a different tool). The one thing the attacker carries across
that gap is his *knowledge* of the app.

So we give each recon session a functionally identical app whose **recon-only
surface is uniquely watermarked**, keyed by the install secret. When a later
request — from a new IP, over Tor, with a different tool — uses an artifact that
only ever appeared in recon session *S*, we can link the exploit back to *S*
with certainty. To evade it, the attacker would have to discard everything he
learned during recon, which defeats the point of reconnaissance.

This is the same spirit as the keyed decoy ([`deception.md`](deception.md)):
behavioral fingerprinting is the **router** that decides *who* gets a
watermarked surface; the **keyed mark**, not behavior, is what proves the link.
It obeys the same invariants — nothing runs on the attacker's machine; we learn
only from what he sends back to us; the mechanism is public, the per-install key
is secret.

## Mechanism (v0)

1. **Watermark only the recon-only surface** — never anything a normal user
   reaches by clicking or sharing a link:
   - API endpoint and parameter names exposed in JS bundles and source maps
   - hidden form fields and object IDs
   - error strings, HTML comments, `robots.txt` / sitemap entries

   Watermarked names must stay **app-native** — reuse the `appmodel` grammar, the
   same way `decoy.py` does — so a marked name is indistinguishable from a real
   one.

2. **Keying.** `mark = HMAC(install_secret, session_key + artifact_slot)`,
   deterministic per session so the surface is stable on revisit. The
   `session_key` is a cookie, or a hash of `IP + UA + JA4` — chosen and
   documented explicitly, because it defines what a "session" is.

3. **Resolution.** A watermarked alias routes to the real handler, so the app
   keeps working; every hit is logged as `(mark → origin session)` in a linkage
   table (SQLite, like the rest of the store).

4. **Detection event.** A request whose mark belongs to a *different* session
   than the current one means knowledge was carried across identities → link the
   two sessions as one actor, with the recon session's full timeline attached.

## The hard constraints — solve these first

These are the reasons this is a design doc and not yet code.

- **CDN / Cloudflare caching is the killer.** If per-session content is a static
  JS bundle and a CDN caches one session's copy, every visitor is served session
  *S*'s watermark and the whole scheme collapses — and worse, it would *falsely*
  link unrelated users. **v0 therefore watermarks only the non-cacheable
  surface** — API responses, error strings, per-session tokens and cookies —
  never a cacheable static asset. This is the central design constraint, not a
  footnote.
- **Legitimate carry-over = false positives.** Users share links, browsers cache
  JS, proxies re-serve content. Every way a benign mark could cross sessions must
  be enumerated and designed around; that is exactly why v0 avoids the shareable,
  cacheable surface and marks only what a human does not pass along.
- **Collusion.** Two attacker sessions can be compared to spot and strip what
  differs between them — the classic attack on fingerprinting/traitor-tracing
  codes. v0 does not claim collusion resistance; we state the limit honestly.

## Prior art — read before claiming novelty

The individual primitives here are **not new**, and some are **patented**. We
state this plainly; MIRAGE's contribution, if any, is a narrow open-source
synthesis, not the invention of the primitive.

- **Polymorphic web defense (Shape Security, now F5).** Serves web code that
  changes between servings so automation can't rely on a fixed structure —
  consistent identifier renaming across HTML/CSS/JS, pseudo-random transforms,
  known-library exclusion to keep latency low. Goal: *break* automated tooling.
  Ours is the opposite — we *want* the attacker to keep and reuse the mark, so we
  can *link* recon to exploit, not frustrate his tools.
  ([US9438625B1](https://patents.google.com/patent/US9438625B1),
  ["Polymorphism as a Defense for Automated Attack of Websites"](https://rd.springer.com/content/pdf/10.1007/978-3-319-07536-5_30.pdf))
- **Honeytoken-tracker patents.** This is the closest prior art and must be taken
  seriously: dynamically generating **attacker-specific honeytokens unique to a
  resource** so a later attack traces back to where it was obtained, building an
  "attack lifecycle and attribution map" — with token types including web
  beacons, embedded links, and cookies. This is essentially our recon→exploit
  linkage at the primitive level.
  ([US11057429](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/11057429),
  [US11057428](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/11057428),
  [US10609048](https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/10609048))
- **Traitor tracing / fingerprinting codes** (Tardos, Boneh–Shaw). The theory of
  handing each recipient a uniquely marked copy to identify the source of a leak;
  collusion resistance is the known hard problem, and schemes split into public
  vs secret tracing. The theoretical backbone of "unique mark → identify source."
  ([Traitor tracing](https://en.wikipedia.org/wiki/Traitor_tracing))
- **Moving Target Defense / deception-as-MTD.** Diversifying the attack surface
  to widen the attacker's information gap; deception detects attackers even
  before they exploit, but is "insufficient alone." The hard part is the policy
  of *when* to change, not the diversification itself.
  ([Han et al., MTD '17](https://www.s3.eurecom.fr/docs/mtd17_han_deception.pdf))

**Honest position.** The primitive — a unique per-session mark used to attribute
a later action — exists and is patented. If MIRAGE has a contribution it is
narrow: the specific target (the *recon-only* surface of a web app), the pairing
with the behavioral router (mark only who earned it), and a self-hosted
open-source implementation. **Do not describe this as novel in the README.**
Because the patents above are live, review them before any claim of originality
or any use beyond this personal open-source project.

## Test plan

- **Unit:** mark determinism (same session → same surface on revisit), uniqueness
  across sessions, no collision, resolution to the real handler.
- **Lab (the real proof):** an ARTEX recon session from identity A, then an
  exploit from identity B (new IP/UA) → **must link A→B**. Benign Playwright
  users who share links and reload cached pages → **must not link** (the
  false-positive test that matters most).

## What v0 deliberately does NOT do

- Watermark any cacheable or shareable surface (see the CDN constraint).
- Claim collusion resistance.
- Claim novelty (see prior art).
