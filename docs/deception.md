# Deception & attribution — design (pillar 2)

> **Status: design, not built.** This captures the canary/deception model we
> converged on, so the architecture is not lost before implementation.

This pillar turns a detected hostile actor into three things, without ever
executing code on the attacker's machine:

1. a **time-sink** — the attacker burns effort on a fake surface,
2. a **cryptographically-tagged attribution trail** — bait that ties later
   activity back to the exact actor, even across IP/VPN/Tor churn,
3. a **forensically-sound evidence package** a human operator can hand to law
   enforcement.

---

## Invariants — the rules every decoy obeys

1. **Trigger on a hostile act, never on suspicion alone.** Deception starts only
   after the actor does something no legitimate user ever does (probing `/.git`,
   sending an injection payload, enumerating paths). The act itself is the
   filter that keeps innocents out.
2. **Public mechanism, secret per-install key (Kerckhoffs's principle).** The
   repo is public on purpose; the algorithm is readable and auditable. Security
   comes from a per-deployment secret key, generated at install and never
   committed — like AES is public but your key is secret. Reading the code
   reveals *how* decoys are made, never *what this instance produces*.
3. **Mimicry, not invention.** A decoy is a plausible extrapolation of the
   defended app — never a random string or a hardcoded honeypot path. It fits
   the app's own URL grammar, tech stack, and vocabulary; it is a believable
   sibling of a real endpoint, or a believable developer mistake. It is
   **AI-generated from the app's context** (see below), **indistinguishable**
   from the real surface, and **never the same twice** across targets or actors —
   yet **stable within one actor's engagement** (a real endpoint does not appear
   and vanish).
4. **Everything we learn comes from the attacker contacting our server.** The
   bait never runs on the attacker's device. This is the entire legal
   foundation: we collect only the telemetry the attacker hands us by interacting
   with bait we planted.
5. **Hard lines — never crossed.** No code execution on the attacker's device:
   no webcam, no screenshot, no shell, no "got ya" payload. That is malware and
   unauthorized access, illegal even against an attacker, and it would make
   MIRAGE malware and destroy its credibility. No taunting the attacker (see
   §Ethos).
6. **Silence is power.** The attacker who believes he succeeded is the one who
   reuses the bait, returns, and generates more evidence. The real "got ya" is
   the knock from law enforcement, not a message from us.

---

## Lifecycle

### 1. Trigger — on the act, not the suspicion
Pillar 1 flags an actor behaviorally, but deception does not fire on a fuzzy
fingerprint match. It fires on a concrete hostile action. Innocents are excluded
structurally, because they never perform that action.

### 2. Generation — keyed + mimicry + AI
Each flagged actor gets a decoy derived as, in effect,
`decoy = f(install_secret, actor_fingerprint, nonce)` via an HMAC. This is
**deterministic for a given key and actor** (so the decoy is stable if the
attacker returns) but **unpredictable without the key** (so no outsider can
recognize or forge it). The secret and the randomness drive the *selection*
among app-native candidates — never the *appearance*, which always looks native.

### 3. Delivery — only the flagged actor
Two phases:
- **Phase 1 (soft, behavioral):** the first breadcrumb is woven, conservatively,
  into responses attributed to the hostile actor. Attribution of a single
  incoming request to an actor is fuzzy (IP rotation, NAT), so this phase stays
  high-confidence and best-effort.
- **Phase 2 (hard, token-pinned):** once the actor picks up a breadcrumb he
  carries a **keyed token/cookie**. From then on delivery is exact — only the
  token-carrier gets that decoy trail. An innocent never has it; a different
  attacker carries his own, differently keyed.

The token turns fuzzy behavioral identity into hard cryptographic identity: *the
attacker tags himself.*

Per the architecture, MIRAGE (the slow path / brain) decides and generates the
decoy out-of-band; the edge (e.g. Cloudflare) serves it per request. The LLM is
never inline in the request path.

### 4. The bait — lures action, runs nothing
The signal does not depend on the attacker downloading or even opening the bait
(both are unreliable — readers block remote content by default). It depends on
the attacker **acting on the contents**:
- **fake credentials → a fake service we host** (the strongest vector), and/or
- a **unique embedded URL** ("internal backup", "admin panel") he is curious
  enough to visit.

The file on his disk does nothing. All intelligence comes from him reaching out
to our server.

### 5. Signals — the escalating-value chain
1. **Fetches the decoy from our server** → immediate, but the IP is his session
   IP (through Tor/VPN) — weak for real attribution.
2. **Opens a document that loads remote content** → a beacon, but unreliable
   (readers block external resources by default).
3. **Uses the credentials / visits the embedded URL** → the gold: he arrives at
   our fake service, typically **from a real machine** (he tests loot outside his
   opsec bubble), revealing his real origin — cryptographically tied to the
   original actor by the unique token.

### 6. Evidence — a forensic package for law enforcement
The value is not "collect data" but "collect it so it holds up as evidence."
- **Facts layer:** append-only, **hash-chained**, UTC-timestamped, signed with a
  trusted timestamp. Tamper-evident, with a documented chain of custody (which
  tool version collected what, when).
- **Analysis layer (kept separate):** behavioral linkage across IPs, the
  attribution chain (token → actor), geo/ASN context, and a plain-language
  explanation — every item labeled as inference with a confidence level.
  Over-claiming destroys credibility; facts and inference never blur.
- **Output:** one incident package per actor — a human report (PDF), a
  machine-readable bundle of the raw signed records, and a manifest of hashes to
  verify integrity. The operator hands it over as a whole.

---

## AI-generated bait (pillar 3 powers pillar 2)

Generating a believable, context-fitting decoy is exactly what an LLM is good
at. Given the learned app context, the brain generates the decoy endpoint, its
response content (a fake config, fake data, a fake file shaped like the app's
real responses), and the bait inside it — optionally tailored to what the
attacker is hunting, which makes it more enticing.

Guardrails on AI-generated bait:
- **Out-of-band only.** Generated once when the actor is flagged, then cached and
  served by the edge. Never inline in the request path.
- **Token-correct.** Output must embed the correct keyed token, or attribution
  breaks.
- **Points only at our own fake service.** Credentials and URLs never reference
  anything real.
- **No real-data leakage.** The LLM receives the app's *style and schema* as
  context, never real secret data, and its output is scanned before serving.
- **Consistent per actor.** Cached and reused within one actor's engagement, so
  the decoy behaves like a real, persistent endpoint.

---

## What we collect (all legal)
Source IPs (session IPs and, crucially, the real-origin IP at credential reuse);
precise UTC timestamps; User-Agent, HTTP headers, TLS/JA4 fingerprint;
ASN / hosting provider and whether the IP is a known VPN/Tor exit; coarse
geolocation; the full record of the hostile actions (the evidence of the
offense); the canary token and its mapping to the actor; and the behavioral
linkage that ties sessions together across IP rotation.

## Privacy (GDPR)
MIRAGE collects data about people, so in the EU/CZ the operator is the data
controller, with a lawful basis of security / legitimate interest, and must
minimize collection. Disclosure to law enforcement is a legitimate purpose. The
"only the attacker" scoping (invariant 1) is also what keeps collection
minimized and lawful — we deceive and record the hostile actor, not bystanders.

## Honest limits
- The package gives law enforcement a solid lead and sound evidence, **not a
  finished identity.** Turning an IP into a person needs their subpoena power
  over the ISP/host; we cannot and must not attempt that ourselves.
- Geo-IP and Tor/VPN mean the session IP is usually not the attacker's home; the
  credential-reuse origin and the behavioral linkage are the valuable parts.
- Whether law enforcement acts depends on jurisdiction, severity, and
  cross-border friction (the attacker is often abroad). A clean package
  maximizes the chance; it does not guarantee action.
- "Undetectable" is asymptotic: achievable is *no static signature and no bypass
  portable across targets* (every instance differs by its secret key); not
  achievable is provable undetectability against an adversary with unlimited
  probes and our source. The goal is to raise the cost of detection above the
  cost of simply being caught.

## Prerequisites
- A **learn-the-defended-app phase** that builds a model of its URL grammar,
  stack, vocabulary, and response shapes — without it, convincing decoys cannot
  be minted.
- A **per-install secret key**, generated at `docker compose up`, stored only on
  the operator's infrastructure, never committed.
- Integration with pillar 1 (actor detection) and with the edge (delivery).

## Ethos
Deception is counterintelligence: we do not tip our hand. Telling the attacker
he is caught burns the entire intelligence pipeline — he stops, burns his
infrastructure, changes TTPs, and never reuses the credentials that would have
revealed his real origin. We stay silent, collect, and let the evidence do the
talking. If an operator insists on a signal, the only legal form is a message
**served as content from our own surface** (rendered in the attacker's own
browser) and only *after* the actor has been fully milked.
