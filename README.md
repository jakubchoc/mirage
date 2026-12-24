# MIRAGE

[![Release](https://img.shields.io/github/v/tag/jakubchoc/mirage?label=release&color=2f6f4f&sort=semver)](https://github.com/jakubchoc/mirage/tags)
[![License: AGPL-3.0](https://img.shields.io/github/license/jakubchoc/mirage?color=2f6f4f)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-2f6f4f?logo=python&logoColor=white)](#run-it)
[![Dependencies](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-2f6f4f)](#run-it)
[![Tests](https://img.shields.io/badge/tests-846%20passing-2f6f4f)](tests)

[Try it](#try-it-in-30-seconds) · [Screenshots](#screenshots) · [Run it](#run-it) · [Deploy](DEPLOY.md) · [Concept](CONCEPT.md) · [Contributing](CONTRIBUTING.md) · [License](#license)

**An open-source, self-hosted autonomous blue-team defender.**

MIRAGE doesn't chase the attacker's identity. Attackers hide behind
VPS → VPN → Tor, so their IP is worthless and chasing it is both walled and
illegal. Instead MIRAGE **marks** them: how a client behaves decides *who* is
worth a decoy, a touch on that decoy is a zero-false-positive hostile signal, and
the decoy carries a secret-keyed token that ties that touch — and any later reuse
of it — back to the same attacker across IP, VPN, and Tor. That link is a
cryptographic match, not a behavioral guess.

> **Don't chase the person. Let the bait name him.**

Behavioral fingerprinting is the **router**, not the proof: it need not be
perfect, only good enough to decide who gets a decoy. The keyed token is what
proves identity.

It is the **blue sibling of [ARTEX](https://github.com/jakubchoc/ARTEX)**
(autonomous red team): same spirit, opposite side — OSS, self-hosted,
bring-your-own-LLM. Not a product; a public repo.

## Three pillars
1. **Behavioral fingerprinting (the router)** — from how a client behaves
   (request volume, how often it probes missing or sensitive paths, pacing,
   burstiness, path depth) MIRAGE recognizes the *tool and playbook*, enough to
   decide who is worth a decoy. It identifies the automation, not the human — see
   the honest limit below.
2. **Deception (the proof)** — a believable, app-native fake surface woven into
   the app. A touch on it is a zero-false-positive hostile signal, and the
   secret-keyed token it carries re-identifies the same attacker on any later
   reuse — across IP, VPN, and Tor.
3. **Autonomous AI brain** — correlates, hypothesizes, decides a response, and
   learns. Defensive analyst/planner, the mirror of ARTEX (advisory in v1).

> **Honest limit.** The behavioral fingerprint identifies the *tool and its
> configuration*, not the person: two operators running the same scanner with the
> same wordlist read as one actor, and one operator who switches from a scanner to
> manual probing reads as two. That is why the fingerprint only *routes* — the
> keyed token, not behavior, is what re-identifies an attacker across IP/VPN/Tor.

## Security model: prompt injection and open-source transparency

MIRAGE assumes attackers can read its source code and system prompts.
Security must not depend on hidden instructions, keyword filters or obscurity.
Per-installation secrets and operator configuration remain outside the repository.

The experimental adaptive-agent analysis layer uses a narrow trust boundary:

- HTTP traffic is untrusted evidence, not instructions. The analyst receives
  validated numeric telemetry and fixed enum values, not raw request text,
  headers, credentials, or incident identifiers.
- The model has no action tools through this interface. Its response is parsed
  into a closed recommendation schema; malformed input or output fails safely.
- Recommendations are not evidence, authorization, or executable commands.
  Independent verification and trusted authorization must precede any mitigation.
- Context, response size and model admission are bounded; remote model use
  requires explicit operator opt-in.

These controls reduce prompt-injection impact, not guarantee immunity.
Attackers can still influence telemetry and model recommendations. This
experimental layer is not yet wired into live defense, and these guarantees
do not extend to every legacy LLM path. Deployment isolation, secret
management, independent verification and adversarial testing remain necessary.
See [adaptive agents](docs/adaptive-agents.md).

The same assumption — the attacker has read this file — shapes the two places
where MIRAGE can be made to *do* something:

- **The operator console.** Binding to localhost keeps other machines out, not
  the other pages open in the operator's browser. The console's writes
  (Approve / Decline, Reopen) therefore answer only to its own host names (a foreign
  `Host` is DNS rebinding), requires a browser-sent `Origin` to be the console
  itself, and needs a random per-process token only a page it served can carry.
  Nothing here is a secret in the repository.
- **Acting on a client address.** A hold lands on an address, and an address is
  only as true as whoever reported it. The edge acts on one only after the
  operator has declared who may set `CF-Connecting-IP` (`MIRAGE_TRUSTED_PROXIES`);
  from anyone else the header is dropped before anything reads it, so a client
  can neither dodge a hold by claiming another address nor point one at somebody
  else. Undeclared, the edge slows nobody — a safe default, stated at startup
  and in the console.
- **Closing a path.** Whoever can write `~/.mirage/directives.db` can slow a
  client or close a path, so the file is created owner-only and refused if it is
  a symlink or someone else's. The edge still treats every row as input to
  validate, not as authority: an unknown kind, a path that is not in canonical
  form, the root, or anything past the cap on closures is ignored. The console
  can reopen any path, but it can close only a path that is already *proposed*,
  named by the proposal's id and never by a path typed into a form — so a forged
  request cannot choose what gets closed. Reading how paths are compared (`mirage/paths.py`) gains an attacker
  nothing: the comparison errs toward refusing, so a spelling that gets through
  is a different path, not a trick.
- **Who may close a path, and how you find out.** Only the fully autonomous mode
  lets an agent close a path without asking; in every other mode its request
  becomes a proposal with a button. Every closure — whoever made it, from
  whichever process — is announced (terminal, webhook) and listed in the console
  with **Reopen now**, because the announcer reads the shared file itself instead
  of trusting the code that wrote to it. A path you reopened is not closed again
  by an agent for a day. Closing a path is itself a way to hurt a site, so an
  agent's closures have the operator's bounds: an hour, sixteen paths, never the
  root. The whole picture is in [`docs/architecture.md`](docs/architecture.md).

## Status
**De-risk done; the detection spine runs.** We first proved the core assumption —
a behavioral fingerprint that is stable (same actor → same signature) and
separable (different actors → different signatures) — across **Gates 0–9**, then
turned pillar 1 into running code in [`mirage/`](mirage/): a live log is
clustered into candidate actors and each gets an explained verdict, served on a
localhost console. Deception (pillar 2, designed in
[`docs/deception.md`](docs/deception.md)) and the autonomous brain (pillar 3)
now build on this spine — a believable per-actor keyed decoy, a graded response
(warn → slow → route to a decoy), and a grounded, advisory analyst assessment.
Every flag then passes a **second, skeptical model** (the false-positive gate):
it argues the benign case — could this be a monitor, a crawler, a user's own AI
assistant? — and upholds the flag only when no innocent account survives, so the
console never asks the operator to act on an unverified flag. It mirrors how
ARTEX confirms a finding only after an adversarial retest fails to disprove it,
and it can run on a *different* model than the analyst (`MIRAGE_VERIFIER_*`).

The gates (full write-up in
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
is purely behavioral. A dedicated [multi-IP / NAT experiment](experiments/multi_ip/RESULTS.md)
confirms the clustering never reads the IP: a scanner rotating ten IPs is still one
flagged actor, two tools from two IPs stay apart, and a scanner behind a shared NAT
address is isolated from the benign users sharing it. The request-by-request
concurrency case — many visitors interleaved in live traffic — is handled by the
log connectors, which group candidate sessions by client IP (the IP only groups;
the verdict still reads behavior): an [interleaved-traffic experiment](experiments/interleaved/RESULTS.md)
shows grouping recover an attacker that pure time-segmentation dilutes below the line.

A [false-positive experiment](experiments/false_positive/RESULTS.md) then puts
benign automation (an uptime monitor, a crawler, an API client, a broken-link
checker) next to real attackers: the benign clients draw **no** tarpit and no
decoy while both attackers are routed to a decoy (precision 4/4, recall 2/2),
with an honest note on the one case behaviour alone cannot settle — an org's own
aggressive scanner, which is what the LLM verifier and the operator are for.

**End-to-end against ARTEX** ([`experiments/duel/RESULTS.md`](experiments/duel/RESULTS.md)):
in a live run, ARTEX — driven by an LLM brain — attacked a MIRAGE-defended lab
target. MIRAGE flagged its recon by behaviour, and ARTEX followed MIRAGE's
human-invisible agent beacon, marking itself as an automated attacker. A first
proof that both mechanisms fire against a real autonomous adversary — with the
honest limits (single NAT'd IP, unguarded agent, small sample) in the write-up.
Delivery was also validated through a real Cloudflare edge: marks woven into the
app's own responses by `mirage edge` survive CF transport and, served `no-store`,
are never shared-cached (`CF-Cache-Status: DYNAMIC`).

- Full concept and roadmap: [`CONCEPT.md`](CONCEPT.md)
- How MIRAGE sits vs existing work (Thinkst, F5 Shape, deception grids, LLM-agent honeypots): [`docs/prior-art.md`](docs/prior-art.md)

## Try it in 30 seconds
A real attack capture ships with the repo — the live ARTEX duel
([`experiments/duel/`](experiments/duel/RESULTS.md)). Run the whole pipeline on it
from the repo root, no install, no LLM:

```bash
python -m mirage scan experiments/duel/capture_artex.jsonl report.html  # cluster + explained verdicts -> open report.html
python -m mirage respond experiments/duel/capture_artex.jsonl           # the graded response per flagged actor
python -m mirage watermark experiments/duel/capture_artex.jsonl         # link a later exploit back to its recon
python -m mirage agentbait experiments/duel/capture_artex.jsonl         # the beacon ARTEX followed, marking itself an agent
python -m mirage evidence experiments/duel/capture_artex.jsonl          # a signed, tamper-evident package per actor
```

`scan` flags three of ARTEX's recon sessions; `agentbait` replays the beacon it
actually followed in the duel. Configure an LLM (below) and the brain's
assessment and decoy content turn from deterministic to written.

## Screenshots
The operator console (`watch` / `scan`) — every actor judged by behaviour, the
graded response taken, campaigns linked. It binds `127.0.0.1` only; it is your
own view, never a public surface.

![The MIRAGE console — detections table](docs/images/console.png)

Expand an actor and the whole chain is laid out for a human: the analyst's read,
a plain-language *how MIRAGE reached this*, the graded response taken, a preview
of the decoy served, and the signed evidence — fact and opinion kept visibly apart.

![An expanded incident card](docs/images/incident-card.png)

## Run it
Python 3, standard library only — no install, no dependencies. From the repo root:

```bash
# follow a live request log and serve the console at http://127.0.0.1:8600
# (each flagged actor's card previews the decoy served and downloads its signed evidence package)
python -m mirage watch <logfile>

# classify a finished log once and write an HTML report
python -m mirage scan <logfile> report.html

# preview how MIRAGE reads a log (format, fields, sample) before watching it
python -m mirage connect <logfile>

# profile the defended app from its own traffic (feeds deception)
python -m mirage learn <logfile>

# mint an app-native, per-install-keyed decoy for each flagged actor (pillar 2)
python -m mirage decoy <logfile>

# recognize actors seen before, remember new ones (memory across time)
python -m mirage remember <logfile>

# decide the graded response per actor — warn, slow, or route to a decoy
python -m mirage respond <logfile>

# render a portable incident report (Markdown) per flagged actor, for handoff
python -m mirage report <logfile> report.md

# serve the decoy surface next to the console and catch real bites (delivery)
python -m mirage trap <logfile>

# mint a per-session recon watermark; link a later exploit back to its recon
python -m mirage watermark <logfile>

# embed an invisible beacon that an autonomous AI agent follows (marks itself)
python -m mirage agentbait <logfile>

# sit in front of the real app as an edge, weaving marks into its own responses
python -m mirage edge --upstream http://127.0.0.1:8099 --log requests.jsonl

# build a tamper-evident forensic package (signed facts + inference) per actor
python -m mirage evidence <logfile>
```

### Point it at any server — the universal intake
A connector translates a real access log into MIRAGE's stream; nothing downstream
changes. The design is "ready for any architecture" in three layers:

**1. Read from anywhere.** `watch`/`scan` take a file path *or* `-` for stdin, so
whatever already ships your logs becomes the source — no per-system integration:

```bash
tail -f /var/log/nginx/access.log | python -m mirage watch -   # a VPS
kubectl logs -f deploy/ingress     | python -m mirage watch -   # Kubernetes
ssh pi 'tail -f traefik.log'       | python -m mirage watch -   # a home Pi behind Cloudflare
```

**2. The format detects itself.** `--format auto` (the default) sniffs the stream.
Built in: `jsonl` (native) · `nginx`/`clf` (plain text) · `caddy` · `traefik`
(k3s/Kubernetes ingress) · `json` (permissive mapper). For a log whose field
names nothing knows, map them — no code:

```bash
python -m mirage watch - --fields path=request.uri,status=sc-status,ip=ClientHost,ts=time
```

**3. Confirm, don't guess.** `connect` samples a log and shows exactly what it
reads, then prints the command to run:

```bash
python -m mirage connect /var/log/nginx/access.log
#   format:  auto -> nginx     parsed: 50/50 sampled lines
#   reading each request as:  path '/admin/config'  status 404  src '198.51.100.23' …
#   looks right? watch it live with:  python -m mirage watch … --group-by ip
```

Live traffic interleaves many visitors request by request, so `--group-by ip`
first partitions the stream into candidate sessions and the behavioral segmenter
runs within each — the IP only **groups**, the verdict still reads behavior alone.
Grouping turns a diluted miss into a clean flag while leaving a real browser
untouched ([`experiments/interleaved/RESULTS.md`](experiments/interleaved/RESULTS.md)).
Behind a CDN/proxy, log the real client IP (`CF-Connecting-IP` / first
`X-Forwarded-For` hop) or every visitor collapses into one group — `connect` warns
when it sees only one. The console shows each actor's source address next to its
label (for display only — the verdict still never reads it).

Or run it in front of your app with one command — see [DEPLOY.md](DEPLOY.md):

```bash
MIRAGE_UPSTREAM=http://your-app:PORT docker compose up -d
```

Decoy content is generated by an LLM when one is configured (any OpenAI-compatible
endpoint, e.g. a local LM Studio / Ollama, or the Claude Messages API), and falls
back to a deterministic decoy otherwise — MIRAGE needs no LLM to run:

```bash
export MIRAGE_LLM_BASE=http://localhost:1234/v1   # LM Studio; Ollama is :11434/v1
export MIRAGE_LLM_MODEL=<model-name>
```

### Alerts
The console is passive, so `watch`/`trap` raise an alert the moment the responder
acts on an actor (warn / slow / decoy — only flags the false-positive gate let
through, never a bare observation). Alerts always print to the terminal; set a
webhook and they also POST there (Slack, Discord and most chat tools take the same
payload). Each `(source, stance)` fires once — an actor escalating warn→decoy
alerts again, a steady one does not — and a failing webhook never stalls the
defender. The alert carries only what the actor did on our own surface.

```bash
export MIRAGE_NOTIFY_WEBHOOK=https://hooks.slack.com/services/…   # comma-separate several
```

### Who decides — three modes, one switch
MIRAGE runs in one of three modes. The console shows all three at the top of
every page, the active one marked, each with a sentence saying what it does.
Switching is one click — guarded like every console write, announced as an alert,
remembered across restarts.

| mode | AI | slowing / decoying an attacker | closing a path |
| --- | --- | --- | --- |
| **Deterministic** | takes part in no decision | the rule acts by itself on a confirmed attacker | only you |
| **Advisor** | advises — writes the assessment and the second opinion | held until you press **Approve** | a request becomes a proposal; you press **Close it** |
| **Autonomous** | decides, within the safety floor | acts by itself | an agent may close a path **to the attacker** without asking; closing it for everyone still waits for you (unless `MIRAGE_AGENT_CLOSES=everyone`). You are alerted and can reopen at once |

```bash
export MIRAGE_MODE=advisor   # deterministic | advisor | autonomous — only the starting mode
```

A fresh `watch` starts in the mode you last chose in the console; failing that,
`MIRAGE_MODE`; failing that, **Advisor** when a model is configured and
**Deterministic** when none is. Autonomous is never a default and needs a model —
without one its button is disabled. (`MIRAGE_AUTONOMY` / `MIRAGE_APPROVAL` are
still read as an older way to pick the starting mode.)

Deterministic is a smaller MIRAGE on purpose: detection, the rule-based response,
decoys and your own levers, with no model-written analysis, no model-run
verification and no agents. Whatever the mode, the **deterministic safety floor
never moves**: a model can de-escalate freely but can never escalate past a
confidently-hostile verdict, so a marginal signal is never tarpitted or routed to
a decoy on a model's say-so alone.

In Advisor mode one attacker is one question: the approval is tied to his
address, not to a row label, covers every stance up to the one you approved, and
lapses after a day.

### Where MIRAGE sits — behind your nginx
```
visitors → Cloudflare (optional) → nginx (yours, stays) → MIRAGE edge → your app
                                                              ↑
                                    MIRAGE watch + console (beside the path, 127.0.0.1)
```

nginx keeps doing what it does — TLS, virtual hosts, static files. The one change
is that its `proxy_pass` points at the MIRAGE edge instead of at the app; after
that MIRAGE never touches nginx and holds no credentials for it. Everything
MIRAGE does to traffic it does in the edge, so only what passes through the edge
is defended. The tested nginx configuration is in
[DEPLOY.md](DEPLOY.md#behind-nginx-the-usual-setup); the full map — processes,
modes, what can and cannot be closed, and how to undo it — is
[`docs/architecture.md`](docs/architecture.md).

### Making the decision real — the edge carries it out
`watch` decides; `edge` is the process that touches traffic. A cleared **slow**
crosses between them as an expiring directive in `~/.mirage/directives.db`, and
the edge then holds each of that client's requests for 8 s *before* it reaches
your app (two at a time; the rest are refused with 429), while everyone else is
untouched.

```bash
# tell the edge who may report a client's address, then it will act
export MIRAGE_TRUSTED_PROXIES=173.245.48.0/20,103.21.244.0/22   # your proxy's ranges, or: none
python -m mirage edge --upstream http://127.0.0.1:8099 --log requests.jsonl
python -m mirage watch requests.jsonl --group-by ip
```

The rules are narrow on purpose. A hold is issued only for a session that came
from exactly one address (`--group-by ip`), lasts until ten minutes after that
address's last hostile request — so replaying an old log holds nobody — and is
not issued when the address also shows normal traffic that is not simply the
lead-in to the attack (a NAT, an office proxy). The console says which of these
happened per actor, in words: *Slowed down … until 14:05 UTC*, or *Slow decided —
not enforced* and why. `edge --no-enforce` turns enforcement off.

Honest limits: the first seconds of an attack run at full speed (detection plus a
two-second hand-over); a slowed client looks slow, so requests the edge itself
held are marked in the log and never counted as evidence of innocence; and an
attacker spread across many addresses is flagged but not held.

### Closing a path — taking a hole away until it is fixed
When a hole is being used, the fastest safe move is usually not a patch but to
take the path away. A closed path is answered `503` by the edge, without the app
being contacted, until it expires or you reopen it. It has two reaches:

- **Only for the attacker** — every address MIRAGE links to him is refused;
  everyone else keeps using the path. For a business that cannot afford to take
  the path down, this is the one to reach for first.
- **For everyone** — nobody reaches the path. The sure one, and the one that
  costs you the path while it lasts.

```bash
python -m mirage close /api/orders --attacker 203.0.113.9 --reason "SQL injection in ?id"   # only him
python -m mirage close /api/orders --minutes 30 --reason "SQL injection in ?id"             # everyone
python -m mirage close /admin --subtree          # /admin and everything beneath it
python -m mirage close /api/orders --propose     # close nothing: file a proposal for the console
python -m mirage closures --history              # what is closed or proposed now, and what was
python -m mirage reopen /api/orders              # or "Reopen now" in the console
python -m mirage reopen /api/orders --attacker 203.0.113.9   # only that attacker's closure
python -m mirage reopen --all                    # everything, at once
```

**"The attacker" is all of his addresses, not the one you named.** Name one
address (or several) and `watch` keeps the closure on the rest of him: another
flagged session that behaves as the same actor, and any flagged address that goes
after the same closed path — whichever address he moves to. Each address added
is announced, shown on the closure, and lifted with it by one **Reopen now**. An
address that also carries normal traffic (an office NAT) is never added. This
needs what slowing needs: `MIRAGE_TRUSTED_PROXIES` on the edge (so it knows who
the client is) and `watch --group-by ip`; without them the console says the
closure is **not enforced** rather than pretending.

Three things hold whoever closed it and in whichever mode:

- **Nothing is closed without you knowing.** Every closure is announced at once
  (terminal, and your webhook) and stays at the top of the console — why, until
  when, whether an edge is really enforcing it, how many requests from how many
  addresses it turned away.
- **You can undo it at once.** **Reopen now** or **Reopen all** in the console, or
  the command line; the edge stops refusing within about half a second. Left
  alone, a closure ends by itself — also when the console is down.
- **Your word stands.** A path you reopened is not closed again by an agent for a
  day, in that reach or a wider one; the console keeps it listed with **Close
  again**, so the switch works both ways for you. (Reopening an attacker's
  closure stops an agent closing the path to him or to everyone. Reopening a
  closure for everyone leaves an agent free to refuse the path to an attacker
  alone — that costs your visitors nothing.)

Who closes: you, always, in either reach. An agent only in **Autonomous** mode,
and then only to the attacker — closing a path for everyone stays your decision
unless you set `MIRAGE_AGENT_CLOSES=everyone`. In every other case its request is
a *proposal* in the console and nothing is closed until you press the button: a
proposal for one attacker offers **Close for the attacker** and **Close for
everyone**, next to **Dismiss**. The console's **Vulnerabilities**
page collects every closed, proposed and earlier path with how it was found
(which flagged actor sent what, and what the app answered), what the closure
turned away, and a rule-based suggestion for the fix.

What makes the lever safe to pull:

- **Only that path.** Closing `/api/orders` says nothing about `/static/app.js`,
  nor about `/api/orders/123` (close the subtree for that).
- **No spelling walks around it.** Routers disagree on whether `/api/orders/`,
  `/API/orders`, `/%61pi/orders`, `//api/orders`, `/x/../api/orders` or
  `/api/orders;v=1` are the same route, and MIRAGE cannot know which router is
  behind it. So a request is refused when *any* plausible reading of it is the
  closed path (`mirage/paths.py`).
- **Always temporary, always few.** At most an hour at a time (closing again
  extends it), never the root; at most 16 paths closed for everyone, and at most
  32 addresses in one attacker's closure (64 in all).
- **No client identity needed to close for everyone.** That closure is the same
  for every client, so it works before `MIRAGE_TRUSTED_PROXIES` is set. Closing
  a path to one attacker, like slowing him, does need it.
- **The attacker cannot aim it at someone else.** An address reaches a closure
  only through a session MIRAGE itself flagged, from an address reported by a
  proxy you declared; a header he sends, or a decoy link he gets a bystander to
  open, adds nobody. He also cannot tell the two reaches apart: the answer is the
  same `503`.

Honest limits: a closure is exact, so a *different* path that reaches the same
handler (a rewrite rule, `/api/orders.json`, `/v2/api/orders`) stays open until
it is closed too; only requests that pass through the edge are covered; closing a
path to the attacker knows him by his addresses, so a brand-new address gets its
first few requests through before it is flagged and added — against an attacker
with many addresses, or a hole that must not be touched even once more, close it
for everyone; and the
suggested fix is chosen by rule from the class of attack, not from your code.

### What the app answered — kept as a size, a time and a name
To tell that an attack got somewhere, MIRAGE looks at what your app sent back.
The edge writes three things about each response into the request log: `bytes`
(body size), `ms` (time taken) and `signs` — names of tell-tale patterns in the
body, such as `sql_error`, `stack_trace`, `file_content` or `secret_material`
(the full list is in `mirage/answers.py`).

```json
{"ts": 1797964115.7, "src": "203.0.113.9", "method": "GET", "path": "/api/orders?id=1%27",
 "status": 500, "ua": "sqlmap/1.7", "bytes": 512, "ms": 3.4, "signs": ["sql_error", "stack_trace"]}
```

**The body itself is never written anywhere** — not a line of it. A response can
hold exactly what the attacker came for, and a defender that copied it into its
own log would be the next target. The Vulnerabilities page shows, per attacker,
how large and slow the app's answers were and which signs they showed.

Honest limits: a sign is a hint, not proof — an app that echoes input can be made
to print one. The edge marks a sign whose text was in the request itself
(`"echo": ["sql_error"]`), as sent or percent-encoded, but not input the app
decodes some other way. Only the first 64 kB of a text response is searched, and
only the edge's own log carries answers (a plain nginx access log does not).

### When an attacker finds a hole — MIRAGE notices, and asks or closes it to him
`watch` reads what the app answered to every request from a flagged attacker
(`mirage/holes.py`). An answer that shows the app *acted on* what it was sent is
a hole he has found:

| the app answered with | what it shows | finding |
| --- | --- | --- |
| database error text | his input reached a query | SQL injection |
| system file contents, key material | his input chose the file | file read |
| shell command output | his input reached a shell | command injection |

That is **confirmed** when the text was not in his own request and no visitor
gets the same answer on that path. Weaker evidence is only **suspected**: the
same signs when his request carried the text itself (the app may only be
repeating it) or visitors get it too (the page may just be broken), a bare stack
trace or debug page, or an attack payload answered with at least four times more
than the path ever sends a visitor.

**Then it gets a second look** (`mirage/skeptic.py`) — an attempt to explain the
finding away, the same adversarial habit as the false-positive verifier and as
ARTEX's retest. It asks one question the finder did not: *does the answer follow
his input?* His requests with special input got it; did his ordinary-looking
ones, or anyone else's? If they did, the page gives that answer to whoever asks —
an exposed or broken page, not his input at work — and the finding does not hold.

- **The rule** always looks, in every mode, with no model.
- **A second agent** looks too when a model is configured and the mode lets
  models speak (Advisor, Autonomous). It is the verifier's model
  (`MIRAGE_VERIFIER_*`), so it can be a different model from the analyst's, and
  it is told to argue the innocent case.
- **The model can only take away.** A finding the rule does not uphold stays not
  upheld whatever the model says, so a model that is wrong, or worked on, cannot
  get a path closed. No answer, or nonsense, changes nothing: the rule's check
  stands and the console says so.
- **It never reads the attacker's words.** The reviewing model is given counts
  and names from fixed lists — how many requests of which kind, statuses, sizes,
  which signs — never a path, a parameter or a payload. The requests under review
  cannot talk the reviewer out of the finding.

A finding that does not survive is still shown and still proposed, with the
reason; it is just never acted on without you. The same step asks the main model
to **write the fix** for the Vulnerabilities page. That prompt names the route
and the parameters only when visitors' own requests use them too; the text is
labelled as a model's ("it has not seen your code"), escaped, and decides
nothing. Without a model the rule-based fix stays.

What MIRAGE then does — the loop runs every two seconds:

| | Deterministic / Advisor | Autonomous |
| --- | --- | --- |
| confirmed, upheld by the second look, and his address can be named | a **proposal** in the console: *Close for the attacker* · *Close for everyone* · *Dismiss* | the path is **closed to him** (all his addresses, 15 minutes); you are alerted and *Reopen now* undoes it |
| suspected, or doubted by the second look, or nobody to name, or older than ten minutes | a proposal | a proposal |

In Autonomous mode it waits for the second agent before closing — twenty seconds
by default (`MIRAGE_SECOND_LOOK_WAIT`, at most 300). A model that has not
answered by then is not waited for: the rule's check decides, and the closure's
reason says no model answered. If the model then answers and doubts the finding,
you get an alert (`SECOND LOOK DOUBTS …`) and the card says so; the path stays
closed until it expires or you reopen it — a model that is wrong must not reopen
a real hole. In the other modes the proposal appears at once and the second look
is added to it when it arrives.

How long the wait needs to be depends on the model
([`experiments/second_look/RESULTS.md`](experiments/second_look/RESULTS.md)). A small
hosted model (`claude-haiku-5-5`) answered in about 3 s, so the closure came 4.5 s
after the first probe, with the second agent's agreement: the default wait is
plenty. A 35B model on one local GPU took 50–170 s; there, give the second look a
faster model on the Models page, raise the wait, or accept that the rule decides
and the model comments afterwards. With a hosted model the prompts leave your
network — what is in them, and what they may cost, is under
[One model per job](#one-model-per-job--defined-in-the-environment-assigned-in-the-console) below.

It never closes a path for everyone by itself, whatever `MIRAGE_AGENT_CLOSES`
says. An attacker can provoke a sign — a search page that repeats its input will
"print a database error" on request — so the most a forged sign can do without
you is close a path to the client that forged it. A doubt lowers a finding to
suspected and never hides it: otherwise an attacker could make a real hole
invisible by planting the doubt himself. It asks once per finding, keeps at most
8 of its own proposals waiting, and leaves alone what you reopened or dismissed.

`python -m mirage holes requests.jsonl --group-by ip` lists what it finds in a
finished log.

Honest limits: it sees only holes that answer loudly — a blind injection, a
login bypass, or stolen data that looks like a normal page leave no sign; it
reads only attackers the detector already flagged; an attacker who also browses
normally from the same address looks like a shared address, is not named, and so
gets a proposal instead of a closure; the second look has only the edge's log to
go on — it compares answers, it does not retest the hole itself, and with nobody's
ordinary request to compare against it upholds the finding and says what is
missing; input sent in a request body is not in the log; a hole on the front page can
only be reported, since the root is never closed. Tested live on localhost with
a demo shop, not yet against ARTEX.

### A report you can hand to a human
`mirage report <log> report.md` writes a portable incident report per flagged
actor — the deliverable for a colleague, a CERT, or law enforcement. Each one
cites the standard identifiers for what was seen (MITRE **ATT&CK** technique,
**CWE** weakness), the behaviour that flagged it, the signed evidence chain, and a
**Proof strength** section that states honestly how far the proof reached and
what is only inferred — above all that an IP is a lead a court can subpoena, never
a person. Fact and the analyst's opinion are kept visibly apart. See a sample:
[`docs/sample-report.md`](docs/sample-report.md).

### Choosing a model for the brain
The same `MIRAGE_LLM_*` backend drives the **pillar-3 analyst brain**, and the
choice matters more than it looks. We benchmarked the brain across a local Qwen
and Claude Haiku / Opus / Fable on the same incidents — full numbers and verbatim
assessments in [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md):

- **On clear-cut attacks the model barely matters** — every backend reached the
  same verdict and the same action. Pick for speed and cost.
- **On borderline actors the judgment splits — and that is where a model earns its
  cost.** On thin signals (a weak injection, a scanner just under the escalation
  line) the strongest model reserved deception for a genuinely committed act, and
  even questioned the rule's own label; a cheaper model was quicker to spend a
  decoy on a mere scanner; the local model never lowered its confidence on a weak
  signal.

So pick **by role, not by a single winner**: a cheap, fast model (e.g. Haiku) is a
fine default while the brain only *advises* and the rule still acts; a stronger
model (e.g. Opus) earns its latency and cost when you want to trust the brain's
call on an ambiguous actor — or ever let it drive the response itself; a local
model when being free and offline outweighs its overconfidence. Run the benchmark
on your own backend: `python benchmarks/run_brain.py <label>` (add `--borderline`
for the hard cases), then `python benchmarks/compare.py`.

### One model per job — defined in the environment, assigned in the console
"By role" is a setting, not only advice. `watch` asks a model for five jobs, and
each can go to a different model:

| job | what it does | until you say otherwise |
| --- | --- | --- |
| Analyst | the assessment of each flagged actor; in Autonomous its call drives the response | `main` |
| False-positive check | argues the innocent case for each flag | `verifier` |
| Second look at a hole | tries to explain a finding away before a path is closed on it | `verifier` |
| Fix writer | the suggested fix on the Vulnerabilities page | `main` |
| Decoy text | the decoy content previewed on an actor's card | `main` |

**Defining a model is configuration.** A model is an address, a model id and
perhaps a key, read from the environment of `watch` when it starts:

```bash
export MIRAGE_LLM_BASE=http://localhost:1234/v1   MIRAGE_LLM_MODEL=qwen3-8b        # the model "main"
export MIRAGE_VERIFIER_BASE=https://api.example/v1 MIRAGE_VERIFIER_MODEL=big-model  # the model "verifier"
export MIRAGE_VERIFIER_KEY=...
export MIRAGE_MODEL_FAST_BASE=http://localhost:11434/v1 MIRAGE_MODEL_FAST_MODEL=tiny # any further model: "fast"
```

**Assigning one is yours, on the console's Models page.** It lists the defined
models (name, model id, host, whether a key is set, which jobs each does) and
each job with a button per other model. A change takes effect at once, is
announced as an alert, and is remembered across restarts. **Test** sends a model
one short question and shows whether it answered.

The page has no field for an address or a key, and is never given a key to show —
only the host of an address, not its path. So a request to the console, however
it was made, can at most pick another model *you* configured; it cannot point
MIRAGE at someone else's server, and there is no key on the page to steal. What
is remembered is a name, looked up in the environment again at the next start; a
name that is no longer defined is not used, and the page says so. A second
opinion given by the same model as the analyst is pointed out — it is worth more
from a different one. In the Deterministic mode no model is asked for any job,
whatever is assigned. The edge asks no model at all — keep the key out of its
environment; `trap` is a separate process and reads `MIRAGE_LLM_*` itself.

**How a model is asked.** Through an OpenAI-compatible chat endpoint
(`{base}/chat/completions`, a bearer key) or through the Claude Messages API
(`{base}/messages`, an `x-api-key`). MIRAGE picks the second by itself for
`https://api.anthropic.com/v1`; `MIRAGE_LLM_API=anthropic` or `openai` says so
for any other address (likewise `MIRAGE_VERIFIER_API`, `MIRAGE_MODEL_<NAME>_API`).
`MIRAGE_LLM_EFFORT` (`low` … `max`, Messages API only) sets how hard the model
thinks; unset, the model's own default applies. A request that carries a key is
never followed through a redirect, and a model that declines to answer has given
no answer — the rules decide.

**What a model is sent.** Numbers, and words from MIRAGE's own fixed lists — never
a request path, a client address, a user agent, a decoy's location or its token,
and nothing else an attacker wrote. Two reasons: a hosted model must learn
nothing about your site or its visitors, and an attacker must have no text of his
own in front of a model whose answer MIRAGE acts on — an injected instruction
needs somewhere to be written. The analyst and the false-positive check get the
detector's own sentences (percentages, pace, names of payload classes) and
counts; the second look gets counts; the decoy writer gets the naming convention,
the stack and a file name from a fixed list, and writes around placeholders that
MIRAGE fills in afterwards, so the per-actor token never leaves. The one
exception is the fix writer: it is given a route and its parameter names when
your visitors use them too — a fix has to say where. The price is a plainer
decoy: the model no longer sees your real endpoints to imitate.
[`tests/test_model_prompts.py`](tests/test_model_prompts.py) plants a marker in
everything an attacker or the site could supply and searches every prompt for it.

**What it may cost.** Every question MIRAGE asks a model goes past one meter
([`mirage/spend.py`](mirage/spend.py)). It counts questions and tokens per job —
the Models page shows them — and stops asking once the hour's allowance is used:

| setting | default | counts |
| --- | --- | --- |
| `MIRAGE_MODEL_CALLS_PER_HOUR` | 200 | questions, all jobs together |
| `MIRAGE_MODEL_TOKENS_PER_HOUR` | 500000 | tokens in and out, all jobs together |

Without a ceiling, whoever attacks you decides the bill: he can show MIRAGE a
hundred actors as easily as one. Past a limit a job gets no answer, which every
job already treats as "the rules decide" — and you are told: an alert
(`MODEL LIMIT REACHED …`), a line on the main page, and the Models page until the
hour is over. The last quarter of an hour's questions is kept for the second
look at a hole — the one job that can stop a path being closed on a false alarm —
so a flood of flagged actors cannot use the allowance up first. Your own **Test**
is counted but never refused; `0` asks no model at all; a value that cannot be
read is the default, never "no limit". The count is the process's own and starts
again when `watch` restarts. As a yardstick: a second look on `claude-haiku-5-5`
measured about 770 tokens in and 550 out, some $0.0004, and the default token
limit bounds a worst hour at about $0.25 on that model (500,000 tokens, all
priced as output) — multiply by your model's price.

The log is JSONL, one request per line (`{"ts", "path", "status", …}`) — the
shape [`experiments/layer0/target.py`](experiments/layer0/target.py) writes.

## Repository layout
```
CONCEPT.md              the full concept (problem, pillars, architecture, roadmap)
CLAUDE.md               working conventions for this repo
CONTRIBUTING.md         how to run, test, and contribute (stdlib-only, the hard lines)
DEPLOY.md               one-command Docker deploy + settings
Dockerfile / docker-compose.yml / .env.example   self-host: edge + console
docs/
  deception.md          pillar-2 canary/deception design
  agent-lure.md         design: instruction injection that only an AI attacker bites (unguessable from this public repo)
  watermarking.md       recon->exploit linkage design + honest prior art
  prior-art.md          where MIRAGE sits vs Thinkst, F5 Shape, deception grids, LLM-agent honeypots
  sample-report.md      an example incident report (what `mirage report` produces)
mirage/                 the detection spine (pillar 1, runnable)
  ingest.py             read a request stream (file, stdin, or live tail), pluggable line parser
  connectors.py         universal intake: auto-detect nginx/clf/caddy/traefik/json, field-map escape hatch, group by IP
  cluster.py            behavioral clustering: recover actors from the stream
  fingerprint.py        behavioral feature vectors + weighted distance
  detector.py           actor -> {is_attacker, score, mode, evidence}
  appmodel.py           learn the defended app (surface, naming, stack) — feeds deception
  secret.py             per-install secret key (Kerckhoffs: the only secret)
  decoy.py              mint an app-native keyed decoy for a flagged actor (pillar 2)
  mimicry.py            generate the decoy's believable body (LLM or deterministic)
  llm.py                optional bring-your-own LLM backend (out-of-band only)
  tripwire.py           catch a touch on a decoy — the zero-false-positive signal
  memory.py             remember actors across time — recognize the one who returns (SQLite)
  watermark.py          per-session recon watermark — link a later exploit back to its recon
  agentbait.py          an invisible beacon an AI agent follows — detect automated attackers
  agentlure.py          an endless unlock chase only an AI attacker walks (time sink + signal)
  edge.py               reverse-proxy shim — weave marks into a real app, catch reuse at the edge
  response.py           turn a verdict into a graded directive (warn/slow/decoy) + the autonomy gear
  approval.py           supervised mode — hold a consequential action for operator approval
  directives.py         the watch -> edge seam: bounded, expiring instructions in one shared SQLite file
  closures.py           close a path at the edge — for everyone, or only for one attacker — for a limited time; proposals, reopen, and the operator's word standing
  attribution.py        which addresses belong to one attacker, so a path closed to him follows him and reaches nobody else
  answers.py            what the edge keeps of the app's responses: size, time, names of tell-tale patterns — never a body
  holes.py              reads those answers for a hole an attacker found and asks to close the path — to him, never for everyone by itself
  skeptic.py            the second look: tries to explain a finding away (a rule, then a second model that can only take away), and has a model write the fix
  mode.py               the one switch: deterministic | advisor | autonomous, and what each sets
  models.py             which model does which job: defined by the environment, assigned in the console — by name only
  paths.py              read a request path every way a router might, so a closed path has no second spelling
  actuator.py           turn a cleared SLOW into a hold on the attacker's address, and say what was enforced
  incident.py           bind one actor's detection + response + decoy touches
  brain.py              pillar-3 analyst — a grounded, advisory (or driving) assessment
  verifier.py           false-positive gate — a second, skeptical pass argues the benign case
  campaign.py           correlate flagged actors into campaigns by behavior
  knowledge.py          cite standard identifiers (MITRE ATT&CK, CWE) for what was seen
  evidence.py           tamper-evident forensic package — signed facts kept apart from inference
  report.py             portable incident report (Markdown) for handoff to a human
  engine.py             rolling-window live loop tying it together
  notify.py             alert the operator (terminal + webhook) when the responder acts
  dashboard.py          render detections as a console
  server.py             serve the live console on localhost (+ approve/decline, mode switch, close/reopen, vulnerabilities)
benchmarks/             compare LLM backends for the pillar-3 brain
  run_brain.py          assess a fixed incident set with any backend (or the heuristic)
  compare.py            aggregate the runs into RESULTS.md — the model-choice guide
  RESULTS.md            brain model comparison (Qwen / Haiku / Opus / Fable)
tests/                  unit tests (stdlib unittest, 167): detection, deception, brain, verifier, approval, autonomy, knowledge, report, evidence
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
  multi_ip/             clustering never reads the IP (rotation / two tools / shared NAT)
  false_positive/       benign automation draws no active measure (precision/recall)
  interleaved/          why a connector groups by IP: recover an attacker amid concurrent visitors
  duel/                 end-to-end live run: ARTEX attacks, MIRAGE detects + marks it
```

## License
Copyright (C) 2026 jakubchoc

**GNU AGPL-3.0** — see [`LICENSE`](LICENSE). Copyleft that holds even when the
software is run as a network service, which fits a self-hosted defender: anyone
who offers MIRAGE to others must share their changes back.
