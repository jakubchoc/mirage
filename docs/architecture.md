# Architecture — where MIRAGE sits, who decides, and how you undo it

This page is the map: which process touches traffic, what it is allowed to do to
it, who gets to decide, and what an operator can always count on. It describes
what runs today and says where something is not built yet.

## Where it sits

MIRAGE is a layer in the data path, **behind** whatever already terminates your
traffic. Nothing you run today has to go away:

```
 visitors
    |
 Cloudflare / CDN          optional — TLS at the edge of the internet, DDoS, caching
    |
 nginx (yours)             stays — TLS, virtual hosts, static files, rate limits, redirects
    |    proxy_pass
 MIRAGE edge               new — one stdlib-Python reverse proxy; the only MIRAGE process
    |                            that touches a request
 your application

 MIRAGE watch              beside the path, not in it — reads the edge's request log,
 (console on 127.0.0.1)    decides, and hands the edge short-lived instructions
```

The one change to an existing server is one line of nginx: `proxy_pass` points at
the edge instead of at the app (the tested configuration is in
[DEPLOY.md](../DEPLOY.md#behind-nginx-the-usual-setup)). An administrator makes
that change once, by hand. After that **MIRAGE never touches nginx**: it holds no
nginx credentials, cannot edit its configuration and cannot reload it, so there
is nothing of that kind to steal from a MIRAGE install.

Two consequences worth knowing before you rely on it:

- **Only what passes through the edge is defended.** A `location` nginx answers
  by itself (static files, another upstream) never reaches MIRAGE, so MIRAGE
  neither sees it nor can close it. The app must also accept connections from the
  edge alone — an app reachable around the edge is not defended by any of this.
- **If the edge is down, the proxied part of the site is down.** The console
  (`watch`) can be down without affecting traffic; whatever it had already
  instructed still expires on time, because the edge checks expiry itself.

MIRAGE can also run with no edge at all — `watch` pointed at nginx's own access
log. Then it detects and explains, and can act on nothing. A connector that would
act *through* nginx (write one include file, ask for a reload) is not built.

## Two processes, one seam

| | `mirage edge` | `mirage watch` |
| --- | --- | --- |
| role | carries decisions out | makes them |
| in the request path | yes | no — a slow model or a crashed console never delays a request |
| faces | nginx (bind it to loopback or a private interface) | the operator only: `127.0.0.1`, never a public interface |
| reads | requests; the seam | the edge's request log; the seam |
| writes | the request log; a heartbeat ("an edge is enforcing") | instructions into the seam |

The seam is one SQLite file, `~/.mirage/directives.db`, created owner-only and
refused if it is a symlink or belongs to someone else. It carries exactly three
kinds of instruction, each with an expiry and each re-validated by the edge as
untrusted input (an unknown kind, a non-canonical path, the root, or anything
past a cap is ignored):

| instruction | effect at the edge | who is affected | ends |
| --- | --- | --- | --- |
| `slow_client` | holds each request from one address for 8 s before the app sees it | that address | ten minutes after its last hostile request |
| `block_path` | answers one path `503` without contacting the app | everyone, that path only | at most 60 minutes, or on reopen |
| `block_subtree` | the same for a path and everything beneath it | everyone, that subtree only | at most 60 minutes, or on reopen |

That table is the complete list of what MIRAGE can do to traffic, besides weaving
its own marks (decoys, watermarks) into responses. It cannot change your app,
your nginx, your firewall or anything on a client's machine. The edge re-reads
the seam every half second, so an instruction — and its withdrawal — takes effect
in about that long.

## Who decides — three modes

One switch sets how much MIRAGE does without you. The console shows the three
modes at the top of every page, the active one marked, each with a sentence
saying what it does; one click switches (guarded like every console write,
announced as an alert, remembered across restarts).

| | Deterministic | Advisor | Autonomous |
| --- | --- | --- | --- |
| in one line | rules only | AI advises, you decide | AI decides and acts |
| analyst, verifier, per-attacker agents | rule-based only; no model is asked | a model writes the assessment and the second opinion | the same, and its call drives the response |
| slowing / decoying an attacker | the rule acts by itself on a confirmed attacker | held until you press **Approve** | acts by itself |
| closing a path | only you | a request becomes a **proposal**; you press **Close it** | an agent may close without asking |
| needs a model | no | no (falls back to rules for the advice) | yes — the button is disabled without one |

Deterministic is a smaller MIRAGE on purpose: detection, the rule-based graded
response, decoys and your own levers — no model-written analysis, no model-run
verification, no agents. The mode governs **decisions**; filler text for decoys
that the edge asks a configured model to write is not a decision and is not
switched off by it (leave `MIRAGE_LLM_*` unset to call no model anywhere).

Whatever the mode, the **safety floor does not move**: a model can talk the
response down freely, but nothing escalates past a verdict the deterministic
detector is confident about.

A fresh `watch` starts in the mode you last chose in the console; failing that,
`MIRAGE_MODE` (`deterministic` | `advisor` | `autonomous`); failing that,
Advisor when a model is configured and Deterministic when none is. Autonomous is
never a default — it has to be asked for — and without a model it falls back to
Advisor. (The older `MIRAGE_AUTONOMY` / `MIRAGE_APPROVAL` are still read, as a
way to pick the starting mode.)

## Closing a path: three promises

Closing a path takes it away from everyone, honest visitors included. That is why
it is bounded (60 minutes, 16 paths, never the root) and why these three things
hold regardless of mode and regardless of who closed it.

**1. Nothing is closed without you knowing.** Every closure is announced the
moment it exists — to the terminal, and to your webhook when
`MIRAGE_NOTIFY_WEBHOOK` is set — and stays listed at the top of the console, on
the Vulnerabilities page and in `python -m mirage closures` until it ends. The
announcer reads the seam itself rather than trusting the code that wrote to it,
so a closure made by another process, or by a future agent, is announced the same
way. A proposal is announced too, saying in words that nothing is closed.

**2. You can undo it at once.** **Reopen now** (per path) and **Reopen all** in
the console, or `python -m mirage reopen <path>` / `reopen --all`. The edge stops
refusing within about half a second. If you do nothing, the closure ends by
itself — also when the console is down.

**3. Your word stands.** A path you reopened, or a proposal you dismissed, is not
closed or proposed again by an agent for 24 hours, even in Autonomous mode and
even while the attack continues. The console keeps the path listed with a **Close
again** button, so the switch works in both directions for you — and only for
you.

What may close a path, exactly:

| who | how | when it closes |
| --- | --- | --- |
| the operator | `python -m mirage close <path>` | at once |
| the operator | **Close it** / **Close again** on a proposal in the console | at once |
| anything else | `Closures.request()` — the single door | Autonomous: at once. Otherwise: files a proposal, closes nothing |

The console can reopen any closed path, but it can close **only a path that is
already proposed**, named by the proposal's id — never a path typed into a form.
So a forged or tricked request to the console cannot choose what gets closed.

> **Not built yet.** The door and its rules are built and tested; the agent that
> recognizes "this attacker found a hole", has it verified, and walks through the
> door is not. Today a request arrives from `python -m mirage close <path>
> --propose` (which always proposes) or from you. So in Autonomous mode nothing
> closes a path by itself yet — the mode already governs slowing and decoying.

## The Vulnerabilities page

`/vulnerabilities` in the console collects every path that is closed, proposed,
reopened by you, or was closed earlier, and for each one says:

- **why** — the reason given when it was closed or proposed, and by whom;
- **how it was found** — the flagged actors that sent requests to that path, from
  which address, in which attack mode, sample requests, and what the app answered;
- **what the closure did** — how many requests from how many addresses it turned
  away, and whether an edge is really enforcing it (an unenforced closure is
  labelled as still open);
- **a suggested fix** — chosen by rule from the class of attack observed, with
  CWE / ATT&CK references. It is not an analysis of your code and says so;
- the same **Reopen now**, **Close it**, **Close again** and **Dismiss** buttons.

"How it was found" is drawn from the traffic `watch` currently holds, so a path
closed by hand before any attack shows a reason and no finder.

## Why reading this code does not help an attacker

- **No secret is in the repository.** Marks are keyed with a per-install key
  (`~/.mirage/secret.key`); knowing how a mark is built does not let anyone forge
  or recognise one.
- **A closed path has no second spelling.** Routers disagree about whether
  `/api/orders/`, `/API/orders`, `/%61pi/orders` or `/x/../api/orders` are the
  same route. The edge refuses a request when *any* plausible reading of it is the
  closed path (`mirage/paths.py`), so knowing the comparison only tells an
  attacker that every variant is refused.
- **A client cannot name its own address.** The edge believes `CF-Connecting-IP`
  only from addresses listed in `MIRAGE_TRUSTED_PROXIES`; from anyone else the
  header is dropped. Undeclared, the edge slows nobody.
- **The seam is local.** Instructions are written to a file only the MIRAGE user
  can write; the edge validates every row anyway.
- **The console is not a public surface.** It binds `127.0.0.1`; every write
  needs the right `Host`, the page's own per-process token, and (when a browser
  sends one) an `Origin` that is the console itself.
- **MIRAGE cannot be turned into the weapon cheaply.** Closing a path is a
  denial of that path, so the obvious abuse is to provoke closures. The bounds are
  the answer: an agent closes by itself only in the one mode you opted into, never
  the root, never more than 16 paths, never longer than an hour, never a path you
  reopened — and every closure is in front of you with the undo button.

## Honest limits

- A closure is exact. A *different* path that reaches the same code (a rewrite
  rule, `/api/orders.json`, `/v2/api/orders`) stays open until it is closed too.
- The first seconds of an attack run at full speed: detection, then a hand-over
  of a couple of seconds.
- Responses are read whole before they are sent on; WebSockets and other
  long-lived streams do not pass through the edge.
- Slowing works per address, so an attacker spread across many addresses is
  flagged but not held, and an address that also shows normal traffic (a NAT) is
  deliberately left alone.
- Tested: nginx 1.30 → edge → app on localhost, and (earlier) a real Cloudflare
  zone → edge. Cloudflare → nginx → edge together, TLS between the hops and
  HTTP/2 upstream have not been tested end to end.
