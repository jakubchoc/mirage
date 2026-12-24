# Deploying MIRAGE

MIRAGE is stdlib-only Python, so there is nothing to install and no build step.
You can run it straight from a checkout, or with Docker.

## From a checkout

```bash
python -m mirage edge --upstream http://127.0.0.1:8099 --log requests.jsonl   # the edge, in front of your app
python -m mirage watch requests.jsonl --port 8600                             # the operator console (localhost)
```

The edge faces the network; the console is the operator's own view and binds
`127.0.0.1` — never put it on a public interface.

## With Docker (one command)

```bash
cp .env.example .env     # set MIRAGE_UPSTREAM, and an LLM if you want one
docker compose up -d
```

`docker compose` reads `.env` automatically. For a quick throwaway run you can
skip the file and pass the one required value inline:

```bash
MIRAGE_UPSTREAM=http://your-app:PORT docker compose up -d
```

- **edge** — published on `:8080`, in front of your app. Put Cloudflare or your
  load balancer in front of it; it rewrites your app's own responses, so there is
  no separate MIRAGE hostname to leak.
- **console** — published on `127.0.0.1:8600` only. Open `http://127.0.0.1:8600`
  on the host (or tunnel to it over SSH). It is never exposed to the network.

Both services share two named volumes: `mirage-secret` (the per-install key that
mints decoys and watermarks — keep it, losing it rotates every mark) and
`mirage-data` (the request log the console reads).

See [installation key protection](docs/installation-key.md) for permissions,
shared-volume behavior and recovery guidance.

### The edge is in the data path

Everything MIRAGE does to traffic — marks, holds, closed paths — it does in the
edge, so the edge has to be the only way to your app: Cloudflare (or your
balancer) points at the edge, and the app accepts connections from the edge
alone. An app that is also reachable directly is not defended by any of it.

What the edge passes through, and what it does not:

- `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS`, with their bodies.
- Redirects go back to the browser exactly as your app sent them, cookies
  included. The edge never follows one itself — so a redirect your app can be
  talked into emitting cannot make the edge fetch some other address. A redirect
  your app addresses to its own internal URL is made relative.
- Responses are read whole before they are sent on. WebSockets, server-sent
  events and other long-lived streams do not pass; route those around the edge.
- Of each response the edge notes its size, how long the app took and the names
  of tell-tale patterns in it (a database error, a stack trace, …) in the request
  log. It never stores a response body, in the log or anywhere else.
- If the edge is down, the site is down. It restarts on its own under compose
  (`restart: unless-stopped`); the console can be down without affecting traffic.

### Settings

Every variable is in `.env.example` with a comment; this is the summary.

| variable | meaning | default |
| --- | --- | --- |
| `MIRAGE_UPSTREAM` | your app's base URL (required) | — |
| `MIRAGE_EDGE_BIND` | host interface the edge publishes on | `0.0.0.0` |
| `MIRAGE_WATERMARK_TTL_DAYS` | days to retain watermark mappings in the edge; `0` disables automatic deletion | `90` |
| `MIRAGE_LLM_BASE` | the model's address: an OpenAI-compatible endpoint, or the Claude Messages API (`https://api.anthropic.com/v1`) | unset (deterministic fallback) |
| `MIRAGE_LLM_MODEL` | model id at that endpoint | unset |
| `MIRAGE_LLM_KEY` | the key, if the endpoint needs one. Only the console needs it — the edge asks no model | unset |
| `MIRAGE_LLM_API` | `openai` or `anthropic`: which API the address speaks | by the address (`anthropic` for api.anthropic.com) |
| `MIRAGE_LLM_EFFORT` | `low` … `max`: how hard the model thinks (Messages API only) | the model's default |
| `MIRAGE_MODEL_CALLS_PER_HOUR` | the most questions MIRAGE asks a model in an hour, all jobs together; past it the rules decide and you are alerted. `0` asks none | `200` |
| `MIRAGE_MODEL_TOKENS_PER_HOUR` | the same ceiling in tokens (in and out) | `500000` |
| `MIRAGE_LLM_MAX_TOKENS` | cap on a generation | built-in default |
| `MIRAGE_LLM_TEMPERATURE` | sampling temperature | endpoint default |
| `MIRAGE_VERIFIER_BASE` / `_MODEL` / `_KEY` / `_API` / `_EFFORT` | run the second opinions — the false-positive verifier, and the second look at a hole an attacker found — on a different (even stronger) model | reuse `MIRAGE_LLM_*` |
| `MIRAGE_SECOND_LOOK_WAIT` | seconds an autonomous closure waits for the second agent's verdict before the rule's own check decides (0–300). A local model can need a minute or more | `20` |
| `MIRAGE_MODEL_<NAME>_BASE` / `_MODEL` / `_KEY` / `_MAX_TOKENS` / `_API` / `_EFFORT` | define a further model named `<name>` (letters and digits, up to 8 of them); which job each model does is then chosen on the console's Models page. With Docker, `docker-compose.yml` passes the `FAST` slot; copy those lines for another name | none |
| `MIRAGE_NOTIFY_WEBHOOK` | alert on every acted verdict (Slack/Discord/custom; comma-separate several) | terminal only |
| `MIRAGE_MODE` | the mode a fresh console starts in: `deterministic` (rules only), `advisor` (AI advises, you approve) or `autonomous` (AI acts; needs a model). The console's own switch overrides it and is remembered | `advisor` with a model, `deterministic` without |
| `MIRAGE_AGENT_CLOSES` | how far an agent may go when it closes a path by itself (Autonomous mode only): `attacker` — only to the attacker's addresses; `everyone` — it may also close a path for every client. MIRAGE's own hole watch never closes for everyone, whatever this says | `attacker` |
| `MIRAGE_AUTONOMY` / `MIRAGE_APPROVAL` | older way to pick the starting mode, read only when `MIRAGE_MODE` is unset: `autonomous` (without `supervised`) starts Autonomous, `supervised` starts Advisor | `advise` / `auto` |
| `MIRAGE_TRUSTED_PROXIES` | who may set `CF-Connecting-IP`: the addresses/CIDR ranges of the proxy in front of the edge, or `none` if clients connect directly. Until set, the edge slows nobody | unset (enforcement off) |
| `MIRAGE_CONSOLE_HOSTS` | extra host names the console answers to, comma-separated (it always answers to `127.0.0.1`, `localhost`, `[::1]`) | unset |

The edge prunes watermark mappings at startup and once per hour, based on the
last time a mark was served. Expired mappings cannot be used to link later
requests back to their original sessions. Set `MIRAGE_WATERMARK_TTL_DAYS=0`
before starting the edge if you need indefinite historical linkage. This does
not delete request logs, agent beacon mappings, or signed evidence packages,
and does not automatically shrink the SQLite file. Standalone commands do not
schedule cleanup.

**The mode switch** lives in the console: Deterministic, Advisor and Autonomous
at the top of every page, the active one marked. Advisor holds every
consequential move (slow, decoy, closing a path) for your button; Autonomous
acts and tells you; Deterministic asks no model and lets only the rule act.
`MIRAGE_MODE` only chooses where a fresh console starts. Whatever the mode, the
deterministic safety floor never moves — a model can de-escalate freely but can
never escalate past a confidently-hostile verdict, so a marginal signal is never
tarpitted or routed to a decoy on a model's say-so alone. See
[`docs/architecture.md`](docs/architecture.md).

The LLM backend belongs to the **console** (`watch`): the analyst, the two second
opinions, the fix writer and the decoy text, and it is where operator
notifications fire. The **edge** asks no model, so the key is not passed to the
one container that faces the internet. A local model (LM Studio, Ollama)
needs no key and no network exit — from inside the container reach it on the host
via `host.docker.internal`, e.g. `MIRAGE_LLM_BASE=http://host.docker.internal:1234/v1`.

With no LLM configured MIRAGE still runs end to end — decoys, the analyst and the
verifier fall back to deterministic output.

## Behind nginx (the usual setup)

Most servers already have nginx in front of the app. It stays. MIRAGE goes
between nginx and the app, and the only change to nginx is where `proxy_pass`
points:

```nginx
server {
    listen 443 ssl;
    server_name shop.example;
    # ... your TLS and everything else, unchanged ...

    # Behind Cloudflare: let nginx learn the visitor's address from Cloudflare only.
    # set_real_ip_from 173.245.48.0/20;      # one line per Cloudflare range
    # real_ip_header   CF-Connecting-IP;

    location /static/ { alias /srv/shop/static/; }   # nginx keeps serving what it served

    location / {
        proxy_pass http://127.0.0.1:8080;                  # was: your app. Now: the MIRAGE edge
        proxy_set_header Host $host;
        proxy_set_header CF-Connecting-IP $remote_addr;    # the one address the edge will believe
    }
}
```

```bash
export MIRAGE_TRUSTED_PROXIES=127.0.0.1    # nginx, and only nginx, may name the client
python -m mirage edge --upstream http://127.0.0.1:3000 --host 127.0.0.1 --port 8080 --log requests.jsonl
python -m mirage watch requests.jsonl --group-by ip
```

Three rules make this safe:

1. **nginx always sets `CF-Connecting-IP` itself** (`proxy_set_header` overwrites
   whatever a client sent), and `MIRAGE_TRUSTED_PROXIES` lists only the address
   nginx connects from. That is what lets the edge slow one attacker and nobody
   else. Closing a path does not depend on it.
2. **The edge listens where only nginx can reach it** — loopback (`--host
   127.0.0.1`) or a private interface. Anyone who can connect to the edge from a
   trusted address can claim any client address.
3. **The app accepts connections from the edge alone.**

MIRAGE needs nothing else from nginx: no access to its configuration, no right
to reload it, no credentials. What nginx answers by itself — the `/static/`
location above, any other upstream — never reaches the edge, so MIRAGE neither
sees it nor can close it.

What was tested (nginx 1.30, edge and app on one machine, localhost): a closed
path was refused through nginx under five spellings while other paths and the
nginx-served static file kept working; reopening took effect; a slowed address
was held while another was not; the edge logged the address nginx reported. Not
tested end to end: Cloudflare in front of nginx in front of the edge, TLS between
the hops, HTTP/2 to the upstream.

## Enforcement: when the edge slows a client

The console decides; the edge enforces. When a flagged actor is cleared for
**slow** (on its own in `auto`, after your Approve in `supervised`), the console
writes an expiring directive to `directives.db` in the `mirage-secret` volume and
the edge holds each of that client's requests for 8 seconds before it reaches
your app. The top of the console shows the mode and whether an edge is enforcing.

**It is off until you say whose word the edge may take for a client's address.**
Behind a proxy, the real client arrives in `CF-Connecting-IP`; exposed directly,
that header is whatever the client typed. So:

| your setup | set |
| --- | --- |
| Cloudflare proxy (orange cloud) straight to the edge | `MIRAGE_TRUSTED_PROXIES` = [Cloudflare's published ranges](https://www.cloudflare.com/ips/) |
| `cloudflared` tunnel or your own balancer | the address or range that connects to the edge (e.g. the tunnel container's network) |
| clients connect to the edge directly | `MIRAGE_TRUSTED_PROXIES=none` — the header is then ignored everywhere |

With it set, a `CF-Connecting-IP` from any other peer is dropped before the
session key, the log or a directive reads it, and is not forwarded to your app.
In `none` mode make sure the edge really sees client addresses: some container
setups (Docker Desktop, a userland port proxy) show every client as one gateway
address, and one address for everybody cannot be held without holding everybody.

Three things keep a hold narrow, and the console names whichever applied:

- **One address per session.** A session that blends several addresses is judged
  as a blend, so none of them is held. Run the console with `--group-by ip`
  (the `console` command in `docker-compose.yml` already does) so each address
  is judged on its own.
- **Anchored expiry.** A hold ends ten minutes after the address's last hostile
  request and is withdrawn at once if the verdict or your approval changes.
  Nothing is held for an attack that is already over.
- **Shared addresses.** If the address also shows normal traffic that is not just
  the lead-in to the attack, it is not held.

`python -m mirage edge --no-enforce` disables enforcement regardless.

## Closing a path at the edge

When a hole is being used, take the path away until the app is fixed:

```bash
docker compose exec console python -m mirage close /api/orders --minutes 30 --reason "SQL injection in ?id"
docker compose exec console python -m mirage closures --history
docker compose exec console python -m mirage reopen /api/orders
```

The edge answers that path with `503` for everyone within about half a second, under any
spelling of it (`/api/orders/`, `/API/orders`, `/%61pi/orders`, …), and leaves
every other path alone. Add `--subtree` to close a path and everything beneath
it. A closure lasts at most an hour (closing again extends it), at most 16 paths
can be closed at once, and the root cannot be closed. The console lists what is
closed, whether an edge is enforcing it, what it has turned away, and offers
**Reopen now** (and **Reopen all**); reopening takes effect just as fast.

Every closure is announced when it is made (terminal, and `MIRAGE_NOTIFY_WEBHOOK`),
whoever made it. Outside Autonomous mode nothing but you closes a path: a request
from anything else — MIRAGE itself, when it sees an attacker find a hole, or
`close --propose` — appears in the console as a proposal with **Close it** and
**Dismiss**. In Autonomous mode MIRAGE closes such a path by itself only to the
attacker who found the hole, never for everyone (README, "When an attacker finds
a hole") and only when a second look — a rule, and with a model configured a
second model that can only veto — fails to explain the finding away; `python -m mirage holes <log> --group-by ip` shows what it finds in a log. A path you reopened is not closed again by an
agent for a day, and stays listed with **Close again**.

To refuse the path only to the attacker and keep it working for everyone else,
name one of his addresses:

```bash
docker compose exec console python -m mirage close /api/orders --attacker 203.0.113.9 --reason "SQL injection in ?id"
docker compose exec console python -m mirage reopen /api/orders --attacker 203.0.113.9
```

`watch` then keeps the closure on all of him — other flagged sessions that behave
as the same actor, and any flagged address that goes after the same path — and
announces each address it adds. This reach needs the edge to know who the client
is (`MIRAGE_TRUSTED_PROXIES`, as for slowing) and the console to run with
`--group-by ip`; otherwise the closure is listed as not enforced. A new address
gets its first few requests through before it is flagged, so for a hole that must
not be touched again close the path for everyone.

Closing a path for everyone needs no `MIRAGE_TRUSTED_PROXIES`: it is the same for
every client. It does need the edge and the console to share `directives.db` (the
`mirage-secret` volume in the compose file), and it covers only traffic that
passes through the edge. It does not close a *different* path that reaches the
same code (a rewrite rule, `/api/orders.json`) — close that one too.

The console's buttons (Approve/Decline, the mode switch, Close it/Dismiss, Reopen)
accept a post only from the console's own page:
the request must be addressed to one of the console's host names, carry the
page's token, and — when a browser sends one — an `Origin` that is the console
itself. If you reach the console under another name (an SSH tunnel to a
different host name, a reverse proxy), list it in `MIRAGE_CONSOLE_HOSTS`.

## A full Cloudflare zone

The edge only needs to sit behind whatever already fronts your app. If that is a
Cloudflare tunnel, add a public hostname in the dashboard that points at the
edge's `:8080` instead of your app directly — the app's responses then carry the
marks through your real zone, WAF and caching included. That one route is the
only step MIRAGE cannot do for you.
