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

### Settings

Every variable is in `.env.example` with a comment; this is the summary.

| variable | meaning | default |
| --- | --- | --- |
| `MIRAGE_UPSTREAM` | your app's base URL (required) | — |
| `MIRAGE_EDGE_BIND` | host interface the edge publishes on | `0.0.0.0` |
| `MIRAGE_WATERMARK_TTL_DAYS` | days to retain watermark mappings in the edge; `0` disables automatic deletion | `90` |
| `MIRAGE_LLM_BASE` | an OpenAI-compatible endpoint for decoy content + the analyst | unset (deterministic fallback) |
| `MIRAGE_LLM_MODEL` | model id at that endpoint | unset |
| `MIRAGE_LLM_KEY` | bearer token, if the endpoint needs one | unset |
| `MIRAGE_LLM_MAX_TOKENS` | cap on a generation | built-in default |
| `MIRAGE_LLM_TEMPERATURE` | sampling temperature | endpoint default |
| `MIRAGE_VERIFIER_BASE` / `_MODEL` / `_KEY` | run the false-positive verifier on a different (even stronger) model | reuse `MIRAGE_LLM_*` |
| `MIRAGE_NOTIFY_WEBHOOK` | alert on every acted verdict (Slack/Discord/custom; comma-separate several) | terminal only |
| `MIRAGE_AUTONOMY` | `autonomous` lets the analyst's call drive the response; `advise` lets the rule decide and the brain only annotate | `advise` |
| `MIRAGE_APPROVAL` | `supervised` holds slow/decoy for your approval in the console; `auto` acts on its own | `auto` |
| `MIRAGE_TRUSTED_PROXIES` | who may set `CF-Connecting-IP`: the addresses/CIDR ranges of the proxy in front of the edge, or `none` if clients connect directly. Until set, the edge slows nobody | unset (enforcement off) |
| `MIRAGE_CONSOLE_HOSTS` | extra host names the console answers to, comma-separated (it always answers to `127.0.0.1`, `localhost`, `[::1]`) | unset |

The edge prunes watermark mappings at startup and once per hour, based on the
last time a mark was served. Expired mappings cannot be used to link later
requests back to their original sessions. Set `MIRAGE_WATERMARK_TTL_DAYS=0`
before starting the edge if you need indefinite historical linkage. This does
not delete request logs, agent beacon mappings, or signed evidence packages,
and does not automatically shrink the SQLite file. Standalone commands do not
schedule cleanup.

**The brain's gear selector** is these two knobs together. `advise` + `auto` is
the default (the rule acts autonomously, the analyst advises). Turn `MIRAGE_AUTONOMY`
to `autonomous` to let the brain's call drive; add `MIRAGE_APPROVAL=supervised`
to keep a human in the loop on every consequential (slow/decoy) move. Whatever
the gear, the deterministic safety floor never moves — the brain can de-escalate
freely but can never escalate past a confidently-hostile verdict, so a marginal
signal is never tarpitted or routed to a decoy on the model's say-so alone.

The LLM backend is shared: the **edge** uses it to write believable decoy
content, the **console** uses it for the analyst and the verifier, and the
console is where operator notifications fire. A local model (LM Studio, Ollama)
needs no key and no network exit — from inside the container reach it on the host
via `host.docker.internal`, e.g. `MIRAGE_LLM_BASE=http://host.docker.internal:1234/v1`.

With no LLM configured MIRAGE still runs end to end — decoys, the analyst and the
verifier fall back to deterministic output.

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
  (add it to the `console` command in `docker-compose.yml`) so each address is
  judged on its own.
- **Anchored expiry.** A hold ends ten minutes after the address's last hostile
  request and is withdrawn at once if the verdict or your approval changes.
  Nothing is held for an attack that is already over.
- **Shared addresses.** If the address also shows normal traffic that is not just
  the lead-in to the attack, it is not held.

`python -m mirage edge --no-enforce` disables enforcement regardless.

The console's Approve/Decline accept a post only from the console's own page:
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
