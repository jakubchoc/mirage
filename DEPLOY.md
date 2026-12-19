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

### Settings

| variable | meaning | default |
| --- | --- | --- |
| `MIRAGE_UPSTREAM` | your app's base URL (required) | — |
| `MIRAGE_EDGE_BIND` | host interface the edge publishes on | `0.0.0.0` |
| `MIRAGE_LLM_BASE` | an OpenAI-compatible endpoint for decoy content + the analyst | unset (deterministic fallback) |
| `MIRAGE_LLM_MODEL` | model id at that endpoint | unset |
| `MIRAGE_LLM_KEY` | bearer token, if the endpoint needs one | unset |

A local model (LM Studio, Ollama) needs no key and no network exit. From inside
the container reach it on the host via `host.docker.internal`, e.g.
`MIRAGE_LLM_BASE=http://host.docker.internal:1234/v1`.

With no LLM configured MIRAGE still runs end to end — decoys and the analyst fall
back to deterministic output.

## A full Cloudflare zone

The edge only needs to sit behind whatever already fronts your app. If that is a
Cloudflare tunnel, add a public hostname in the dashboard that points at the
edge's `:8080` instead of your app directly — the app's responses then carry the
marks through your real zone, WAF and caching included. That one route is the
only step MIRAGE cannot do for you.
