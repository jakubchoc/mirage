"""Optional, pluggable LLM backend — bring-your-own, used out-of-band only.

MIRAGE never puts an LLM in the request path. The brain is a slow-path helper: it
is called when an actor is flagged, to generate decoy content once, which is then
cached and served by the edge. This module is that thin seam — nothing here runs
per incoming request.

A backend is configured by environment, so no secret is committed, and speaks one
of two dialects:

  openai     any OpenAI-compatible chat endpoint ({base}/chat/completions, a
             bearer key). That covers a local model with zero cost or network
             exit (LM Studio on :1234, Ollama on :11434 — plain HTTP on
             localhost, which also sidesteps this machine's TLS interception) and
             most hosted APIs.
  anthropic  the Claude Messages API itself ({base}/messages, an x-api-key
             header). Chosen by itself when the address is api.anthropic.com, or
             by MIRAGE_LLM_API=anthropic for a gateway that speaks it. Only this
             dialect carries the effort setting (MIRAGE_LLM_EFFORT).

When nothing is configured, `from_env` returns None and callers fall back to a
deterministic decoy, so MIRAGE works with no LLM at all.

A request carries a key, so it is never followed through a redirect: the key and
the prompt go to the address the operator configured and to no other.
"""
from __future__ import annotations

import http.client
import json
import os
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from urllib.parse import urlsplit

ENV_BASE = "MIRAGE_LLM_BASE"    # e.g. http://localhost:1234/v1
ENV_MODEL = "MIRAGE_LLM_MODEL"  # e.g. qwen3-8b
ENV_KEY = "MIRAGE_LLM_KEY"      # optional key (a bearer token, or the x-api-key of the Messages API)
ENV_MAX_TOKENS = "MIRAGE_LLM_MAX_TOKENS"
ENV_TEMPERATURE = "MIRAGE_LLM_TEMPERATURE"  # optional; omitted by default; never sent in the anthropic dialect
ENV_API = "MIRAGE_LLM_API"      # openai | anthropic; unset: by the address
ENV_EFFORT = "MIRAGE_LLM_EFFORT"  # low | medium | high | xhigh | max; anthropic dialect only

OPENAI, ANTHROPIC = "openai", "anthropic"
EFFORTS = ("low", "medium", "high", "xhigh", "max")
# The version of the Messages API these requests are written for. It takes no
# sampling parameters (temperature, top_p, top_k), so none is ever sent to it.
ANTHROPIC_VERSION = "2026-10-21"
_ANTHROPIC_HOST = "api.anthropic.com"

# Generous by design: decoy content is generated out-of-band, never in the request
# path, and a reasoning model can take over a minute to answer.
_TIMEOUT_SECONDS = 180

# Required by some backends (the Messages API rejects a request without it);
# generous enough for a reasoning model's preamble plus the short JSON we ask for.
_DEFAULT_MAX_TOKENS = 4096

# More than any answer MIRAGE asks for; a backend that sends more is not read.
_MAX_REPLY_BYTES = 1_000_000


@dataclass(frozen=True)
class Reply:
    """What a backend answered, and what it says the question cost."""
    text: str
    tokens_in: int | None = None     # as the backend counted them; None when it did not say
    tokens_out: int | None = None


@dataclass(frozen=True)
class Llm:
    base_url: str
    model: str
    api_key: str | None = field(default=None, repr=False)
    max_tokens: int = _DEFAULT_MAX_TOKENS
    temperature: float | None = None
    api: str = OPENAI
    effort: str | None = None

    def complete(self, system: str, user: str) -> str | None:
        """Return the model's reply, or None if the backend cannot be reached."""
        reply = self.ask(system, user)
        return reply.text if reply is not None else None

    def ask(self, system: str, user: str) -> Reply | None:
        """The reply with the backend's own token counts — or None when it cannot
        be reached, answers something unreadable, or declines to answer."""
        try:
            request = self._request(system, user)
            with _opener().open(request, timeout=_TIMEOUT_SECONDS) as response:
                raw = response.read(_MAX_REPLY_BYTES + 1)
            if len(raw) > _MAX_REPLY_BYTES:
                return None
            return self._read(json.loads(raw))
        except urllib.error.HTTPError as error:
            error.close()          # an error status, or a redirect that is not followed
            return None
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError,
                http.client.HTTPException):
            return None

    def complete_bounded(self, system: str, user: str, *,
                         timeout: float = 30, response_bytes: int = 65536) -> str | None:
        """Bound response size and disable redirects/proxies for the agent path.

        The operator must supply and validate the trusted destination before this
        call. The socket timeout is not a hard end-to-end execution deadline.
        """
        if (type(response_bytes) is not int or not 1 <= response_bytes <= 65536
                or type(timeout) not in (int, float) or not 0 < timeout <= 120):
            raise ValueError("invalid bounded transport limits")
        try:
            request = self._request(system, user)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            with opener.open(request, timeout=timeout) as response:
                raw = response.read(response_bytes + 1)
            if len(raw) > response_bytes:
                return None
            reply = self._read(json.loads(raw))
            return reply.text if reply is not None else None
        except urllib.error.HTTPError as error:
            error.close()
            return None
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError,
                http.client.HTTPException):
            return None

    def _request(self, system: str, user: str) -> urllib.request.Request:
        base = self.base_url.rstrip("/")
        headers = {"Content-Type": "application/json"}
        if self.api == ANTHROPIC:
            payload: dict = {"model": self.model, "max_tokens": self.max_tokens,
                             "messages": [{"role": "user", "content": user}]}
            if system:
                payload["system"] = system
            if self.effort in EFFORTS:
                payload["output_config"] = {"effort": self.effort}
            headers["anthropic-version"] = ANTHROPIC_VERSION
            if self.api_key:
                headers["x-api-key"] = self.api_key
            url = f"{base}/messages"
        else:
            payload = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "max_tokens": self.max_tokens,
            }
            if self.temperature is not None:
                payload["temperature"] = self.temperature
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            url = f"{base}/chat/completions"
        return urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")

    def _read(self, body: dict) -> Reply | None:
        usage = body.get("usage")
        usage = usage if type(usage) is dict else {}
        if self.api == ANTHROPIC:
            # A model that declines says so here, with HTTP 200; that is no answer.
            if body.get("stop_reason") == "refusal":
                return None
            text = "".join(block["text"] for block in body["content"]
                           if type(block) is dict and block.get("type") == "text" and type(block.get("text")) is str)
            counts = _count(usage.get("input_tokens")), _count(usage.get("output_tokens"))
        else:
            text = body["choices"][0]["message"]["content"]
            counts = _count(usage.get("prompt_tokens")), _count(usage.get("completion_tokens"))
        if type(text) is not str or not text:
            return None
        return Reply(text, *counts)


def _count(value) -> int | None:
    return value if type(value) is int and 0 <= value < 10 ** 9 else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a key or context to an unapproved destination.
        return None


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect())


def api_for(base_url: str, declared: str | None = None) -> str:
    """Which dialect an address speaks: what the operator declared, else the
    Messages API for Anthropic's own address and the OpenAI-compatible one for
    everything else."""
    word = str(declared or "").strip().lower()
    if word in (OPENAI, ANTHROPIC):
        return word
    try:
        host = urlsplit(base_url).hostname or ""
    except ValueError:
        host = ""
    return ANTHROPIC if host.lower() == _ANTHROPIC_HOST else OPENAI


def effort_from(text: str | None) -> str | None:
    word = str(text or "").strip().lower()
    return word if word in EFFORTS else None


def from_env(env: Mapping[str, str] = os.environ) -> Llm | None:
    """Build a backend from the environment, or None if none is configured."""
    base_url = env.get(ENV_BASE)
    model = env.get(ENV_MODEL)
    if not base_url or not model:
        return None
    max_tokens = int(env.get(ENV_MAX_TOKENS) or _DEFAULT_MAX_TOKENS)
    temperature = env.get(ENV_TEMPERATURE)
    return Llm(base_url, model, env.get(ENV_KEY), max_tokens,
               float(temperature) if temperature else None,
               api=api_for(base_url, env.get(ENV_API)), effort=effort_from(env.get(ENV_EFFORT)))
