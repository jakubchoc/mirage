"""Optional, pluggable LLM backend — bring-your-own, used out-of-band only.

MIRAGE never puts an LLM in the request path. The brain is a slow-path helper: it
is called when an actor is flagged, to generate decoy content once, which is then
cached and served by the edge. This module is that thin seam — nothing here runs
per incoming request.

The backend is any OpenAI-compatible chat endpoint, configured by environment so
no secret is committed. That covers a local model with zero cost or network exit
(LM Studio on :1234, Ollama on :11434 — plain HTTP on localhost, which also
sidesteps this machine's TLS interception) as well as a hosted API. When nothing
is configured, `from_env` returns None and callers fall back to a deterministic
decoy, so MIRAGE works with no LLM at all.
"""
from __future__ import annotations

import http.client
import json
import os
import urllib.request
from dataclasses import dataclass, field

ENV_BASE = "MIRAGE_LLM_BASE"    # e.g. http://localhost:1234/v1
ENV_MODEL = "MIRAGE_LLM_MODEL"  # e.g. qwen3-8b
ENV_KEY = "MIRAGE_LLM_KEY"      # optional bearer token
ENV_MAX_TOKENS = "MIRAGE_LLM_MAX_TOKENS"
ENV_TEMPERATURE = "MIRAGE_LLM_TEMPERATURE"  # optional; omitted by default

# Generous by design: decoy content is generated out-of-band, never in the request
# path, and a reasoning model can take over a minute to answer.
_TIMEOUT_SECONDS = 180

# Required by some OpenAI-compatible backends (Anthropic's endpoint rejects a
# request without it); generous enough for a reasoning model's preamble plus the
# short JSON we ask for.
_DEFAULT_MAX_TOKENS = 4096


@dataclass(frozen=True)
class Llm:
    base_url: str
    model: str
    api_key: str | None = field(default=None, repr=False)
    max_tokens: int = _DEFAULT_MAX_TOKENS
    temperature: float | None = None

    def complete(self, system: str, user: str) -> str | None:
        """Return the model's reply, or None if the backend cannot be reached."""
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
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/chat/completions",
            data=json.dumps(payload).encode(),
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
                body = json.loads(response.read())
            return body["choices"][0]["message"]["content"]
        except (OSError, ValueError, KeyError, IndexError):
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
        try:
            request = urllib.request.Request(
                f"{self.base_url.rstrip('/')}/chat/completions",
                data=json.dumps(payload).encode(),
                headers=self._headers(), method="POST",
            )
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            with opener.open(request, timeout=timeout) as response:
                raw = response.read(response_bytes + 1)
            if len(raw) > response_bytes:
                return None
            body = json.loads(raw)
            content = body["choices"][0]["message"]["content"]
            return content if type(content) is str else None
        except (OSError, ValueError, KeyError, IndexError, TypeError, RecursionError,
                http.client.HTTPException):
            return None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers



class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a bearer token or context to an unapproved destination.
        return None


def from_env() -> Llm | None:
    """Build a backend from the environment, or None if none is configured."""
    base_url = os.environ.get(ENV_BASE)
    model = os.environ.get(ENV_MODEL)
    if not base_url or not model:
        return None
    max_tokens = int(os.environ.get(ENV_MAX_TOKENS) or _DEFAULT_MAX_TOKENS)
    temperature = os.environ.get(ENV_TEMPERATURE)
    return Llm(base_url, model, os.environ.get(ENV_KEY), max_tokens,
               float(temperature) if temperature else None)
