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

import json
import os
import urllib.request
from dataclasses import dataclass

ENV_BASE = "MIRAGE_LLM_BASE"    # e.g. http://localhost:1234/v1
ENV_MODEL = "MIRAGE_LLM_MODEL"  # e.g. qwen3-8b
ENV_KEY = "MIRAGE_LLM_KEY"      # optional bearer token

# Generous by design: decoy content is generated out-of-band, never in the request
# path, and a reasoning model can take over a minute to answer.
_TIMEOUT_SECONDS = 180


@dataclass(frozen=True)
class Llm:
    base_url: str
    model: str
    api_key: str | None = None

    def complete(self, system: str, user: str) -> str | None:
        """Return the model's reply, or None if the backend cannot be reached."""
        request = urllib.request.Request(
            f"{self.base_url.rstrip('/')}/chat/completions",
            data=json.dumps({
                "model": self.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "temperature": 0.8,
            }).encode(),
            headers=self._headers(),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=_TIMEOUT_SECONDS) as response:
                body = json.loads(response.read())
            return body["choices"][0]["message"]["content"]
        except (OSError, ValueError, KeyError, IndexError):
            return None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers


def from_env() -> Llm | None:
    """Build a backend from the environment, or None if none is configured."""
    base_url = os.environ.get(ENV_BASE)
    model = os.environ.get(ENV_MODEL)
    if not base_url or not model:
        return None
    return Llm(base_url, model, os.environ.get(ENV_KEY))
