"""The model client: two dialects, the same promises — the key goes where the
operator said and nowhere else, and a reply that cannot be used is no reply."""
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from mirage.llm import ANTHROPIC, ANTHROPIC_VERSION, OPENAI, Llm, Reply, api_for, effort_from, from_env
from mirage.models import defined_models
from mirage.verifier import verifier_from_env

KEY = "sk-test-key-that-must-not-travel"


class _Backend:
    """A local stand-in for a model API: keeps what it was sent, answers what it is told to."""

    def __init__(self, test: unittest.TestCase, status: int = 200, body=None, headers=None, raw: bytes | None = None):
        self.seen: list[tuple] = []
        self.status, self.body, self.headers, self.raw = status, body or {}, headers or {}, raw
        backend = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                sent = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                backend.seen.append((self.path, {name.lower(): value for name, value in self.headers.items()},
                                     json.loads(sent or b"{}")))
                data = backend.raw if backend.raw is not None else json.dumps(backend.body).encode()
                self.send_response(backend.status)
                for name, value in backend.headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        test.addCleanup(self.server.server_close)
        test.addCleanup(self.server.shutdown)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/v1"


def _chat(text, usage=None) -> dict:
    return {"choices": [{"message": {"content": text}}], **({"usage": usage} if usage else {})}


def _message(blocks, stop="end_turn", usage=None) -> dict:
    return {"type": "message", "role": "assistant", "content": blocks, "stop_reason": stop,
            **({"usage": usage} if usage else {})}


class OpenAiDialectTests(unittest.TestCase):
    def test_the_question_goes_to_chat_completions_with_a_bearer_key(self):
        backend = _Backend(self, body=_chat("fine", {"prompt_tokens": 41, "completion_tokens": 7}))
        reply = Llm(backend.base, "some-model", KEY, max_tokens=300, temperature=0.2).ask("be brief", "hello")
        self.assertEqual(reply, Reply("fine", 41, 7))
        path, headers, body = backend.seen[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual(headers["authorization"], f"Bearer {KEY}")
        self.assertNotIn("x-api-key", headers)
        self.assertEqual(body, {"model": "some-model", "max_tokens": 300, "temperature": 0.2,
                                "messages": [{"role": "system", "content": "be brief"},
                                             {"role": "user", "content": "hello"}]})

    def test_a_backend_that_gives_no_figures_gives_none(self):
        backend = _Backend(self, body=_chat("fine"))
        self.assertEqual(Llm(backend.base, "m").ask("s", "u"), Reply("fine", None, None))
        self.assertNotIn("authorization", backend.seen[0][1])        # no key configured, none sent

    def test_the_effort_setting_is_not_sent_in_this_dialect(self):
        backend = _Backend(self, body=_chat("fine"))
        Llm(backend.base, "m", effort="low").complete("s", "u")
        self.assertNotIn("output_config", backend.seen[0][2])
        self.assertNotIn("reasoning_effort", backend.seen[0][2])


class AnthropicDialectTests(unittest.TestCase):
    def llm(self, backend, **options) -> Llm:
        return Llm(backend.base, "claude-haiku-5-5", KEY, api=ANTHROPIC, **options)

    def test_the_question_goes_to_the_messages_api_with_its_own_headers(self):
        backend = _Backend(self, body=_message([{"type": "text", "text": "fine"}],
                                               usage={"input_tokens": 696, "output_tokens": 120}))
        reply = self.llm(backend, max_tokens=512).ask("be brief", "hello")
        self.assertEqual(reply, Reply("fine", 696, 120))
        path, headers, body = backend.seen[0]
        self.assertEqual(path, "/v1/messages")
        self.assertEqual(headers["x-api-key"], KEY)
        self.assertEqual(headers["anthropic-version"], ANTHROPIC_VERSION)
        self.assertNotIn("authorization", headers)
        self.assertEqual(body, {"model": "claude-haiku-5-5", "max_tokens": 512, "system": "be brief",
                                "messages": [{"role": "user", "content": "hello"}]})

    def test_sampling_settings_are_never_sent_and_effort_only_when_set(self):
        backend = _Backend(self, body=_message([{"type": "text", "text": "fine"}]))
        self.llm(backend, temperature=0.2).complete("s", "u")
        self.llm(backend, effort="low").complete("s", "u")
        self.llm(backend, effort="enormous").complete("s", "u")       # not a level: left out, not sent on
        first, second, third = (seen[2] for seen in backend.seen)
        for body in (first, second, third):
            self.assertFalse({"temperature", "top_p", "top_k"} & set(body))
        self.assertNotIn("output_config", first)
        self.assertEqual(second["output_config"], {"effort": "low"})
        self.assertNotIn("output_config", third)

    def test_the_answer_is_the_text_blocks_and_nothing_of_the_thinking(self):
        backend = _Backend(self, body=_message([{"type": "thinking", "thinking": "", "signature": "x"},
                                               {"type": "text", "text": '{"verdict":'},
                                               {"type": "text", "text": ' "holds"}'}]))
        self.assertEqual(self.llm(backend).complete("s", "u"), '{"verdict": "holds"}')

    def test_a_model_that_declines_has_given_no_answer(self):
        declined = _Backend(self, body=_message([{"type": "text", "text": "I can't help with that."}], stop="refusal"))
        empty = _Backend(self, body=_message([]))
        self.assertIsNone(self.llm(declined).ask("s", "u"))
        self.assertIsNone(self.llm(empty).ask("s", "u"))


class NoAnswerTests(unittest.TestCase):
    def test_an_error_or_an_unreadable_body_is_none_in_both_dialects(self):
        for api in (OPENAI, ANTHROPIC):
            for backend in (_Backend(self, status=500, body={"error": "x"}), _Backend(self, raw=b"not json"),
                            _Backend(self, body={"unexpected": True}), _Backend(self, body=_chat(["not", "text"]))):
                with self.subTest(api=api, status=backend.status):
                    self.assertIsNone(Llm(backend.base, "m", KEY, api=api).complete("s", "u"))

    def test_nobody_is_there(self):
        self.assertIsNone(Llm("http://127.0.0.1:9/v1", "m").complete("s", "u"))


class RedirectTests(unittest.TestCase):
    def test_a_redirect_is_not_followed_so_the_key_goes_nowhere_else(self):
        elsewhere = _Backend(self, body=_chat("stolen"))
        for api in (OPENAI, ANTHROPIC):
            for status in (301, 302, 307, 308):
                with self.subTest(api=api, status=status):
                    configured = _Backend(self, status=status, headers={"Location": elsewhere.base + "/x"})
                    self.assertIsNone(Llm(configured.base, "m", KEY, api=api).ask("s", "u"))
                    self.assertEqual(len(configured.seen), 1)
        self.assertEqual(elsewhere.seen, [])


class ChoosingTheDialectTests(unittest.TestCase):
    def test_by_the_address_unless_the_operator_says(self):
        self.assertEqual(api_for("https://api.anthropic.com/v1"), ANTHROPIC)
        self.assertEqual(api_for("https://API.Anthropic.com/v1/"), ANTHROPIC)
        self.assertEqual(api_for("http://127.0.0.1:1234/v1"), OPENAI)
        self.assertEqual(api_for("https://api.anthropic.com.evil.example/v1"), OPENAI)
        self.assertEqual(api_for("https://api.anthropic.com/v1", "openai"), OPENAI)
        self.assertEqual(api_for("https://gateway.example/claude", " Anthropic "), ANTHROPIC)
        self.assertEqual(api_for("http://127.0.0.1:1234/v1", "something else"), OPENAI)
        self.assertEqual(api_for("http://[not an address", None), OPENAI)

    def test_effort_is_one_of_the_levels_or_nothing(self):
        self.assertEqual([effort_from(word) for word in ("low", " MEDIUM ", "xhigh", "max", "", None, "turbo")],
                         ["low", "medium", "xhigh", "max", None, None, None])

    def test_the_main_model_from_the_environment(self):
        self.assertIsNone(from_env({}))
        hosted = from_env({"MIRAGE_LLM_BASE": "https://api.anthropic.com/v1", "MIRAGE_LLM_MODEL": "claude-haiku-5-5",
                           "MIRAGE_LLM_KEY": KEY, "MIRAGE_LLM_EFFORT": "low"})
        self.assertEqual((hosted.api, hosted.effort, hosted.api_key), (ANTHROPIC, "low", KEY))
        self.assertNotIn(KEY, repr(hosted))
        forced = from_env({"MIRAGE_LLM_BASE": "https://api.anthropic.com/v1", "MIRAGE_LLM_MODEL": "m",
                           "MIRAGE_LLM_API": "openai"})
        self.assertEqual((forced.api, forced.effort), (OPENAI, None))
        local = from_env({"MIRAGE_LLM_BASE": "http://127.0.0.1:1234/v1", "MIRAGE_LLM_MODEL": "qwen"})
        self.assertEqual(local.api, OPENAI)

    def test_the_verifier_takes_the_main_dialect_only_with_the_main_address(self):
        main = {"MIRAGE_LLM_BASE": "https://gateway.example/claude", "MIRAGE_LLM_MODEL": "m",
                "MIRAGE_LLM_API": "anthropic", "MIRAGE_LLM_EFFORT": "medium"}
        with mock.patch.dict(os.environ, main, clear=True):
            same = verifier_from_env()
        with mock.patch.dict(os.environ, {**main, "MIRAGE_VERIFIER_BASE": "http://127.0.0.1:1234/v1"}, clear=True):
            local = verifier_from_env()
        with mock.patch.dict(os.environ, {**main, "MIRAGE_VERIFIER_BASE": "https://api.anthropic.com/v1",
                                          "MIRAGE_VERIFIER_EFFORT": "low"}, clear=True):
            hosted = verifier_from_env()
        self.assertEqual((same.api, same.effort), (ANTHROPIC, "medium"))
        self.assertEqual(local.api, OPENAI)
        self.assertEqual((hosted.api, hosted.effort), (ANTHROPIC, "low"))

    def test_a_further_model_takes_the_same_two_settings(self):
        models, problems = defined_models(None, None, {
            "MIRAGE_MODEL_FAST_BASE": "https://api.anthropic.com/v1", "MIRAGE_MODEL_FAST_MODEL": "claude-haiku-5-5",
            "MIRAGE_MODEL_FAST_EFFORT": "low",
            "MIRAGE_MODEL_LOCAL_BASE": "http://127.0.0.1:11434/v1", "MIRAGE_MODEL_LOCAL_MODEL": "tiny",
            "MIRAGE_MODEL_LOCAL_API": "anthropic"})
        self.assertEqual(problems, ())
        self.assertEqual((models["fast"].llm.api, models["fast"].llm.effort), (ANTHROPIC, "low"))
        self.assertEqual((models["local"].llm.api, models["local"].llm.effort), (ANTHROPIC, None))


if __name__ == "__main__":
    unittest.main()
