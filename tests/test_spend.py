"""Every question to a model is counted, and there is a ceiling — so whoever
is attacking does not decide the bill, and a model that stops being asked is
never a silent one."""
import http.client
import shutil
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from mirage.appmodel import learn
from mirage.approval import ApprovalLedger
from mirage.closures import Closures
from mirage.directives import DirectiveStore
from mirage.engine import Engine
from mirage.llm import Llm, Reply
from mirage.mode import ModeSwitch, OperatingMode
from mirage.models import Assignments, Defined
from mirage.notify import Notifier
from mirage.response import Responder
from mirage.server import _make_handler, allowed_hosts
from mirage.spend import ALL, DEFAULT_CALLS, DEFAULT_TOKENS, OTHERS, Meter, Metered, meter_from_env
from mirage.tripwire import Tripwire


class _Model:
    """A stand-in that reports what a question cost, as a real backend does."""
    model, max_tokens = "fake-model", 64

    def __init__(self, text="ok", tokens=(10, 5)):
        self.text, self.tokens, self.calls = text, tokens, 0

    def ask(self, system: str, user: str):
        self.calls += 1
        return Reply(self.text, *self.tokens) if self.text is not None else None

    def complete(self, system: str, user: str):
        reply = self.ask(system, user)
        return reply.text if reply is not None else None


class _Plain:
    """A stand-in that only answers — no figures, like some local servers."""
    model = "plain-model"

    def __init__(self, text="four"):
        self.text, self.calls = text, 0

    def complete(self, system: str, user: str):
        self.calls += 1
        return self.text


def rows(meter: Meter) -> dict:
    return {row.job: row for row in meter.view().jobs}


class CountingTests(unittest.TestCase):
    def test_every_question_is_counted_under_its_job_with_the_backend_s_figures(self):
        meter, model = Meter(), _Model()
        analyst, fix = meter.bound(model, "analyst"), meter.bound(model, "fix")
        self.assertEqual([analyst.complete("s", "u"), analyst.complete("s", "u"), fix.complete("s", "u")], ["ok"] * 3)
        view = meter.view()
        self.assertEqual((view.calls, view.tokens, view.limited), (3, 45, ""))
        self.assertEqual((rows(meter)["analyst"].calls, rows(meter)["analyst"].tokens_in,
                          rows(meter)["analyst"].tokens_out, rows(meter)["analyst"].estimated), (2, 20, 10, False))
        self.assertEqual(rows(meter)["fix"].calls, 1)
        self.assertEqual((analyst.model, analyst.max_tokens), ("fake-model", 64))

    def test_without_figures_the_tokens_are_estimated_and_said_to_be(self):
        meter = Meter()
        meter.bound(_Plain("four"), "decoy").complete("12345678", "1234")      # 12 bytes asked, 4 answered
        row = rows(meter)["decoy"]
        self.assertEqual((row.tokens_in, row.tokens_out, row.estimated), (3, 1, True))

    def test_no_model_stays_no_model(self):
        self.assertIsNone(Meter().bound(None, "analyst"))

    def test_an_answer_that_does_not_come_is_still_a_question_asked(self):
        meter = Meter()
        self.assertIsNone(meter.bound(_Model(text=None), "verifier").complete("s", "u"))

        class Broken:
            model = "broken"

            def complete(self, system, user):
                raise RuntimeError("backend fell over")
        with self.assertRaises(RuntimeError):
            meter.bound(Broken(), "verifier").complete("s", "u")
        row = rows(meter)["verifier"]
        self.assertEqual((row.calls, row.unanswered), (2, 2))


class LimitTests(unittest.TestCase):
    def test_past_the_limit_the_model_is_not_asked_and_the_job_gets_no_answer(self):
        meter, model = Meter(max_calls=4), _Model()
        second_look = meter.bound(model, "second_look")
        self.assertEqual([second_look.complete("s", "u") for _ in range(6)], ["ok"] * 4 + [None, None])
        self.assertEqual(model.calls, 4)
        self.assertEqual((rows(meter)["second_look"].calls, rows(meter)["second_look"].refused), (4, 2))
        self.assertEqual(meter.view().limited, ALL)

    def test_the_last_quarter_of_the_hour_is_kept_for_the_second_look(self):
        """A flood of flagged actors must not use the allowance up before the one
        job that can stop a wrong closure needs it."""
        meter, model = Meter(max_calls=8), _Model()
        analyst, decoy, second_look = (meter.bound(model, job) for job in ("analyst", "decoy", "second_look"))
        self.assertEqual([analyst.complete("s", "u") for _ in range(7)], ["ok"] * 6 + [None])
        self.assertIsNone(decoy.complete("s", "u"))
        self.assertEqual(meter.view().limited, OTHERS)
        self.assertEqual([second_look.complete("s", "u") for _ in range(3)], ["ok", "ok", None])
        self.assertEqual((model.calls, meter.view().limited), (8, ALL))

    def test_the_tokens_have_a_limit_of_their_own(self):
        said = []
        meter, model = Meter(max_calls=100, max_tokens=20, on_limit=said.append), _Model(tokens=(10, 5))
        analyst = meter.bound(model, "analyst")
        self.assertEqual([analyst.complete("s", "u") for _ in range(3)], ["ok", "ok", None])    # 15, then 30 >= 20
        self.assertEqual(model.calls, 2)
        self.assertIn("30 tokens of 20 (MIRAGE_MODEL_TOKENS_PER_HOUR)", said[0])

    def test_a_limit_of_nothing_asks_nobody(self):
        meter, model = Meter(max_calls=0), _Model()
        self.assertIsNone(meter.bound(model, "second_look").complete("s", "u"))
        self.assertEqual(model.calls, 0)

    def test_the_operator_s_own_test_is_counted_but_never_refused(self):
        meter, model = Meter(max_calls=1), _Model()
        meter.bound(model, "analyst").complete("s", "u")
        test = meter.bound(model, "test", always=True)
        self.assertEqual([test.complete("s", "u"), test.complete("s", "u")], ["ok", "ok"])
        self.assertEqual((rows(meter)["test"].calls, rows(meter)["test"].refused, meter.view().calls), (2, 0, 3))

    def test_the_count_starts_again_after_an_hour(self):
        now = [0.0]
        meter, model = Meter(max_calls=2, clock=lambda: now[0]), _Model()
        analyst = meter.bound(model, "second_look")
        self.assertEqual([analyst.complete("s", "u") for _ in range(3)], ["ok", "ok", None])
        self.assertAlmostEqual(meter.view().resets_in, 3600.0)
        now[0] = 3599.0
        self.assertIsNone(analyst.complete("s", "u"))
        now[0] = 3600.0
        self.assertEqual(analyst.complete("s", "u"), "ok")
        view = meter.view()
        self.assertEqual((view.calls, view.limited, view.total_calls), (1, "", 3))
        self.assertEqual(rows(meter)["second_look"].refused, 0)


class TellingTests(unittest.TestCase):
    def test_reaching_a_limit_is_said_once_for_each_kind_and_again_the_next_hour(self):
        now, said = [0.0], []
        meter, model = Meter(max_calls=4, clock=lambda: now[0], on_limit=said.append), _Model()
        analyst, second_look = meter.bound(model, "analyst"), meter.bound(model, "second_look")
        for _ in range(6):
            analyst.complete("s", "u")
        self.assertEqual(len(said), 1)
        self.assertIn("MODEL LIMIT: 3 of this hour's 4 questions", said[0])
        self.assertIn("kept for the second look", said[0])
        for _ in range(4):
            second_look.complete("s", "u")
        self.assertEqual(len(said), 2)
        self.assertIn("MODEL LIMIT REACHED", said[1])
        self.assertIn("4 questions of 4 (MIRAGE_MODEL_CALLS_PER_HOUR)", said[1])
        self.assertIn("rules alone", said[1])
        now[0] = 4000.0
        for _ in range(5):
            analyst.complete("s", "u")
        self.assertEqual(len(said), 3)

    def test_an_announcement_that_fails_does_not_stop_the_job(self):
        def broken(message):
            raise OSError("webhook down")
        meter = Meter(max_calls=1, on_limit=broken)
        asked = meter.bound(_Model(), "second_look")
        self.assertEqual([asked.complete("s", "u"), asked.complete("s", "u")], ["ok", None])


class SettingTests(unittest.TestCase):
    def test_the_limits_come_from_the_environment_and_nonsense_is_the_default_never_no_limit(self):
        def limits(**env):
            meter = meter_from_env(env)
            return meter.max_calls, meter.max_tokens
        self.assertEqual(limits(), (DEFAULT_CALLS, DEFAULT_TOKENS))
        self.assertEqual(limits(MIRAGE_MODEL_CALLS_PER_HOUR="50", MIRAGE_MODEL_TOKENS_PER_HOUR="90000"), (50, 90000))
        self.assertEqual(limits(MIRAGE_MODEL_CALLS_PER_HOUR="0"), (0, DEFAULT_TOKENS))
        for nonsense in ("-1", "unlimited", "1e9", "12.5", " "):
            self.assertEqual(limits(MIRAGE_MODEL_CALLS_PER_HOUR=nonsense, MIRAGE_MODEL_TOKENS_PER_HOUR=nonsense),
                             (DEFAULT_CALLS, DEFAULT_TOKENS))
        self.assertEqual(limits(MIRAGE_MODEL_CALLS_PER_HOUR="9" * 30)[0], 1_000_000)
        for wrong in (-1, 1.5, "3", 10 ** 7):
            with self.assertRaises(ValueError):
                Meter(max_calls=wrong)


MAIN = Llm("http://127.0.0.1:1234/v1", "qwen3-8b")


class HandingOutTests(unittest.TestCase):
    def test_every_job_gets_its_model_behind_the_meter(self):
        meter = Meter()
        models = Assignments({"main": Defined("main", MAIN, "MIRAGE_LLM_*")}, meter=meter)
        for job in ("analyst", "verifier", "second_look", "fix", "decoy"):
            handed = models.model_for(job)
            self.assertIsInstance(handed, Metered)
            self.assertEqual((handed.job, handed.llm, handed.model), (job, MAIN, "qwen3-8b"))
        self.assertIsNone(Assignments(meter=meter).model_for("analyst"))
        self.assertEqual(models.view().spend.max_calls, DEFAULT_CALLS)
        self.assertIsNone(Assignments({"main": Defined("main", MAIN, "x")}).view().spend)

    def test_the_test_button_is_counted_as_the_operator_s_and_works_past_the_limit(self):
        class Backend(_Model):
            base_url, api_key, api, effort = "http://127.0.0.1:1234/v1", None, "openai", None
        meter, backend = Meter(max_calls=0), Backend("OK")
        models = Assignments({"main": Defined("main", backend, "x")}, meter=meter)
        self.assertEqual(models.limited, ALL)
        self.assertIsNone(models.model_for("analyst").complete("s", "u"))       # a job is refused...
        self.assertTrue(models.test("main"))                                    # ...the operator's test is not
        deadline = time.monotonic() + 5
        while models.view().models[0].check is None and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(models.view().models[0].check.ok)
        self.assertEqual((backend.calls, rows(meter)["test"].calls, rows(meter)["analyst"].refused), (1, 1, 1))


TOKEN = "test-token-not-guessable"


class PageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(store.close)
        self.meter = Meter(max_calls=4)
        self.models = Assignments({"main": Defined("main", Llm("https://api.anthropic.com/v1", "claude-haiku-5-5",
                                                               "sk-secret", api="anthropic", effort="low"), "MIRAGE_LLM_*")},
                                  meter=self.meter)
        switch = ModeSwitch(OperatingMode.ADVISOR, model_available=True, apply=lambda mode: None)
        approvals = ApprovalLedger()
        engine = Engine(responder=Responder(learn([]), b"\x08" * 32, approvals=approvals), tripwire=Tripwire())
        handler = _make_handler(engine, None, None, approvals=approvals, hosts=allowed_hosts("127.0.0.1"),
                                token=TOKEN, closures=Closures(store), switch=switch,
                                notifier=Notifier([], echo=lambda line: None), models=self.models)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, path: str) -> str:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        self.addCleanup(connection.close)
        connection.request("GET", path, headers={"Host": f"127.0.0.1:{self.port}"})
        response = connection.getresponse()
        self.assertEqual(response.status, 200)
        return response.read().decode("utf-8", "replace")

    def ask(self, job: str, times: int) -> None:
        handle = self.meter.bound(_Model(tokens=(1200, 300)), job)
        for _ in range(times):
            handle.complete("s", "u")

    def test_the_models_page_shows_what_was_asked_against_the_limit(self):
        page = self.get("/models")
        self.assertIn("Asked this hour", page)
        self.assertIn('<span class="badge ok">Within the limit</span>', page)
        self.assertIn("<b>0</b> of 4 questions", page)
        self.assertIn("No model has been asked this hour.", page)
        self.assertIn("asked through the Claude Messages API", page)
        self.assertIn("effort low", page)
        self.assertNotIn("sk-secret", page)
        self.ask("analyst", 2)
        page = self.get("/models")
        self.assertIn("<b>2</b> of 4 questions and <b>3,000</b> of 500,000 tokens", page)
        self.assertIn('data-spend="analyst"', page)
        self.assertIn("<b>Analyst</b> 2 question(s) · 2,400 tokens in, 600 out", page)

    def test_a_reached_limit_is_on_the_models_page_and_on_the_main_page(self):
        self.assertNotIn("Asking a model", self.get("/"))
        self.ask("analyst", 5)
        self.assertIn('<span class="badge pending">Second look only</span>', self.get("/models"))
        self.assertIn("2 not asked because of the limit", self.get("/models"))
        main = self.get("/")
        self.assertIn("Asking a model", main)
        self.assertIn("<b>Second look only</b>", main)
        self.ask("second_look", 2)
        self.assertIn('<span class="badge pending">Limit reached</span>', self.get("/models"))
        self.assertIn("<b>Limit reached</b>", self.get("/"))
        self.assertIn("decides by its rules alone", self.get("/"))


if __name__ == "__main__":
    unittest.main()
