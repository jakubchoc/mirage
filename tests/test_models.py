"""Which model does which job: defined by the environment, assigned in the
console — and the console can only choose among what is defined."""
import http.client
import shutil
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from mirage.__main__ import _apply_mode, _assign_models
from mirage.appmodel import learn
from mirage.approval import ApprovalLedger
from mirage.brain import Analyst
from mirage.closures import Closures
from mirage.directives import DirectiveStore
from mirage.engine import Engine
from mirage.llm import Llm
from mirage.mode import ModeSwitch, OperatingMode
from mirage.models import (MAX_EXTRA, ROLES, TEST_EVERY_SECONDS, Assignments, Defined, UnknownChoice,
                           defined_models, remember_assignment, remembered_assignments)
from mirage.notify import Notifier
from mirage.response import Responder
from mirage.server import _make_handler, allowed_hosts
from mirage.skeptic import Skeptic
from mirage.tripwire import Tripwire
from mirage.verifier import Verifier

TOKEN = "test-token-not-guessable"
KEY = "sk-very-secret-key-123"
MAIN = Llm("http://127.0.0.1:1234/v1", "qwen3-8b")
STRONG = Llm("https://user:pass@api.example.com/v1/tenant-secret?token=abc", "big-model", KEY)
D, A, X = OperatingMode.DETERMINISTIC, OperatingMode.ADVISOR, OperatingMode.AUTONOMOUS


def three() -> dict:
    return {"main": Defined("main", MAIN, "MIRAGE_LLM_*"),
            "verifier": Defined("verifier", STRONG, "MIRAGE_VERIFIER_*"),
            "fast": Defined("fast", Llm("http://10.0.0.5:11434/v1", "tiny"), "MIRAGE_MODEL_FAST_*")}


class DefiningTests(unittest.TestCase):
    def test_with_nothing_configured_there_is_no_model(self):
        self.assertEqual(defined_models(None, None, {}), ({}, ()))

    def test_a_verifier_on_the_same_endpoint_is_not_a_second_model(self):
        same = Llm("http://127.0.0.1:1234/v1/", "qwen3-8b", max_tokens=100)
        models, _ = defined_models(MAIN, same, {})
        self.assertEqual(list(models), ["main"])
        models, _ = defined_models(MAIN, STRONG, {})
        self.assertEqual(list(models), ["main", "verifier"])

    def test_further_models_are_read_from_the_environment(self):
        env = {"MIRAGE_MODEL_FAST_BASE": "http://10.0.0.5:11434/v1", "MIRAGE_MODEL_FAST_MODEL": "tiny",
               "MIRAGE_MODEL_STRONG_BASE": "https://api.example.com/v1", "MIRAGE_MODEL_STRONG_MODEL": "big",
               "MIRAGE_MODEL_STRONG_KEY": KEY, "MIRAGE_MODEL_STRONG_MAX_TOKENS": "900", "UNRELATED": "x"}
        models, problems = defined_models(MAIN, None, env)
        self.assertEqual((sorted(models), problems), (["fast", "main", "strong"], ()))
        self.assertEqual(models["strong"].llm, Llm("https://api.example.com/v1", "big", KEY, 900))
        self.assertEqual((models["fast"].llm.api_key, models["fast"].source), (None, "MIRAGE_MODEL_FAST_*"))

    def test_what_cannot_be_used_is_reported_without_repeating_a_value(self):
        env = {"MIRAGE_MODEL_A_BASE": "ftp://user:hunter2@files.example/", "MIRAGE_MODEL_A_MODEL": "m",
               "MIRAGE_MODEL_B_BASE": "http://127.0.0.1:1/v1",
               "MIRAGE_MODEL_MAIN_BASE": "http://127.0.0.1:1/v1", "MIRAGE_MODEL_MAIN_MODEL": "m",
               "MIRAGE_MODEL_bad_BASE": "http://127.0.0.1:1/v1", "MIRAGE_MODEL_TOO_LONG_NAME_BASE": "http://x/"}
        models, problems = defined_models(MAIN, None, env)
        self.assertEqual(list(models), ["main"])
        self.assertEqual(len(problems), 3)
        self.assertIn("MIRAGE_MODEL_A_BASE is not an http(s) address", problems[0])
        self.assertIn("MIRAGE_MODEL_B_MODEL is not set", problems[1])
        self.assertIn("built-in model", problems[2])
        self.assertNotIn("hunter2", " ".join(problems))

    def test_a_slot_left_empty_is_not_a_problem(self):
        env = {"MIRAGE_MODEL_FAST_BASE": "", "MIRAGE_MODEL_FAST_MODEL": "", "MIRAGE_MODEL_FAST_KEY": ""}
        self.assertEqual(defined_models(MAIN, None, env), ({"main": Defined("main", MAIN, "MIRAGE_LLM_*")}, ()))

    def test_only_so_many_further_models_are_read(self):
        env = {}
        for index in range(MAX_EXTRA + 2):
            env[f"MIRAGE_MODEL_M{index:02d}_BASE"] = "http://127.0.0.1:1/v1"
            env[f"MIRAGE_MODEL_M{index:02d}_MODEL"] = "m"
        models, problems = defined_models(None, None, env)
        self.assertEqual((len(models), len(problems)), (MAX_EXTRA, 2))

    def test_the_address_shown_is_the_host_and_nothing_that_may_be_a_secret(self):
        shown = Defined("verifier", STRONG, "MIRAGE_VERIFIER_*").where
        self.assertEqual(shown, "https://api.example.com")
        self.assertEqual(Defined("main", MAIN, "x").where, "http://127.0.0.1:1234")
        self.assertEqual(Defined("v6", Llm("http://[::1]:8080/v1", "m"), "x").where, "http://[::1]:8080")
        self.assertEqual(Defined("odd", Llm("not a url", "m"), "x").where, "an address that cannot be read")


class AssigningTests(unittest.TestCase):
    def test_until_told_otherwise_the_verifier_checks_and_main_does_the_rest(self):
        models = Assignments(three())
        self.assertEqual({role.key: models.name_for(role.key) for role in ROLES},
                         {"analyst": "main", "verifier": "verifier", "second_look": "verifier",
                          "fix": "main", "decoy": "main"})
        self.assertIs(models.model_for("second_look"), STRONG)

    def test_with_one_model_it_does_every_job_and_with_none_nobody_does(self):
        only = Assignments({"main": Defined("main", MAIN, "x")})
        self.assertEqual({only.name_for(role.key) for role in ROLES}, {"main"})
        self.assertEqual((Assignments().model_for("analyst"), Assignments().available, only.available),
                         (None, False, True))
        extra = Assignments({"fast": three()["fast"]})             # no "main": the one there is
        self.assertEqual(extra.name_for("analyst"), "fast")

    def test_a_job_is_given_to_another_defined_model_and_the_change_is_passed_on(self):
        changed = []
        models = Assignments(three(), changed=changed.append)
        self.assertTrue(models.assign("analyst", "fast"))
        self.assertFalse(models.assign("analyst", "fast"))          # already his
        self.assertEqual((models.name_for("analyst"), changed), ("fast", ["analyst"]))
        self.assertEqual(models.name_for("fix"), "main")            # the others are untouched

    def test_nothing_but_a_job_and_a_defined_model_is_accepted(self):
        models = Assignments(three())
        for role, name in (("analyst", "http://evil.example/v1"), ("analyst", ""), ("analyst", "MAIN"),
                           ("root", "main"), ("", "main"), ("analyst", "nope")):
            with self.assertRaises(UnknownChoice):
                models.assign(role, name)
        self.assertEqual(models.name_for("analyst"), "main")

    def test_a_choice_is_remembered_across_a_restart(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(store.close)
        self.assertEqual(remembered_assignments(store), {})
        first = Assignments(three(), remember=lambda role, name: remember_assignment(store, role, name))
        first.assign("second_look", "fast")
        first.assign("second_look", "main")
        self.assertEqual(remembered_assignments(store), {"second_look": "main"})
        again = Assignments(three(), remembered=remembered_assignments(store))
        self.assertEqual(again.name_for("second_look"), "main")

    def test_a_remembered_name_that_is_no_longer_defined_is_not_used_and_said(self):
        models = Assignments(three(), remembered={"analyst": "gone", "fix": "http://evil.example/v1",
                                                  "nonsense": "main"})
        self.assertEqual((models.name_for("analyst"), models.name_for("fix")), ("main", "main"))
        note = next(row.note for row in models.view().roles if row.key == "analyst")
        self.assertIn("“gone”, which is no longer defined; using main", note)

    def test_a_second_opinion_from_the_same_model_is_pointed_out(self):
        models = Assignments(three())
        rows = {row.key: row for row in models.view().roles}
        self.assertEqual(rows["second_look"].note, "")
        models.assign("second_look", "main")
        rows = {row.key: row for row in models.view().roles}
        self.assertIn("The same model as the analyst", rows["second_look"].note)
        self.assertEqual(rows["fix"].note, "")                       # not a checking job
        alone = {row.key: row for row in Assignments({"main": Defined("main", MAIN, "x")}).view().roles}
        self.assertIn("define another", alone["verifier"].note)

    def test_the_view_says_who_does_what(self):
        view = Assignments(three()).view()
        self.assertEqual([model.name for model in view.models], ["main", "verifier", "fast"])
        self.assertEqual(view.models[0].jobs, ("Analyst", "Fix writer", "Decoy text"))
        self.assertEqual(view.models[2].jobs, ())
        self.assertEqual((view.models[1].has_key, view.models[0].has_key), (True, False))
        self.assertEqual(view.roles[0].others, ("verifier", "fast"))
        self.assertNotIn(KEY, repr(view))


class TestingTests(unittest.TestCase):
    def wait(self, models: Assignments, name: str):
        deadline = time.time() + 3
        while time.time() < deadline:
            row = next(model for model in models.view().models if model.name == name)
            if row.check is not None and not row.testing:
                return row.check
            time.sleep(0.01)
        self.fail("the test never finished")

    def test_a_test_asks_the_model_once_and_keeps_whether_it_answered(self):
        asked = []
        models = Assignments(three(), ask=lambda llm: asked.append(llm) or "OK")
        self.assertTrue(models.test("fast"))
        self.assertTrue(self.wait(models, "fast").ok)
        self.assertEqual(asked, [three()["fast"].llm])

    def test_silence_a_blank_or_a_crash_is_no_answer(self):
        def broken(llm):
            raise RuntimeError("boom")
        for ask in (lambda llm: None, lambda llm: "   ", broken):
            models = Assignments(three(), ask=ask)
            models.test("main")
            self.assertFalse(self.wait(models, "main").ok)

    def test_a_model_is_not_tested_twice_at_once_or_again_too_soon(self):
        gate, now, asked = threading.Event(), [1000.0], []

        def slow(llm):
            asked.append(llm)
            gate.wait(3)
            return "OK"
        models = Assignments(three(), ask=slow, clock=lambda: now[0])
        self.addCleanup(gate.set)
        self.assertTrue(models.test("main"))
        self.assertFalse(models.test("main"))                        # one is running
        self.assertTrue(next(m for m in models.view().models if m.name == "main").testing)
        gate.set()
        self.wait(models, "main")
        self.assertFalse(models.test("main"))                        # too soon
        now[0] += TEST_EVERY_SECONDS + 1
        self.assertTrue(models.test("main"))
        self.wait(models, "main")
        self.assertEqual(len(asked), 2)

    def test_a_name_that_is_not_defined_starts_nothing(self):
        asked = []
        models = Assignments(three(), ask=asked.append)
        self.assertFalse(models.test("http://evil.example/v1"))
        self.assertEqual(asked, [])


class ApplyingTests(unittest.TestCase):
    def setUp(self):
        self.analyst, self.verifier, self.skeptic = Analyst(), Verifier(), Skeptic()
        self.models = Assignments(three())

    def held(self):
        return (self.analyst._llm, self.verifier._llm, self.skeptic._checker, self.skeptic._writer)

    def assign(self, mode, only=None):
        _assign_models(mode, self.models.model_for, analyst=self.analyst, verifier=self.verifier,
                       skeptic=self.skeptic, only=only)

    def test_each_job_gets_the_model_assigned_to_it(self):
        self.assign(A)
        self.assertEqual(self.held(), (MAIN, STRONG, STRONG, MAIN))
        self.models.assign("fix", "fast")
        self.models.assign("analyst", "verifier")
        self.assign(X)
        self.assertEqual(self.held(), (STRONG, STRONG, STRONG, three()["fast"].llm))

    def test_in_the_deterministic_mode_nobody_gets_one(self):
        self.assign(D)
        self.assertEqual(self.held(), (None, None, None, None))

    def test_reassigning_one_job_leaves_what_the_others_wrote(self):
        self.assign(A)
        self.analyst._cache["actor 01"] = "an assessment that cost a model call"
        self.models.assign("fix", "fast")
        self.assign(A, only="fix")
        self.assertEqual(self.analyst._cache, {"actor 01": "an assessment that cost a model call"})
        self.assertEqual(self.skeptic._writer, three()["fast"].llm)
        self.assign(A, only="analyst")
        self.assertEqual(self.analyst._cache, {})

    def test_the_mode_switch_applies_the_registry(self):
        approvals = ApprovalLedger()
        responder = Responder(learn([]), b"\x01" * 32, approvals=approvals)
        self.models.assign("second_look", "fast")
        _apply_mode(A, approvals=approvals, responder=responder, analyst=self.analyst, verifier=self.verifier,
                    llm=MAIN, verifier_llm=STRONG, closures=None, skeptic=self.skeptic, models=self.models)
        self.assertEqual(self.held(), (MAIN, STRONG, three()["fast"].llm, MAIN))

    def test_a_reassignment_is_applied_under_the_mode_in_force(self):
        seen = []
        switch = ModeSwitch(A, model_available=True, apply=lambda mode: None)
        switch.with_current(seen.append)
        switch.set(D)
        switch.with_current(seen.append)
        self.assertEqual(seen, [A, D])


class ConsoleCase(unittest.TestCase):
    defined = staticmethod(three)
    start = A

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(store.close)
        self.asked, self.changed, self.alerts = [], [], []
        self.models = Assignments(self.defined(), problems=("MIRAGE_MODEL_X_* is ignored: MIRAGE_MODEL_X_MODEL is not set",),
                                  changed=self.changed.append, ask=lambda llm: self.asked.append(llm) or "OK")
        self.switch = ModeSwitch(self.start, model_available=True, apply=lambda mode: None)
        approvals = ApprovalLedger()
        engine = Engine(responder=Responder(learn([]), b"\x08" * 32, approvals=approvals), tripwire=Tripwire())
        handler = _make_handler(engine, None, None, approvals=approvals, hosts=allowed_hosts("127.0.0.1"),
                                token=TOKEN, closures=Closures(store), switch=self.switch,
                                notifier=Notifier([], echo=self.alerts.append), models=self.models)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, method: str, path: str, body: str | None = None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=8)
        self.addCleanup(connection.close)
        sent = {"Host": f"127.0.0.1:{self.port}", **headers}
        if body is not None:
            sent["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8", "replace")

    def post(self, path: str, fields: str = "", token: str = TOKEN, **headers):
        return self.call("POST", path, f"csrf={token}&{fields}", **headers)

    def page(self) -> str:
        status, _, body = self.call("GET", "/models")
        self.assertEqual(status, 200)
        return body


class ModelsPageTests(ConsoleCase):
    def test_the_page_says_who_does_what_and_offers_the_other_models(self):
        page = self.page()
        for label in ("Analyst", "False-positive check", "Second look at a hole", "Fix writer", "Decoy text"):
            self.assertIn(f"<b>{label}</b>", page)
        self.assertIn('data-job="analyst"', page)
        self.assertIn('<span class="badge ok">main</span> <code>qwen3-8b</code>', page)
        self.assertIn('<button name="model" value="fast">Use fast</button>', page)
        self.assertIn("Defined models (3)", page)
        self.assertIn("<code>https://api.example.com</code> · key set", page)
        self.assertIn("<code>http://127.0.0.1:1234</code> · no key", page)
        self.assertIn("Does: Analyst, Fix writer, Decoy text", page)
        self.assertIn("MIRAGE_MODEL_X_* is ignored", page)
        self.assertIn('<a class="active">', page)

    def test_no_key_and_nothing_else_of_an_address_is_ever_on_the_page(self):
        page = self.page()
        for secret in (KEY, "user:pass", "tenant-secret", "token=abc"):
            self.assertNotIn(secret, page)
        self.assertNotIn('type="text"', page)                        # nowhere to type an address
        self.assertNotIn('type="url"', page)

    def test_the_other_pages_link_to_it(self):
        self.assertIn('href="/models"', self.call("GET", "/")[2])

    def test_a_button_gives_the_job_to_another_model_and_the_operator_is_told(self):
        status, headers, _ = self.post("/models/assign", "role=second_look&model=fast&back=/models")
        self.assertEqual((status, headers["Location"]), (303, "/models"))
        self.assertEqual((self.models.name_for("second_look"), self.changed), ("fast", ["second_look"]))
        self.assertTrue(any("MODEL for “Second look at a hole” is now fast" in line for line in self.alerts))
        page = self.page()
        self.assertIn('<button name="model" value="verifier">Use verifier</button>', page)

    def test_it_takes_the_token_the_host_and_the_origin_like_every_other_write(self):
        fields = "role=analyst&model=fast"
        self.assertEqual(self.post("/models/assign", fields, token="wrong")[0], 403)
        self.assertEqual(self.post("/models/assign", fields, Host="evil.example")[0], 403)
        self.assertEqual(self.post("/models/assign", fields, Origin="http://evil.example")[0], 403)
        self.assertEqual(self.post("/models/test", "model=main", token="")[0], 403)
        self.assertEqual((self.models.name_for("analyst"), self.changed, self.alerts, self.asked),
                         ("main", [], [], []))

    def test_a_request_cannot_name_a_model_that_is_not_defined_or_bring_an_address(self):
        for fields in ("role=analyst&model=http://evil.example/v1", "role=analyst&model=evil",
                       "role=analyst&model=main&base=http://evil.example/v1&key=x",
                       "role=nobody&model=fast", "role=analyst"):
            self.assertEqual(self.post("/models/assign", fields)[0], 303)
        self.assertEqual((self.models.name_for("analyst"), self.changed, self.alerts), ("main", [], []))
        self.assertIs(self.models.model_for("analyst"), MAIN)
        self.assertEqual(self.post("/models/test", "model=http://evil.example/v1")[0], 303)
        self.assertEqual(self.asked, [])

    def test_the_test_button_asks_the_model_and_the_page_shows_the_result(self):
        self.assertEqual(self.post("/models/test", "model=verifier&back=/models")[0], 303)
        deadline = time.time() + 3
        while time.time() < deadline and "Answered</span> a test" not in self.page():
            time.sleep(0.02)
        self.assertIn('<span class="badge ok">Answered</span> a test in', self.page())
        self.assertEqual(self.asked, [STRONG])


class DeterministicPageTests(ConsoleCase):
    start = D

    def test_the_page_says_no_model_is_asked_now(self):
        page = self.page()
        self.assertIn("The Deterministic mode asks no model", page)
        self.assertIn('<span class="badge neutral">main</span>', page)
        self.assertEqual(self.post("/models/assign", "role=fix&model=fast")[0], 303)     # still his to choose
        self.assertEqual(self.models.name_for("fix"), "fast")


class NoModelPageTests(ConsoleCase):
    defined = staticmethod(dict)

    def test_without_a_model_the_page_says_how_to_define_one(self):
        page = self.page()
        self.assertIn("No model is configured", page)
        self.assertNotIn("Who does what", page)
        self.assertEqual(self.post("/models/assign", "role=analyst&model=main")[0], 303)


if __name__ == "__main__":
    unittest.main()
