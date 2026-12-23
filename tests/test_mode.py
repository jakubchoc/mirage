"""One switch for who decides: deterministic rules, the operator with the
model's advice, or the model itself."""
import shutil
import tempfile
import unittest
from pathlib import Path

from mirage.__main__ import _agent_closes_everyone, _apply_mode
from mirage.appmodel import learn
from mirage.approval import ApprovalLedger, Mode as ApprovalMode, State
from mirage.brain import Analyst
from mirage.closures import Closures
from mirage.directives import DirectiveStore
from mirage.mode import (
    ModeSwitch, ModeUnavailable, OperatingMode, parse, remember_mode, remembered_mode, starting_mode,
)
from mirage.response import Autonomy, Responder, Stance
from mirage.verifier import Verifier

D, A, X = OperatingMode.DETERMINISTIC, OperatingMode.ADVISOR, OperatingMode.AUTONOMOUS


class StartingModeTests(unittest.TestCase):
    def test_without_a_model_it_is_rules_only(self):
        self.assertIs(starting_mode(None, False, {}), D)

    def test_a_model_alone_starts_as_advisor_never_as_autonomous(self):
        self.assertIs(starting_mode(None, True, {}), A)

    def test_autonomous_only_when_asked_for_in_so_many_words(self):
        self.assertIs(starting_mode(None, True, {"MIRAGE_MODE": "autonomous"}), X)
        self.assertIs(starting_mode(None, True, {"MIRAGE_AUTONOMY": "autonomous"}), X)
        self.assertIs(starting_mode(None, True, {"MIRAGE_AUTONOMY": "autonomous",
                                                 "MIRAGE_APPROVAL": "supervised"}), A)

    def test_asking_first_is_advisor_with_or_without_a_model(self):
        self.assertIs(starting_mode(None, False, {"MIRAGE_APPROVAL": "supervised"}), A)

    def test_autonomous_without_a_model_falls_back_to_asking(self):
        self.assertIs(starting_mode(None, False, {"MIRAGE_MODE": "autonomous"}), A)
        self.assertIs(starting_mode(X, False, {}), A)

    def test_the_consoles_last_choice_wins_over_the_environment(self):
        self.assertIs(starting_mode(D, True, {"MIRAGE_MODE": "autonomous"}), D)

    def test_nonsense_is_ignored(self):
        self.assertIsNone(parse("turbo"))
        self.assertIsNone(parse(None))
        self.assertIs(starting_mode(None, False, {"MIRAGE_MODE": "turbo"}), D)


class SwitchTests(unittest.TestCase):
    def make(self, initial=D, model=True):
        self.applied, self.remembered = [], []
        return ModeSwitch(initial, model_available=model, apply=self.applied.append,
                          remember=self.remembered.append)

    def test_the_starting_mode_is_applied(self):
        self.make(A)
        self.assertEqual(self.applied, [A])

    def test_switching_applies_and_remembers(self):
        switch = self.make(D)
        self.assertTrue(switch.set(X))
        self.assertIs(switch.current, X)
        self.assertEqual((self.applied, self.remembered), ([D, X], [X]))
        self.assertFalse(switch.set(X))                       # already there: nothing happens
        self.assertEqual(self.applied, [D, X])

    def test_autonomous_needs_a_model(self):
        switch = self.make(A, model=False)
        with self.assertRaises(ModeUnavailable):
            switch.set(X)
        self.assertIs(switch.current, A)
        choice = {choice.mode: choice for choice in switch.choices()}
        self.assertFalse(choice[X].available)
        self.assertIn("MIRAGE_LLM_BASE", choice[X].why_not)
        self.assertTrue(choice[D].available and choice[A].available)

    def test_every_mode_says_what_it_does(self):
        for choice in self.make().choices():
            self.assertTrue(choice.label and len(choice.summary) > 30, choice.mode)

    def test_the_choice_survives_a_restart(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        store = DirectiveStore(Path(tmp) / "directives.db")
        self.assertIsNone(remembered_mode(store))
        remember_mode(store, X)
        store.close()
        again = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(again.close)
        self.assertIs(remembered_mode(again), X)


class ApplyTests(unittest.TestCase):
    """What each button actually sets."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(store.close)
        self.approvals = ApprovalLedger()
        self.responder = Responder(learn([]), b"\x01" * 32, approvals=self.approvals)
        self.analyst, self.verifier = Analyst(), Verifier()
        self.closures = Closures(store)
        self.model, self.second = object(), object()

    def apply(self, mode):
        _apply_mode(mode, approvals=self.approvals, responder=self.responder, analyst=self.analyst,
                    verifier=self.verifier, llm=self.model, verifier_llm=self.second, closures=self.closures)
        return (self.approvals.supervised, self.responder.autonomy, self.analyst._llm,
                self.verifier._llm, self.closures.agent_may_act)

    def test_deterministic_calls_no_model_and_lets_no_agent_close(self):
        self.assertEqual(self.apply(D), (False, Autonomy.ADVISE, None, None, False))

    def test_advisor_asks_before_every_consequential_action(self):
        self.assertEqual(self.apply(A), (True, Autonomy.ADVISE, self.model, self.second, False))

    def test_autonomous_lets_the_model_drive_and_an_agent_close(self):
        self.assertEqual(self.apply(X), (False, Autonomy.AUTONOMOUS, self.model, self.second, True))

    def test_leaving_advisor_clears_the_questions_but_keeps_the_answers(self):
        self.apply(A)
        self.approvals.clear_for("203.0.113.9", Stance.SLOW, "why")
        self.approvals.clear_for("198.51.100.7", Stance.SLOW, "why")
        self.approvals.approve("203.0.113.9")
        self.apply(D)
        self.assertEqual(self.approvals.pending(), [])
        self.assertIs(self.approvals.status("203.0.113.9"), State.APPROVED)
        self.assertIs(self.approvals.mode, ApprovalMode.AUTO)


class AgentReachTests(unittest.TestCase):
    """How far an agent may go when it closes a path by itself."""

    def summary(self, **options) -> str:
        switch = ModeSwitch(A, model_available=True, apply=lambda mode: None, **options)
        return next(choice.summary for choice in switch.choices() if choice.mode is X)

    def test_by_default_only_to_the_attacker(self):
        text = self.summary()
        self.assertIn("close a path to the attacker without asking", text)
        self.assertIn("closing it for everyone still waits for you", text)

    def test_for_everyone_only_when_the_operator_said_so(self):
        self.assertIn("to the attacker or for everyone, without asking",
                      self.summary(agent_closes_everyone=True))

    def test_the_setting_has_one_spelling_that_widens_it(self):
        self.assertTrue(_agent_closes_everyone({"MIRAGE_AGENT_CLOSES": " Everyone "}))
        for value in ("", "attacker", "all", "yes", "true", "everyone!"):
            self.assertFalse(_agent_closes_everyone({"MIRAGE_AGENT_CLOSES": value}), value)
        self.assertFalse(_agent_closes_everyone({}))


if __name__ == "__main__":
    unittest.main()
