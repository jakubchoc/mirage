"""Which addresses belong to one attacker — so a path closed to him is closed
to all of him, follows him, and is closed to nobody else."""
import shutil
import tempfile
import unittest
from pathlib import Path

from mirage.attribution import LEAD_IN_SECONDS, MIN_REQUESTS, addresses_of, attackers, follow, going_after
from mirage.closures import Closures
from mirage.detector import Signal, Verdict
from mirage.directives import MARK_BLOCKED, MARK_SLOW, DirectiveStore
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.tripwire import TIER_CREDENTIAL, TIER_FETCH, Touch

NOW = 1_000_000.0
A1, A2, B1 = "203.0.113.9", "203.0.113.40", "192.0.2.77"
OFFICE, HOME = "198.51.100.7", "198.51.100.200"
HOSTILE = Verdict(True, 0.9, "recon", (Signal("path_guessing", 1.0, "blind path guessing"),))


def _scan(*sources: str, start: float = NOW, actor: str = "actor 01", touches=()) -> Incident:
    """A scanner's session; with several sources, one session seen from several addresses."""
    requests = [Request(f"/p/{i}", 404, start + i, sources[i % len(sources)]) for i in range(8)]
    return Incident(Detection(actor, requests, HOSTILE), None, tuple(touches))


def _other_tool(source: str, actor: str = "actor 09") -> Incident:
    """A different attacker: slow credential guessing against one path."""
    requests = [Request("/login", 200 if i % 5 == 0 else 401, NOW + i * 41.0, source) for i in range(40)]
    return Incident(Detection(actor, requests, HOSTILE))


def _visitor(source: str, start: float, actor: str = "actor 05", enforced: str = "") -> Incident:
    requests = [Request(f"/products/{i}", 200, start + i * 10, source, enforced=enforced) for i in range(3)]
    return Incident(Detection(actor, requests, Verdict(False, 0.1, "none", ())))


def _sets(incidents: list[Incident]) -> list[tuple[str, ...]]:
    return sorted(tuple(sorted(group)) for group in attackers(incidents))


class AttackerTests(unittest.TestCase):
    def test_one_session_from_one_address(self):
        self.assertEqual(_sets([_scan(A1)]), [(A1,)])

    def test_nobody_flagged_is_nobody(self):
        self.assertEqual(attackers([_visitor(OFFICE, NOW)]), [])
        self.assertEqual(attackers([]), [])

    def test_a_session_that_mixes_addresses_lends_none_of_them(self):
        """Segmented by behaviour alone, one session can hold an attacker and a
        visitor. Neither address is taken from it."""
        self.assertEqual(attackers([_scan(A1, OFFICE)]), [])
        self.assertEqual(_sets([_scan(A1, OFFICE), _scan(A2, start=NOW + 300, actor="actor 02")]), [(A2,)])

    def test_two_sessions_from_one_address_are_one_attacker(self):
        incidents = [_scan(A1), _other_tool(A1, actor="actor 10"), _other_tool(B1, actor="actor 11")]
        self.assertIn(A1, next(group for group in attackers(incidents) if B1 in group))

    def test_the_same_tool_and_playbook_from_two_addresses_is_one_attacker(self):
        """He moved: a second address behaving exactly as the first."""
        incidents = [_scan(A1), _scan(A2, start=NOW + 300, actor="actor 02")]
        self.assertEqual(_sets(incidents), [tuple(sorted((A1, A2)))])

    def test_a_different_attacker_stays_separate(self):
        incidents = [_scan(A1), _scan(A2, start=NOW + 300, actor="actor 02"), _other_tool(B1)]
        self.assertEqual(_sets(incidents), sorted([(B1,), tuple(sorted((A1, A2)))]))

    def test_two_of_them_alone_are_still_told_apart_or_joined_correctly(self):
        """The link must not depend on how many attackers are in view (a z-score
        over two sessions calls any difference at all a large one)."""
        self.assertEqual(_sets([_scan(A1), _scan(A2, start=NOW + 300, actor="actor 02")]),
                         [tuple(sorted((A1, A2)))])
        self.assertEqual(_sets([_scan(A1), _other_tool(B1)]), sorted([(A1,), (B1,)]))

    def test_what_our_own_hold_and_closure_did_to_him_does_not_hide_him(self):
        """After the edge starts holding one address and refusing the closed path
        to it, its traffic looks different — slower, and all 503. That is our
        doing: the address he moves to must still be recognised as him."""
        first = _scan(A1)
        shaped = first.detection.requests + [
            Request("/api/orders", 200, NOW + 20 + 8 * i, A1, enforced=MARK_SLOW) for i in range(6)] + [
            Request("/api/orders", 503, NOW + 80 + i, A1, enforced=MARK_BLOCKED) for i in range(12)]
        incidents = [Incident(Detection("actor 01", shaped, HOSTILE)), _scan(A2, start=NOW + 300, actor="actor 02")]
        self.assertEqual(_sets(incidents), [tuple(sorted((A1, A2)))])

    def test_too_little_behaviour_links_nobody(self):
        few = [Request(f"/p/{i}", 404, NOW + 300 + i, A2) for i in range(MIN_REQUESTS - 1)]
        incidents = [_scan(A1), Incident(Detection("actor 02", few, HOSTILE))]
        self.assertEqual(_sets(incidents), sorted([(A1,), (A2,)]))

    def test_touching_his_decoy_links_nobody(self):
        """A bystander's browser can be lured into fetching a URL, and actor labels
        are positional: a decoy touch is evidence for the report, not a reason to
        close a path to the address it came from."""
        for tier in (TIER_FETCH, TIER_CREDENTIAL):
            touch = Touch("actor 01", "token", tier, "/backup.zip", HOME, "Mozilla", NOW + 900)
            self.assertEqual(_sets([_scan(A1, touches=[touch])]), [(A1,)], tier)

    def test_garbage_in_the_log_is_not_an_address(self):
        self.assertEqual(attackers([_scan("unknown")]), [])
        self.assertEqual(attackers([_scan(A1, "unknown")]), [])


class SharedAddressTests(unittest.TestCase):
    def test_an_address_that_also_carries_normal_traffic_is_left_out(self):
        incidents = [_scan(A1), _scan(OFFICE, start=NOW + 300, actor="actor 02"),
                     _visitor(OFFICE, NOW + 400)]
        self.assertEqual(_sets(incidents), [(A1,)])

    def test_normal_traffic_long_before_the_attack_counts_too(self):
        incidents = [_scan(OFFICE), _visitor(OFFICE, NOW - LEAD_IN_SECONDS - 600)]
        self.assertEqual(attackers(incidents), [])

    def test_his_own_arrival_just_before_the_attack_does_not(self):
        incidents = [_scan(A1), _visitor(A1, NOW - 50)]
        self.assertEqual(_sets(incidents), [(A1,)])

    def test_a_session_our_own_hold_shaped_proves_nothing(self):
        incidents = [_scan(A1), _visitor(A1, NOW + 100, enforced=MARK_SLOW)]
        self.assertEqual(_sets(incidents), [(A1,)])

    def test_nor_does_knocking_on_the_closed_door(self):
        """Refused requests are answered at once and can look calm: they are not
        a neighbour's traffic, or he could talk himself out of the closure."""
        incidents = [_scan(A1), _visitor(A1, NOW + 100, enforced=MARK_BLOCKED)]
        self.assertEqual(_sets(incidents), [(A1,)])


class AddressesOfTests(unittest.TestCase):
    def test_it_finds_the_rest_of_him(self):
        incidents = [_scan(A1), _scan(A2, start=NOW + 300, actor="actor 02"), _other_tool(B1)]
        self.assertEqual(addresses_of([A2], incidents), tuple(sorted((A1, A2))))

    def test_what_was_named_is_kept_even_if_nothing_links_it(self):
        self.assertEqual(addresses_of([HOME, "nonsense"], [_scan(A1)]), (HOME,))

    def test_a_shared_address_is_not_a_bridge_to_him(self):
        incidents = [_scan(A1), _scan(OFFICE, start=NOW + 300, actor="actor 02"), _visitor(OFFICE, NOW + 400)]
        self.assertEqual(addresses_of([A1], incidents), (A1,))
        self.assertEqual(addresses_of([OFFICE], incidents), (OFFICE,))


def _exploit(source: str, path: str = "/api/orders?id=1%27", start: float = NOW, actor: str = "actor 20",
             count: int = 3) -> Incident:
    """A flagged session going after one path — too short to fingerprint."""
    requests = [Request(path, 500, start + i * 3.0, source) for i in range(count)]
    return Incident(Detection(actor, requests, HOSTILE))


class FollowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        self.store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(self.store.close)
        self.closures = Closures(self.store)

    def test_any_flagged_address_going_after_the_closed_path_is_refused_it_too(self):
        """He changes address and carries on: no judging of likeness is needed to
        see that this is the hole being used again."""
        self.closures.close("/api/orders", addresses=A1)
        incidents = [_exploit(A1), _exploit(A2, "/API/orders/?id=2", actor="actor 21"),
                     _exploit(B1, "/%61pi/orders?id=3", actor="actor 22")]
        self.assertEqual(follow(self.closures, incidents), 2)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, tuple(sorted((A1, A2, B1))))

    def test_an_attacker_busy_elsewhere_is_not_pulled_into_it(self):
        self.closures.close("/api/orders", addresses=A1)
        incidents = [_exploit(A1), _exploit(B1, "/admin/config", actor="actor 22"),
                     _exploit(A2, "/api/orders/7/items", actor="actor 21")]
        self.assertEqual(follow(self.closures, incidents), 0)

    def test_a_subtree_closure_reaches_whoever_goes_beneath_it(self):
        self.closures.close("/api/orders", addresses=A1, subtree=True)
        incidents = [_exploit(A2, "/api/orders/7/items", actor="actor 21")]
        self.assertEqual(follow(self.closures, incidents), 1)

    def test_a_visitor_using_the_closed_path_is_never_added(self):
        self.closures.close("/api/orders", addresses=A1)
        closure, = self.closures.active()
        visit = Incident(Detection("actor 05", [Request("/api/orders?id=1", 200, NOW + i * 30, HOME)
                                                for i in range(6)], Verdict(False, 0.1, "none", ())))
        self.assertEqual(going_after(closure, [_exploit(A1), visit]), {A1})
        self.assertEqual(follow(self.closures, [_exploit(A1), visit]), 0)

    def test_nor_is_anyone_from_a_session_that_mixes_addresses(self):
        self.closures.close("/api/orders", addresses=A1)
        mixed = Incident(Detection("actor 21", [Request("/api/orders?id=1%27", 500, NOW + i, (A2, HOME)[i % 2])
                                                for i in range(6)], HOSTILE))
        self.assertEqual(follow(self.closures, [_exploit(A1), mixed]), 0)

    def test_nor_is_an_address_that_also_carries_normal_traffic(self):
        self.closures.close("/api/orders", addresses=A1)
        incidents = [_exploit(A1), _exploit(OFFICE, actor="actor 21"), _visitor(OFFICE, NOW + 200)]
        self.assertEqual(follow(self.closures, incidents), 0)

    def test_a_closure_for_the_attacker_grows_to_his_other_addresses(self):
        self.closures.close("/api/orders", addresses=A1)
        incidents = [_scan(A1), _scan(A2, start=NOW + 300, actor="actor 02"), _other_tool(B1)]
        self.assertEqual(follow(self.closures, incidents), 1)
        closure, = self.closures.active()
        self.assertEqual(closure.addresses, tuple(sorted((A1, A2))))
        self.assertEqual(follow(self.closures, incidents), 0)

    def test_a_closure_for_everyone_and_an_unrelated_attacker_are_left_alone(self):
        self.closures.close("/api/orders")
        self.closures.close("/admin", addresses=B1)
        incidents = [_scan(A1), _scan(A2, start=NOW + 300, actor="actor 02")]
        self.assertEqual(follow(self.closures, incidents), 0)

    def test_it_never_reaches_an_address_with_normal_traffic(self):
        self.closures.close("/api/orders", addresses=A1)
        incidents = [_scan(A1), _scan(OFFICE, start=NOW + 300, actor="actor 02"), _visitor(OFFICE, NOW + 400)]
        self.assertEqual(follow(self.closures, incidents), 0)


if __name__ == "__main__":
    unittest.main()
