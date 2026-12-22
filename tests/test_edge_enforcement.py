"""The edge carries out the console's decision to slow a client: it holds that
client's requests before they reach the app, bounds how many it will hold, and
never acts on an address a client merely claimed."""
import ipaddress
import json
import shutil
import tempfile
import threading
import unittest
from pathlib import Path

from mirage.__main__ import _directive_feed, _request_logger
from mirage.agentbait import AgentBait
from mirage.appmodel import learn
from mirage.directives import DirectiveFeed, DirectiveStore, Kind
from mirage.edge import (
    Edge, Proxied, _SLOWED_IN_FLIGHT_PER_CLIENT, client_address, trusted_proxies,
)
from mirage.watermark import LinkageStore, Watermarker

SECRET = b"\x02" * 32
ATTACKER, VISITOR, PROXY = "203.0.113.9", "198.51.100.7", "10.0.0.2"


def _request(ip: str, path: str = "/", cf_ip: str = "") -> dict:
    return {"path": path, "query": "", "host": "app.test", "cookie": "", "authorization": "",
            "body": "", "ip": ip, "cf_ip": cf_ip, "ua": "test", "ts": 1_000_000.0}


class EnforcementCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.store = DirectiveStore(Path(self.tmp) / "directives.db")
        self.addCleanup(self.store.close)
        self.slept: list[float] = []
        self.forwarded: list[dict] = []
        self.logged: list[dict] = []

    def edge(self, trusted="none", feed: bool = True, sleep=None) -> Edge:
        watermark_store = LinkageStore(Path(self.tmp) / f"wm{len(self.forwarded)}.db")
        agent_store = LinkageStore(Path(self.tmp) / f"ab{len(self.forwarded)}.db")
        self.addCleanup(agent_store.close)
        self.addCleanup(watermark_store.close)
        edge = Edge(
            upstream="http://upstream.invalid",
            watermarker=Watermarker(learn([]), SECRET, watermark_store),
            agentbait=AgentBait(SECRET, agent_store),
            on_request=self.logged.append,
            trusted_proxies=trusted_proxies(trusted) if trusted is not None else None,
            directive_feed=DirectiveFeed(self.store) if feed else None,
            sleep=sleep or self.slept.append,
        )

        def forward(method, request, headers, body):
            self.forwarded.append({"request": request, "headers": headers})
            return Proxied(200, [("Content-Type", "text/plain")], b"ok")

        edge._forward = forward
        return edge

    def slow(self, address: str, seconds: float = 8.0, edge: Edge | None = None) -> None:
        self.store.issue(Kind.SLOW_CLIENT, address, seconds, 600.0)
        if edge is not None:
            edge.directive_feed.refresh()


class HoldTests(EnforcementCase):
    def test_the_slowed_client_waits_before_reaching_the_app(self):
        order: list[str] = []
        edge = self.edge(sleep=lambda seconds: order.append(f"sleep {seconds:.0f}"))
        edge._forward = lambda *args: (order.append("forward"),
                                       Proxied(200, [("Content-Type", "text/plain")], b"ok"))[1]
        self.slow(ATTACKER, edge=edge)
        response = edge.handle(_request(ATTACKER, "/admin"), "GET", {}, b"")
        self.assertEqual(order, ["sleep 8", "forward"])
        self.assertEqual((response.status, response.body), (200, b"ok"))

    def test_nobody_else_waits(self):
        edge = self.edge()
        self.slow(ATTACKER, edge=edge)
        edge.handle(_request(VISITOR), "GET", {}, b"")
        self.assertEqual(self.slept, [])
        self.assertEqual(len(self.forwarded), 1)

    def test_an_expired_or_revoked_hold_stops_at_once(self):
        edge = self.edge()
        self.slow(ATTACKER, edge=edge)
        self.store.revoke(Kind.SLOW_CLIENT, ATTACKER)
        edge.directive_feed.refresh()
        edge.handle(_request(ATTACKER), "GET", {}, b"")
        self.assertEqual(self.slept, [])

    def test_held_requests_are_logged_with_our_mark(self):
        edge = self.edge()
        self.slow(ATTACKER, edge=edge)
        edge.handle(_request(ATTACKER, "/a"), "GET", {}, b"")
        edge.handle(_request(VISITOR, "/b"), "GET", {}, b"")
        self.assertEqual([entry.get("enforced") for entry in self.logged], ["slow", None])

    def test_without_a_feed_the_edge_enforces_nothing(self):
        edge = self.edge(feed=False)
        self.slow(ATTACKER)
        edge.handle(_request(ATTACKER), "GET", {}, b"")
        self.assertEqual(self.slept, [])


class BoundTests(EnforcementCase):
    def test_a_slowed_client_cannot_pile_up_held_requests(self):
        release, entered = threading.Event(), threading.Semaphore(0)

        def block(_seconds):
            entered.release()
            release.wait(5)

        edge = self.edge(sleep=block)
        self.slow(ATTACKER, edge=edge)
        workers = [threading.Thread(target=edge.handle, args=(_request(ATTACKER), "GET", {}, b""))
                   for _ in range(_SLOWED_IN_FLIGHT_PER_CLIENT)]
        for worker in workers:
            worker.start()
        for _ in workers:
            self.assertTrue(entered.acquire(timeout=5))
        try:
            refused = edge.handle(_request(ATTACKER, "/over"), "GET", {}, b"")
            self.assertEqual(refused.status, 429)
            self.assertIn(("Cache-Control", "no-store"), refused.headers)
            self.assertEqual(self.forwarded, [])                      # never reached the app
            self.assertEqual(self.logged[-1]["enforced"], "refused")
            # another client is not affected by his queue
            self.assertEqual(edge.handle(_request(VISITOR), "GET", {}, b"").status, 200)
        finally:
            release.set()
            for worker in workers:
                worker.join(5)
        # his slots are free again once the held requests finish
        self.assertEqual(edge._slowed, {})
        edge.sleep = self.slept.append
        self.assertEqual(edge.handle(_request(ATTACKER), "GET", {}, b"").status, 200)

    def test_a_failing_upstream_still_frees_the_slot(self):
        edge = self.edge()
        self.slow(ATTACKER, edge=edge)

        def boom(*args):
            raise RuntimeError("upstream fell over")

        edge._forward = boom
        with self.assertRaises(RuntimeError):
            edge.handle(_request(ATTACKER), "GET", {}, b"")
        self.assertEqual(edge._slowed, {})


class ClientIdentityTests(EnforcementCase):
    def test_enforcing_requires_a_declared_trust_boundary(self):
        with self.assertRaises(ValueError):
            self.edge(trusted=None, feed=True)

    def test_direct_mode_ignores_a_claimed_address(self):
        """An attacker cannot dodge his hold by claiming to be someone else,
        nor point a hold at someone by claiming their address."""
        edge = self.edge(trusted="none")
        self.slow(ATTACKER, edge=edge)
        edge.handle(_request(ATTACKER, cf_ip=VISITOR), "GET", {"CF-Connecting-IP": VISITOR}, b"")
        self.assertEqual(self.slept, [8.0])                            # still held as himself
        self.assertEqual(client_address(self.logged[-1]), ATTACKER)    # and logged as himself
        self.assertNotIn("CF-Connecting-IP", self.forwarded[-1]["headers"])

        self.slept.clear()
        edge.handle(_request(VISITOR, cf_ip=ATTACKER), "GET", {"CF-Connecting-IP": ATTACKER}, b"")
        self.assertEqual(self.slept, [])                               # naming him does not hold you

    def test_a_trusted_proxy_speaks_for_the_client(self):
        edge = self.edge(trusted="10.0.0.0/8")
        self.slow(ATTACKER, edge=edge)
        edge.handle(_request(PROXY, cf_ip=ATTACKER), "GET", {"CF-Connecting-IP": ATTACKER}, b"")
        self.assertEqual(self.slept, [8.0])
        self.assertEqual(client_address(self.logged[-1]), ATTACKER)
        self.assertEqual(self.forwarded[-1]["headers"].get("CF-Connecting-IP"), ATTACKER)

        self.slept.clear()
        edge.handle(_request(PROXY, cf_ip=VISITOR), "GET", {"CF-Connecting-IP": VISITOR}, b"")
        self.assertEqual(self.slept, [])

    def test_an_untrusted_peer_cannot_speak_for_anyone(self):
        edge = self.edge(trusted="10.0.0.0/8")
        self.slow(VISITOR, edge=edge)
        edge.handle(_request(ATTACKER, cf_ip=VISITOR), "GET", {"cf-connecting-ip": VISITOR}, b"")
        self.assertEqual(self.slept, [])
        self.assertEqual(client_address(self.logged[-1]), ATTACKER)
        self.assertEqual(self.forwarded[-1]["headers"], {})

    def test_a_trusted_proxy_sending_garbage_falls_back_to_the_peer(self):
        edge = self.edge(trusted="10.0.0.0/8")
        edge.handle(_request(PROXY, cf_ip="not-an-address"), "GET", {}, b"")
        self.assertEqual(client_address(self.logged[-1]), PROXY)

    def test_an_undeclared_edge_keeps_the_old_reading_and_enforces_nothing(self):
        edge = self.edge(trusted=None, feed=False)
        self.slow(ATTACKER)
        edge.handle(_request(PROXY, cf_ip=ATTACKER), "GET", {"CF-Connecting-IP": ATTACKER}, b"")
        self.assertEqual(client_address(self.logged[-1]), ATTACKER)
        self.assertEqual(self.slept, [])


class TrustedProxyParsingTests(unittest.TestCase):
    def test_unset_means_never_declared(self):
        self.assertIsNone(trusted_proxies(""))
        self.assertIsNone(trusted_proxies("   "))

    def test_none_means_clients_connect_directly(self):
        self.assertEqual(trusted_proxies("none"), ())
        self.assertEqual(trusted_proxies(" NONE "), ())

    def test_addresses_and_ranges(self):
        self.assertEqual(trusted_proxies("10.0.0.2, 173.245.48.0/20,2400:cb00::/32"),
                         (ipaddress.ip_network("10.0.0.2/32"), ipaddress.ip_network("173.245.48.0/20"),
                          ipaddress.ip_network("2400:cb00::/32")))

    def test_a_typo_is_an_error_not_a_silent_open_door(self):
        for bad in ("cloudflare", "10.0.0.0/33", "10.0.0.2;10.0.0.3", "*"):
            with self.assertRaises(ValueError):
                trusted_proxies(bad)


class CommandLineTests(unittest.TestCase):
    def store(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        store = DirectiveStore(Path(tmp) / "directives.db")
        self.addCleanup(store.close)
        return store

    def test_an_undeclared_edge_closes_paths_but_is_told_why_it_will_not_slow(self):
        feed, lines = _directive_feed(None, disabled=False, open_store=self.store)
        self.assertIsNotNone(feed)
        self.assertFalse(feed.slows)
        self.assertTrue(any("closing paths — on" in line for line in lines))
        self.assertTrue(any("slowing clients — off" in line and "MIRAGE_TRUSTED_PROXIES" in line
                            for line in lines))

    def test_a_declared_edge_does_both(self):
        feed, lines = _directive_feed((), disabled=False, open_store=self.store)
        self.assertTrue(feed.slows)
        self.assertTrue(any("slowing clients — on" in line for line in lines))

    def test_no_enforce_wins(self):
        feed, lines = _directive_feed((), disabled=True, open_store=self.store)
        self.assertIsNone(feed)
        self.assertIn("--no-enforce", lines[0])

    def test_an_unavailable_store_turns_enforcement_off_not_the_edge(self):
        def broken():
            raise OSError("read-only volume")
        feed, lines = _directive_feed((), disabled=False, open_store=broken)
        self.assertIsNone(feed)
        self.assertIn("unavailable", lines[0])

    def test_the_request_log_records_only_our_own_mark(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        path = Path(tmp) / "requests.jsonl"
        log = _request_logger(str(path))
        self.addCleanup(next(cell.cell_contents for cell in log.__closure__
                             if hasattr(cell.cell_contents, "close")).close)
        log({**_request(ATTACKER, "/a"), "method": "GET", "status": 200, "enforced": "slow"})
        log({**_request(VISITOR, "/b"), "method": "GET", "status": 200})
        first, second = (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines())
        self.assertEqual((first["src"], first["enforced"]), (ATTACKER, "slow"))
        self.assertNotIn("enforced", second)


if __name__ == "__main__":
    unittest.main()
