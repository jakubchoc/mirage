"""The forensic package is tamper-evident and keeps facts apart from inference."""
import dataclasses
import json
import unittest

from mirage.brain import Assessment
from mirage.detector import Signal, Verdict
from mirage.engine import Detection
from mirage.evidence import build, summary, to_json, verify
from mirage.fingerprint import Request
from mirage.incident import Incident
from mirage.tripwire import TIER_CREDENTIAL, TIER_FETCH, Touch

SECRET = b"\x02" * 32
OTHER = b"\x03" * 32


def _incident(with_real_origin: bool = True) -> Incident:
    requests = [Request("/admin", 404, 1.0), Request("/.env", 404, 1.1), Request("/products?id=1'", 200, 1.2)]
    verdict = Verdict(True, 0.72, "recon", (Signal("recon", 0.8, "blind path guessing"),))
    detection = Detection("actor 01", requests, verdict, None)
    tier = TIER_CREDENTIAL if with_real_origin else TIER_FETCH
    touch = Touch("actor 01", "tok0123456789ab", tier, "/about/backup", "203.0.113.5", "curl/8.0", 2.0)
    return Incident(detection, None, (touch,))


class IntegrityTests(unittest.TestCase):
    def test_a_fresh_package_verifies_with_the_key(self):
        ok, reason = verify(build(_incident(), SECRET), SECRET)
        self.assertTrue(ok, reason)

    def test_chain_is_checkable_without_the_key(self):
        ok, reason = verify(build(_incident(), SECRET))
        self.assertTrue(ok)
        self.assertIn("signature not checked", reason)

    def test_a_wrong_key_fails_the_signature(self):
        ok, reason = verify(build(_incident(), SECRET), OTHER)
        self.assertFalse(ok)
        self.assertIn("signature", reason)

    def test_altering_a_fact_breaks_the_chain(self):
        package = build(_incident(), SECRET)
        poisoned = dataclasses.replace(package.facts[0], detail={"path": "/harmless", "status": 200})
        tampered = dataclasses.replace(package, facts=(poisoned,) + package.facts[1:])
        ok, reason = verify(tampered, SECRET)
        self.assertFalse(ok)
        self.assertIn("altered", reason)

    def test_reordering_facts_breaks_the_chain(self):
        package = build(_incident(), SECRET)
        swapped = dataclasses.replace(package, facts=(package.facts[1], package.facts[0]) + package.facts[2:])
        ok, _ = verify(swapped, SECRET)
        self.assertFalse(ok)


class LayerTests(unittest.TestCase):
    def test_facts_hold_observations_inference_holds_opinion(self):
        package = build(_incident(), SECRET, assessment=Assessment(
            "automated recon", "mapping the surface", "hold the tarpit", "medium", "slow", "heuristic"))
        kinds = {fact.kind for fact in package.facts}
        self.assertEqual(kinds, {"request", "decoy_touch"})
        self.assertEqual(package.inference.mode, "recon")
        self.assertTrue(package.inference.disclaimer)
        self.assertEqual(package.inference.assessment["recommendation"], "hold the tarpit")

    def test_credential_reuse_is_recorded_as_the_real_origin(self):
        package = build(_incident(with_real_origin=True), SECRET)
        origin = next(f for f in package.facts if f.kind == "decoy_touch")
        self.assertTrue(origin.detail["real_origin"])
        self.assertEqual(origin.detail["source_ip"], "203.0.113.5")
        self.assertIn("203.0.113.5", summary(package))

    def test_a_fetch_only_touch_is_not_a_real_origin(self):
        package = build(_incident(with_real_origin=False), SECRET)
        touch = next(f for f in package.facts if f.kind == "decoy_touch")
        self.assertFalse(touch.detail["real_origin"])

    def test_json_export_carries_both_layers_and_integrity(self):
        document = json.loads(to_json(build(_incident(), SECRET)))
        self.assertIn("facts", document)
        self.assertIn("inference", document)
        self.assertIn("signature", document["integrity"])


if __name__ == "__main__":
    unittest.main()
