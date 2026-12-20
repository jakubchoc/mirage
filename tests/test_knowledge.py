"""The knowledge pack cites standard identifiers for what the detector saw, and
those identifiers ride in the inference layer of the evidence package — never
among the observed facts, because a classification is interpretation, not fact.
"""
import json
import unittest

from mirage import evidence, knowledge
from mirage.detector import classify
from mirage.engine import Detection
from mirage.fingerprint import Request
from mirage.incident import Incident


def _incident(paths: list[str]) -> Incident:
    requests = [Request(path, 200, float(i) * 0.3) for i, path in enumerate(paths)]
    detection = Detection(actor="actor-1", verdict=classify(requests),
                          requests=tuple(requests), identity=None)
    return Incident(detection=detection)


class ReferencesForTest(unittest.TestCase):
    def test_injection_class_maps_to_weakness_and_technique(self):
        refs = {r.id for r in knowledge.references_for("injection", {"SQLi"})}
        self.assertIn("CWE-89", refs)
        self.assertIn("T1190", refs)

    def test_recon_maps_to_active_scanning(self):
        refs = {r.id for r in knowledge.references_for("recon", set())}
        self.assertIn("T1595", refs)
        self.assertIn("T1595.003", refs)

    def test_several_classes_dedupe_the_shared_technique(self):
        refs = [r.id for r in knowledge.references_for("injection", {"SQLi", "XSS", "NoSQL"})]
        self.assertEqual(refs.count("T1190"), 1)
        self.assertIn("CWE-79", refs)
        self.assertIn("CWE-943", refs)

    def test_a_clean_session_cites_nothing(self):
        self.assertEqual(knowledge.references_for("none", set()), ())

    def test_every_class_has_a_mapping(self):
        from mirage.detector import _PAYLOAD_CLASSES
        for name, _ in _PAYLOAD_CLASSES:
            self.assertTrue(knowledge.references_for("injection", {name}), name)

    def test_urls_are_canonical(self):
        for ref in knowledge.references_for("injection", {"SQLi"}):
            self.assertTrue(ref.url.startswith("https://"), ref.url)
            if ref.scheme == "CWE":
                self.assertIn("cwe.mitre.org", ref.url)
            if ref.scheme == "ATT&CK":
                self.assertIn("attack.mitre.org", ref.url)


class EvidenceCarriesReferencesTest(unittest.TestCase):
    def test_sql_injection_incident_is_classified_in_the_package(self):
        package = evidence.build(_incident([f"/x?id=1'+OR+1=1--#{i}" for i in range(6)]), b"secret-key")
        ids = {ref.id for ref in package.inference.references}
        self.assertIn("CWE-89", ids)
        payload = json.loads(evidence.to_json(package))
        self.assertIn("CWE-89", {r["id"] for r in payload["inference"]["references"]})

    def test_references_live_in_inference_not_facts(self):
        package = evidence.build(_incident([f"/x?id=1'+OR+1=1--#{i}" for i in range(6)]), b"secret-key")
        facts_json = json.dumps([f.detail for f in package.facts])
        self.assertNotIn("CWE-89", facts_json)

    def test_classification_does_not_break_the_signature(self):
        package = evidence.build(_incident([f"/x?id=1'+OR+1=1--#{i}" for i in range(6)]), b"secret-key")
        ok, _ = evidence.verify(package, b"secret-key")
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
