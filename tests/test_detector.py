"""A bare quote is not an attack — the fix for the false-positive payload marker.

The old marker matched a lone apostrophe, so a search for "O'Brien" read as an
injection payload. The detector URL-decodes a path before matching, so these tests
go through that real path (not the raw regex): an ordinary quoted name is clean,
while a real break-out into SQL still fires — even when URL-encoded.
"""
import unittest

from mirage.detector import _injection_signals
from mirage.fingerprint import Request


def carries_payload(path: str) -> bool:
    requests = [Request(path, 200, 0.0), Request(path, 200, 1.0)]
    signal = next(s for s in _injection_signals(requests) if s.name == "injection_payloads")
    return signal.strength > 0.0


class PayloadMarkerTest(unittest.TestCase):
    def test_bare_quote_in_a_name_is_not_a_payload(self):
        for benign in ("/search?q=O'Brien", "/users?name=d'Artagnan", "/q=it%27s%20fine"):
            self.assertFalse(carries_payload(benign), benign)

    def test_real_sql_injection_still_matches(self):
        for payload in ("/login?u=' OR 1=1--", "/x?id=1'%20union%20select%20pw",
                        "/a?q=admin'--", "/i?id=1' or '1'='1"):
            self.assertTrue(carries_payload(payload), payload)

    def test_traversal_and_xss_still_match(self):
        for payload in ("/..%2f..%2fetc/passwd", "/p?x=<script>alert(1)</script>"):
            self.assertTrue(carries_payload(payload), payload)


if __name__ == "__main__":
    unittest.main()
