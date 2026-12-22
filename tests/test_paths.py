"""A closed path stays closed however the attacker spells it — and closes
nothing else."""
import unittest

from mirage.paths import MAX_PATH, canonical, closable, covering, interpretations

CLOSED = "/api/orders"
FULLWIDTH_A, FULLWIDTH_SOLIDUS = chr(0xFF41), chr(0xFF0F)


def reaches(raw: str, closed: str = CLOSED) -> bool:
    return closed in interpretations(raw)


class BypassSpellingTests(unittest.TestCase):
    def test_every_spelling_of_the_closed_path_reaches_it(self):
        for raw in (
            "/api/orders",
            "/api/orders/",                       # trailing slash
            "/API/Orders",                        # case
            "//api///orders",                     # doubled slashes
            "/api/./orders",                      # dot segment
            "/x/../api/orders",                   # parent segment
            "/api/orders/.",
            "/api/orders/x/..",
            "/%61pi/orders",                      # percent-encoded letter
            "/api%2Forders",                      # encoded slash
            "/api/%6Frders",
            "/%2561pi/orders",                    # double-encoded
            "/%252561pi/orders",                  # triple-encoded
            "/api/orders;jsessionid=1",           # path parameter
            "/api;v=1/orders",
            "/api\\orders",                       # backslash
            "/api%5Corders",
            "/api/orders#frag",                   # our forwarder strips the fragment
            "/api/orders%00.png",                 # NUL truncation
            "/api/orders%20",                     # trailing space
            "/api/orders.",                       # trailing dot
            "/api/%2e/orders",                    # encoded dot segment
            "/x/%2e%2e/api/orders",
            "/api/orders%2f",
            "http://anything.example/api/orders", # absolute-form target
            f"/{FULLWIDTH_A}pi/orders",           # fullwidth letter (NFKC)
            f"/api{FULLWIDTH_SOLIDUS}orders",     # fullwidth solidus
            "/api/orders%09",                     # control character
            "/api/orders%3Fid=1",                 # encoded query separator
        ):
            self.assertTrue(reaches(raw), raw)

    def test_other_paths_are_left_alone(self):
        for raw in (
            "/", "/index.html", "/static/app.js", "/favicon.ico", "/api", "/api/order",
            "/api/orders2", "/api/orders/123", "/api/orders.json", "/api/v2/orders",
            "/orders", "/search%20x", "/user/~bob", "/a+b", "/api/ordersx/..%2f..",
            "/%252525252561pi/orders",            # decoded deeper than any app would
        ):
            self.assertFalse(reaches(raw), raw)

    def test_parent_segments_cannot_climb_out_of_the_root(self):
        self.assertTrue(reaches("/../../api/orders"))
        self.assertEqual(interpretations("/.."), frozenset({"/"}))


class CanonicalTests(unittest.TestCase):
    def test_canonical_is_stable(self):
        for raw in ("/api/orders", "/API/Orders/", "/a%20b", "/100%25", "/%2561", "/x/../y;z"):
            once = canonical(raw)
            self.assertEqual(canonical(once), once, raw)

    def test_canonical_examples(self):
        self.assertEqual(canonical("/API//Orders/"), "/api/orders")
        self.assertEqual(canonical("/a%20b"), "/a b")
        self.assertEqual(canonical("/%2561dmin"), "/admin")

    def test_a_stored_path_is_reached_by_its_encoded_request(self):
        self.assertIn(canonical("/a%20b"), interpretations("/a%20b"))
        self.assertIn(canonical("/a%20b"), interpretations("/A%2520B/"))


class ClosableTests(unittest.TestCase):
    def test_returns_the_canonical_form(self):
        self.assertEqual(closable("/Admin/"), "/admin")
        self.assertEqual(closable("/.git"), "/.git")

    def test_refuses_what_is_not_a_path_to_close(self):
        for bad in ("", "api/orders", "https://example.com/x", "/x?id=1", "/x#y", "/",
                    "//", "/./", "/a/..", "/" + "a" * MAX_PATH, None, 7):
            with self.assertRaises(ValueError, msg=repr(bad)):
                closable(bad)


class CoveringTests(unittest.TestCase):
    def test_exact_covers_only_itself(self):
        self.assertEqual(covering(interpretations("/admin/"), {"/admin"}, ()), "/admin")
        self.assertIsNone(covering(interpretations("/admin/users"), {"/admin"}, ()))

    def test_a_subtree_covers_what_lies_beneath_and_not_its_neighbours(self):
        self.assertEqual(covering(interpretations("/admin"), (), {"/admin"}), "/admin")
        self.assertEqual(covering(interpretations("/Admin/users/7"), (), {"/admin"}), "/admin")
        self.assertEqual(covering(interpretations("/x/..%2fadmin%2Fusers"), (), {"/admin"}), "/admin")
        self.assertIsNone(covering(interpretations("/administrator"), (), {"/admin"}))
        self.assertIsNone(covering(interpretations("/admin2/users"), (), {"/admin"}))

    def test_nothing_closed_covers_nothing(self):
        self.assertIsNone(covering(interpretations("/admin"), (), ()))


if __name__ == "__main__":
    unittest.main()
