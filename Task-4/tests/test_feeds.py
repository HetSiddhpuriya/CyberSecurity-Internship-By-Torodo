import unittest

import _paths
from vulntriage.feeds import load_opa


@unittest.skipIf(_paths.KIT is None, "kit data not found")
class Feeds(unittest.TestCase):
    def test_opa_loads(self):
        advs = load_opa(_paths.KIT / "advisories" / "opa-feed.json")
        self.assertGreater(len(advs), 100)
        a = next(x for x in advs if x["id"] == "OPA-2026-0105")
        self.assertEqual(a["package"], "tup-jwt")
        self.assertEqual(len(a["ranges"]), 2)


if __name__ == "__main__":
    unittest.main()
