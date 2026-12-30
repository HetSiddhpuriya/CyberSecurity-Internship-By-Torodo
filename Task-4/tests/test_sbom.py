import unittest

import _paths
from vulntriage.sbom import load_components


@unittest.skipIf(_paths.KIT is None, "kit data not found")
class Sbom(unittest.TestCase):
    def test_app_name_and_components(self):
        app, comps = load_components(_paths.KIT / "sboms" / "payments-adapter.cdx.json")
        self.assertEqual(app, "payments-adapter")
        self.assertTrue(comps)
        self.assertTrue(all(c["purl"].startswith("pkg:") for c in comps))

    def test_versions_are_strings_or_none(self):
        _, comps = load_components(_paths.KIT / "sboms" / "booking-web.cdx.json")
        self.assertTrue(all(c["version"] is None or isinstance(c["version"], str) for c in comps))


if __name__ == "__main__":
    unittest.main()
