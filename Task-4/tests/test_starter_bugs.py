"""Regression tests specifically catching the planted bugs in starter/vulntriage."""
import unittest

import _paths  # noqa: F401
from vulntriage.cvss import base_score, severity_band
from vulntriage.purl import package_name, parse_purl
from vulntriage.sbom import load_components
from vulntriage.versions import compare, normalise_name, semver_compare


class StarterBugs(unittest.TestCase):
    def test_bug1_semver_numeric_prerelease_identifiers(self):
        # String comparison wrongly treats "10" < "9"
        self.assertEqual(semver_compare("3.0.0-beta.10", "3.0.0-beta.9"), 1)
        self.assertEqual(semver_compare("3.0.0-beta.2", "3.0.0-beta.11"), -1)
        self.assertEqual(semver_compare("1.0.0-01", "1.0.0-1"), 0)

    def test_bug2_purl_drops_qualifiers_and_unquotes_version(self):
        p = parse_purl("pkg:osdeb/osbase/lumssh-client@1%3A8.4p1-5?arch=amd64&distro=bookworm")
        self.assertEqual(p["version"], "1:8.4p1-5")
        self.assertEqual(package_name(p), "lumssh-client")

        unversioned_q = parse_purl("pkg:jsreg/%40ghatpath/pol-cache?vcs_url=git")
        self.assertIsNone(unversioned_q["version"])
        self.assertEqual(package_name(unversioned_q), "@ghatpath/pol-cache")

    def test_bug3_cvss_uses_roundup_not_bankers_rounding(self):
        # Raw score 8.9304... -> normal round() gives 8.9 (high), Roundup gives 9.0 (critical)
        vec = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H"
        self.assertEqual(base_score(vec), 9.0)
        self.assertEqual(severity_band(base_score(vec)), "critical")

    @unittest.skipIf(_paths.KIT is None, "kit data not found")
    def test_bug4_sbom_loads_nested_components(self):
        # booking-web has 74 top-level + 14 nested = 88 entries (including nested bha-pdf, tup-jwt)
        _, comps = load_components(_paths.KIT / "sboms" / "booking-web.cdx.json")
        self.assertEqual(len(comps), 88)
        bha_pdf = [c for c in comps if c["name"] == "bha-pdf"]
        self.assertEqual(len(bha_pdf), 1)
        self.assertEqual(bha_pdf[0]["version"], "4.0.1")

        # ops-dashboard has 41 top-level + 3 nested = 44 entries
        _, ops_comps = load_components(_paths.KIT / "sboms" / "ops-dashboard.cdx.json")
        self.assertEqual(len(ops_comps), 44)

    def test_pyreg_name_normalisation_and_prerelease_helpers(self):
        self.assertEqual(normalise_name("pyreg", "Rin_Socket.Utils"), "rin-socket-utils")
        self.assertEqual(normalise_name("pyreg", "Fen.Pay"), "fen-pay")
        self.assertEqual(compare("jsreg", "1.10.0", "1.9.3"), 1)

    def test_step4_six_version_pairs(self):
        pairs = [
            ("jsreg", "1.10.0", "1.9.3", 1),
            ("jsreg", "v1.9.4", "1.9.4", 0),
            ("jsreg", "3.0.0-beta.10", "3.0.0-beta.9", 1),
            ("jsreg", "2.4.0-rc.2", "2.4.0", -1),
            ("pyreg", "2.0", "2.0.0", 0),
            ("osdeb", "1:2.4.1-3", "2.6.0-1", 1),
        ]
        for eco, a, b, expected in pairs:
            self.assertEqual(compare(eco, a, b), expected)
            self.assertEqual(compare(eco, b, a), -expected)


if __name__ == "__main__":
    unittest.main()
