"""Unit tests for SEC feed loading, alias grouping, and version edge cases."""
import tempfile
import unittest
from pathlib import Path

import _paths
from vulntriage.feeds import alias_groups, load_opa, load_sec
from vulntriage.versions import is_prerelease, major_part


class FeedsFull(unittest.TestCase):
    @unittest.skipIf(_paths.KIT is None, "kit data not found")
    def test_sec_loads_and_merges_withdrawn(self):
        sec = load_sec(_paths.KIT / "advisories" / "sec-bulletins.csv")
        self.assertEqual(len(sec), 17)
        withdrawn = [a for a in sec if a["withdrawn"]]
        self.assertEqual([a["id"] for a in withdrawn], ["SEC-2026-132"])
        hal = next(a for a in sec if a["id"] == "SEC-2026-112")
        self.assertEqual(hal["aliases"], ["OPA-2026-0753"])
        self.assertIsNone(hal["ranges"][0]["fixed"])
        self.assertIsNone(hal["ranges"][0]["last_affected"])

    def test_sec_merges_multiple_rows_same_bulletin(self):
        csv_text = (
            "bulletin_id,aliases,ecosystem,package,introduced,fixed,last_affected,cvss_vector,published,status,title\n"
            "SEC-2026-900,OPA-2026-9001,jsreg,foo,1.0.0,1.2.0,,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,2026-01-01,active,t1\n"
            "SEC-2026-900,OPA-2026-9002,jsreg,foo,2.0.0,,2.1.0,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,2026-01-01,active,t1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sec.csv"
            p.write_text(csv_text, encoding="utf-8")
            recs = load_sec(p)
        self.assertEqual(len(recs), 1)
        self.assertEqual(len(recs[0]["ranges"]), 2)
        self.assertEqual(recs[0]["aliases"], ["OPA-2026-9001", "OPA-2026-9002"])

    def test_alias_groups_chains_and_missing_records(self):
        advs = [
            {"id": "SEC-2026-010", "aliases": ["OPA-2026-0500"]},
            {"id": "OPA-2026-0500", "aliases": ["OPA-2026-0200", "SEC-2026-999"]},
            {"id": "SEC-2026-020", "aliases": []},
        ]
        groups = alias_groups(advs)
        self.assertEqual(
            groups,
            {
                "OPA-2026-0200": ["OPA-2026-0200", "OPA-2026-0500", "SEC-2026-010", "SEC-2026-999"],
                "SEC-2026-020": ["SEC-2026-020"],
            },
        )

    @unittest.skipIf(_paths.KIT is None, "kit data not found")
    def test_kit_alias_groups_counts(self):
        all_advs = load_opa(_paths.KIT / "advisories" / "opa-feed.json") + load_sec(
            _paths.KIT / "advisories" / "sec-bulletins.csv"
        )
        groups = alias_groups(all_advs)
        self.assertEqual(len(groups), 189)
        self.assertIn("SEC-2026-060", groups["OPA-2026-0115"])
        self.assertIn("SEC-2026-063", groups["OPA-2026-0116"])


class VersionExtras(unittest.TestCase):
    def test_prerelease_all_ecosystems(self):
        self.assertTrue(is_prerelease("pyreg", "3.1rc1"))
        self.assertTrue(is_prerelease("pyreg", "4.0.dev3"))
        self.assertTrue(is_prerelease("pyreg", "1.4.post1.dev2"))
        self.assertFalse(is_prerelease("pyreg", "1.4.post1"))
        self.assertTrue(is_prerelease("osdeb", "2.6.0~rc1-1"))
        self.assertFalse(is_prerelease("osdeb", "2.6.0-1+deb12u1~not_in_rev"))
        self.assertFalse(is_prerelease("osdeb", "2.6.0-1"))

    def test_major_part_all_ecosystems(self):
        self.assertNotEqual(major_part("jsreg", "v1.9.4"), major_part("jsreg", "2.0.0"))
        self.assertEqual(major_part("pyreg", "1.4.post1"), major_part("pyreg", "1.9"))
        self.assertNotEqual(major_part("osdeb", "1:2.4.1-3"), major_part("osdeb", "2.6.0-1"))
        self.assertEqual(major_part("osdeb", "2.31-13+deb11u5"), major_part("osdeb", "2.36-9"))


if __name__ == "__main__":
    unittest.main()
