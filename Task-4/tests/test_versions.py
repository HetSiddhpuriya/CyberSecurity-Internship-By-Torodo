import csv
import unittest

import _paths
from vulntriage import versions


def vectors(ecosystem):
    with open(_paths.DATA / "version_vectors.csv", newline="", encoding="utf-8") as f:
        return [r for r in csv.DictReader(f) if r["ecosystem"] == ecosystem]


class VersionVectors(unittest.TestCase):
    def check(self, ecosystem):
        rows = vectors(ecosystem)
        self.assertGreater(len(rows), 10)
        wrong = []
        for r in rows:
            want = int(r["expected"])
            got = versions.compare(ecosystem, r["a"], r["b"])
            back = versions.compare(ecosystem, r["b"], r["a"])
            if (got, back) != (want, -want):
                wrong.append(f"  {r['a']} vs {r['b']}: expected {want}, got {got} (reversed: {back}) - {r['why']}")
        if wrong:
            self.fail(f"{len(wrong)} of {len(rows)} {ecosystem} comparisons are wrong:\n" + "\n".join(wrong))

    def test_jsreg(self):
        self.check("jsreg")

    def test_pyreg(self):
        self.check("pyreg")

    def test_osdeb(self):
        self.check("osdeb")


class Prerelease(unittest.TestCase):
    def test_jsreg_prerelease(self):
        self.assertTrue(versions.is_prerelease("jsreg", "2.5.0-rc.1"))
        self.assertFalse(versions.is_prerelease("jsreg", "2.5.0+build.3"))


if __name__ == "__main__":
    unittest.main()
