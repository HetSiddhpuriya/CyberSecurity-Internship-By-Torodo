import unittest

import _paths  # noqa: F401
from vulntriage.purl import package_name, parse_purl


class Purl(unittest.TestCase):
    def test_simple(self):
        p = parse_purl("pkg:jsreg/kel-log@3.3.0")
        self.assertEqual((p["ecosystem"], p["name"], p["version"]), ("jsreg", "kel-log", "3.3.0"))

    def test_scoped_jsreg_name(self):
        p = parse_purl("pkg:jsreg/%40ghatpath/booking-ui-kit@1.4.0")
        self.assertEqual(package_name(p), "@ghatpath/booking-ui-kit")
        self.assertEqual(p["version"], "1.4.0")

    def test_no_version(self):
        self.assertIsNone(parse_purl("pkg:jsreg/pol-cache")["version"])

    def test_osdeb_epoch_and_qualifiers(self):
        p = parse_purl("pkg:osdeb/osbase/lumssh-client@1%3A8.4p1-5?arch=amd64&distro=bookworm")
        self.assertEqual(package_name(p), "lumssh-client")
        self.assertEqual(p["version"], "1:8.4p1-5")


if __name__ == "__main__":
    unittest.main()
