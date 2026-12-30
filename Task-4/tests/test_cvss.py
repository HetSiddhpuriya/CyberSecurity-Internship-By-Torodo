import unittest

import _paths  # noqa: F401
from vulntriage.cvss import base_score, severity_band


class Cvss(unittest.TestCase):
    def test_critical_network_rce(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)

    def test_scope_changed_maximum(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)

    def test_no_impact_is_zero(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_roundup(self):
        # values from the CVSS v3.1 calculator
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 8.8)
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)

    def test_bands(self):
        self.assertEqual(severity_band(9.0), "critical")
        self.assertEqual(severity_band(8.9), "high")
        self.assertEqual(severity_band(4.0), "medium")
        self.assertEqual(severity_band(None), "high")


if __name__ == "__main__":
    unittest.main()
