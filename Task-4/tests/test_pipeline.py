"""Unit tests for all policy tables and end-to-end pipeline behaviour."""
import tempfile
import unittest
from datetime import date
from pathlib import Path

import _paths
from vulntriage.pipeline import (
    PLAN_DATE,
    exploitation,
    is_affected,
    priority,
    run,
    ticket_decision,
    upgrade_target,
    vex_decision,
)


class RangesMatching(unittest.TestCase):
    def test_introduced_zero_and_fixed(self):
        adv = {
            "ecosystem": "jsreg",
            "package": "kav-parse",
            "ranges": [{"introduced": "0", "fixed": "2.4.0", "last_affected": None}],
            "versions": [],
        }
        self.assertTrue(is_affected(adv, "jsreg", "kav-parse", "2.4.0-rc.2"))
        self.assertFalse(is_affected(adv, "jsreg", "kav-parse", "2.4.0"))

    def test_last_affected_inclusive(self):
        adv = {
            "ecosystem": "osdeb",
            "package": "libpolsql",
            "ranges": [{"introduced": "1.2.0-1", "fixed": None, "last_affected": "1.2.13-2+deb12u1"}],
            "versions": [],
        }
        self.assertTrue(is_affected(adv, "osdeb", "libpolsql", "1.2.13-2+deb12u1"))
        self.assertFalse(is_affected(adv, "osdeb", "libpolsql", "1.2.13-2+deb12u2"))
        self.assertFalse(is_affected(adv, "osdeb", "libpolsql", "1.1.0-1"))

    def test_unbounded_range_and_exact_versions(self):
        adv_open = {
            "ecosystem": "osdeb",
            "package": "hal-event",
            "ranges": [{"introduced": "0", "fixed": None, "last_affected": None}],
            "versions": [],
        }
        self.assertTrue(is_affected(adv_open, "osdeb", "hal-event", "99.0.0-1"))

        adv_exact = {
            "ecosystem": "jsreg",
            "package": "dex-template",
            "ranges": [],
            "versions": ["4.0.1", "4.0.2"],
        }
        self.assertTrue(is_affected(adv_exact, "jsreg", "dex-template", "4.0.2"))
        self.assertFalse(is_affected(adv_exact, "jsreg", "dex-template", "4.0.3"))

    def test_pyreg_normalised_name_match(self):
        adv = {
            "ecosystem": "pyreg",
            "package": "rin-socket-utils",
            "ranges": [{"introduced": "0", "fixed": "1.4.post2", "last_affected": None}],
            "versions": [],
        }
        self.assertTrue(is_affected(adv, "pyreg", "Rin_Socket.Utils", "1.4.post1"))
        self.assertFalse(is_affected(adv, "jsreg", "rin-socket-utils", "1.4.0"))


class ExploitationTests(unittest.TestCase):
    def test_exploitation_alias_and_date_cutoff(self):
        exp = [
            {"advisory_id": "SEC-2026-063", "date_added": "2026-11-05"},
            {"advisory_id": "OPA-2026-0204", "date_added": "2026-12-03"},
        ]
        mat = [{"advisory_id": "OPA-2026-0204", "maturity": "poc"}]
        # Matched via alias SEC-2026-063 before plan date
        self.assertEqual(exploitation(["OPA-2026-0116", "SEC-2026-063"], exp, mat, PLAN_DATE), "active")
        # Exploited after plan date -> falls back to poc
        self.assertEqual(exploitation(["OPA-2026-0204"], exp, mat, PLAN_DATE), "poc")
        self.assertEqual(exploitation(["OPA-2026-9999"], exp, mat, PLAN_DATE), "none")


class VexTests(unittest.TestCase):
    def setUp(self):
        self.statements = [
            {
                "vulnerability": {"name": "SEC-2026-060"},
                "products": [{"@id": "app:ops-dashboard", "subcomponents": [{"@id": "pkg:jsreg/orv-form@1.3.0"}]}],
                "status": "not_affected",
                "justification": "inline_mitigations_already_exist",
            },
            {
                "vulnerability": {"name": "OPA-2026-0116"},
                "products": [{"@id": "app:booking-web", "subcomponents": [{"@id": "pkg:jsreg/pex-auth@4.1.0"}]}],
                "status": "not_affected",
            },
            {
                "vulnerability": {"name": "OPA-2026-0117"},
                "products": [{"@id": "app:ops-dashboard", "subcomponents": [{"@id": "pkg:jsreg/quil-orm@0.7.5"}]}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
            },
            {
                "vulnerability": {"name": "OPA-2026-0118"},
                "products": [{"@id": "app:booking-web", "subcomponents": [{"@id": "pkg:jsreg/sab-socket@6.2.0"}]}],
                "status": "under_investigation",
            },
        ]

    def test_valid_not_affected_via_alias(self):
        res = vex_decision("ops-dashboard", "jsreg", "orv-form", "1.3.0", ["OPA-2026-0115", "SEC-2026-060"], self.statements)
        self.assertEqual(res, "not_affected")

    def test_invalid_not_affected_without_justification(self):
        res = vex_decision("booking-web", "jsreg", "pex-auth", "4.1.0", ["OPA-2026-0116", "SEC-2026-063"], self.statements)
        self.assertEqual(res, "invalid")

    def test_different_version_does_not_apply(self):
        res = vex_decision("ops-dashboard", "jsreg", "quil-orm", "0.8.0", ["OPA-2026-0117"], self.statements)
        self.assertEqual(res, "none")

    def test_under_investigation_remains_actionable(self):
        res = vex_decision("booking-web", "jsreg", "sab-socket", "6.2.0", ["OPA-2026-0118"], self.statements)
        self.assertEqual(res, "under_investigation")

    def test_invalid_justification_value_is_invalid(self):
        st = [{
            "vulnerability": {"name": "OPA-1"},
            "products": [{"@id": "app:booking-web", "subcomponents": [{"@id": "pkg:pyreg/Foo_Bar@2.0"}]}],
            "status": "not_affected",
            "justification": "made_up_reason",
        }]
        self.assertEqual(vex_decision("booking-web", "pyreg", "foo-bar", "2.0.0", ["OPA-1"], st), "invalid")


class PriorityTableTests(unittest.TestCase):
    def test_all_eight_rules_and_mission_critical_bump(self):
        self.assertEqual(priority("active", "internet", "low", "low"), 1)          # rule 1
        self.assertEqual(priority("active", "partner", "medium", "high"), 1)      # rule 1
        self.assertEqual(priority("active", "internal", "critical", "high"), 1)   # rule 2
        self.assertEqual(priority("active", "internal", "medium", "medium"), 2)   # rule 3
        self.assertEqual(priority("poc", "internet", "high", "high"), 2)          # rule 4
        self.assertEqual(priority("none", "partner", "critical", "high"), 2)      # rule 5
        self.assertEqual(priority("none", "internal", "critical", "high"), 3)     # rule 6
        self.assertEqual(priority("poc", "internal", "low", "medium"), 3)         # rule 7
        self.assertEqual(priority("none", "internal", "low", "low"), 4)           # rule 8

        # mission-critical raises P3->P2 and P4->P3, but does not change P2->P1
        self.assertEqual(priority("none", "internet", "medium", "mission-critical"), 3)
        self.assertEqual(priority("none", "internet", "high", "mission-critical"), 2)
        self.assertEqual(priority("none", "internet", "critical", "mission-critical"), 2)


class TicketRulesTests(unittest.TestCase):
    def test_ticket_actions(self):
        self.assertEqual(ticket_decision(None, PLAN_DATE), ("NEW", PLAN_DATE))
        self.assertEqual(
            ticket_decision({"status": "open", "opened_on": "2026-10-12"}, PLAN_DATE),
            ("EXISTING", date(2026, 10, 12)),
        )
        self.assertEqual(
            ticket_decision({"status": "fixed", "opened_on": "2026-08-03"}, PLAN_DATE),
            ("REOPEN", PLAN_DATE),
        )
        self.assertEqual(
            ticket_decision({"status": "risk_accepted", "opened_on": "2026-09-14", "exception_until": "2027-01-31"}, PLAN_DATE),
            ("EXCEPTION_ACTIVE", date(2026, 9, 14)),
        )
        self.assertEqual(
            ticket_decision({"status": "risk_accepted", "opened_on": "2026-08-20", "exception_until": "2026-11-15"}, PLAN_DATE),
            ("EXCEPTION_EXPIRED", PLAN_DATE),
        )


class UpgradeTargetTests(unittest.TestCase):
    def test_skips_prereleases_and_other_advisories(self):
        advs = [
            {"id": "OPA-1", "ecosystem": "pyreg", "package": "halparse", "withdrawn": False,
             "ranges": [{"introduced": "0", "fixed": "4.9.1", "last_affected": None}], "versions": []},
            {"id": "OPA-2", "ecosystem": "pyreg", "package": "halparse", "withdrawn": False,
             "ranges": [{"introduced": "4.5.0", "fixed": "4.9.2", "last_affected": None}], "versions": []},
        ]
        rels = ["4.6.1", "4.7.0rc1", "4.9.1", "4.9.2rc1", "4.9.2", "5.0.0"]
        self.assertEqual(upgrade_target("pyreg", "halparse", "4.6.1", rels, advs), "4.9.2")

    def test_returns_none_when_no_safe_release(self):
        advs = [{
            "id": "OPA-9", "ecosystem": "jsreg", "package": "tal-fmt", "withdrawn": False,
            "ranges": [{"introduced": "0", "fixed": None, "last_affected": None}], "versions": [],
        }]
        self.assertIsNone(upgrade_target("jsreg", "tal-fmt", "3.1.0", ["3.1.0", "3.2.0"], advs))


@unittest.skipIf(_paths.KIT is None, "kit data not found")
class EndToEndKitTests(unittest.TestCase):
    def test_full_kit_run_counts_and_traps(self):
        with tempfile.TemporaryDirectory() as tmp:
            summary = run(_paths.KIT, Path(tmp))
        self.assertEqual(summary["components_total"], 315)
        self.assertEqual(summary["unversioned_components"], ["booking-web:pol-cache", "ops-dashboard:mor-uuid"])
        self.assertEqual(summary["advisories_loaded"], 189)
        self.assertEqual(summary["withdrawn_skipped"], 13)
        self.assertEqual(summary["not_affected_by_vex"], 2)
        self.assertEqual(summary["invalid_vex_statements"], 1)
        self.assertEqual(summary["tickets_to_close"], 4)


if __name__ == "__main__":
    unittest.main()
