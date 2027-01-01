"""Unit tests for the Ghatpath Coach Lines sign-in policy (Rules 1-7 & order)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from policy import ExceptionRecord, TravelRecord, evaluate_sign_in
from replay import replay_all

TRAVEL = [
    TravelRecord("GCL172", "2026-11-16", "2026-11-20", "Nepal"),
    TravelRecord("GCL166", "2026-11-23", "2026-11-27", "Singapore"),
]

EXCEPTIONS = {
    "svc-scanner": ExceptionRecord(
        "svc-scanner", "old mail protocol (copier)", "IT head", "2026-11-20"
    ),
    "GCL088": ExceptionRecord(
        "GCL088", "old mail protocol (old phone)", "Depot manager", "2026-10-31"
    ),
}


def make_event(**overrides: str) -> dict[str, str]:
    base = {
        "time": "2026-11-10 09:30:00",
        "account": "GCL010",
        "app": "Mail",
        "method": "password",
        "device": "D-010",
        "managed_device": "yes",
        "address": "198.51.100.11",
        "country": "India",
        "protocol": "modern",
        "result": "success",
    }
    base.update(overrides)
    return base


class PolicyRuleTests(unittest.TestCase):
    def test_rule1_emergency_admin_allows_with_alert(self) -> None:
        ev = make_event(
            account="emergency-admin",
            app="Admin Portal",
            method="password",
            managed_device="no",
            country="Other",
        )
        res = evaluate_sign_in(ev, 25, TRAVEL, EXCEPTIONS)
        self.assertEqual(res.decision, "allow")
        self.assertEqual(res.rule, 1)
        self.assertTrue(res.alert)

    def test_rule2_service_accounts_ip_protocol_and_exception_end_date(self) -> None:
        # Allowed from own IP with modern protocol
        r_ok = evaluate_sign_in(
            make_event(account="svc-backup", app="Admin Portal", address="203.0.113.10"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_ok.decision, r_ok.rule), ("allow", 2))

        # Blocked from unknown IP even with modern protocol
        r_bad_ip = evaluate_sign_in(
            make_event(account="svc-backup", app="Admin Portal", address="203.0.113.200"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_bad_ip.decision, r_bad_ip.rule), ("block", 2))

        # svc-scanner old protocol allowed ON the end date (inclusive)
        r_last_day = evaluate_sign_in(
            make_event(
                time="2026-11-20 11:15:00",
                account="svc-scanner",
                app="Mail",
                address="203.0.113.12",
                protocol="old",
                managed_device="no",
            ),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_last_day.decision, r_last_day.rule), ("allow", 2))

        # svc-scanner old protocol blocked the day AFTER end date
        r_expired = evaluate_sign_in(
            make_event(
                time="2026-11-21 11:15:00",
                account="svc-scanner",
                app="Mail",
                address="203.0.113.12",
                protocol="old",
                managed_device="no",
            ),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_expired.decision, r_expired.rule), ("block", 2))

    def test_rule3_old_mail_protocol_blocks_when_exception_ended(self) -> None:
        ev = make_event(
            time="2026-11-02 08:41:00",
            account="GCL088",
            app="Mail",
            protocol="old",
            managed_device="no",
        )
        res = evaluate_sign_in(ev, 0, TRAVEL, EXCEPTIONS)
        self.assertEqual((res.decision, res.rule), ("block", 3))

        # If an active exception existed on old Mail, Rule 3 skips to geo/rate check then allows
        active_exc = {
            "GCL088": ExceptionRecord("GCL088", "old mail", "Depot manager", "2026-11-30")
        }
        res_active = evaluate_sign_in(ev, 0, TRAVEL, active_exc)
        self.assertEqual((res_active.decision, res_active.rule), ("allow", 3))

    def test_rule4_foreign_country_travel_list_matching(self) -> None:
        # Unapproved foreign country -> block
        r_blk = evaluate_sign_in(
            make_event(time="2026-11-24 02:00:00", account="GCL007", country="Other"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_blk.decision, r_blk.rule), ("block", 4))

        # Approved travel on boundary days falls through to Rule 6/7
        r_nepal_mail = evaluate_sign_in(
            make_event(time="2026-11-16 10:11:37", account="GCL172", country="Nepal", app="Mail", method="password"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_nepal_mail.decision, r_nepal_mail.rule), ("ask", 7))

        # Wrong date (one day after travel ends) -> block
        r_after = evaluate_sign_in(
            make_event(time="2026-11-21 10:11:37", account="GCL172", country="Nepal", app="Mail", method="password"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r_after.decision, r_after.rule), ("block", 4))

    def test_rule5_failed_tries_threshold_and_managed_device(self) -> None:
        ev_unmanaged = make_event(managed_device="no", method="passkey")
        self.assertEqual(evaluate_sign_in(ev_unmanaged, 9, TRAVEL, EXCEPTIONS).decision, "allow")
        r_10 = evaluate_sign_in(ev_unmanaged, 10, TRAVEL, EXCEPTIONS)
        self.assertEqual((r_10.decision, r_10.rule), ("block", 5))

        # Managed devices are exempt from Rule 5 lockout
        ev_managed = make_event(managed_device="yes", method="passkey")
        r_mgr = evaluate_sign_in(ev_managed, 15, TRAVEL, EXCEPTIONS)
        self.assertEqual((r_mgr.decision, r_mgr.rule), ("allow", 7))

    def test_rule6_high_apps(self) -> None:
        for app in ("Finance System", "Admin Portal", "VPN"):
            self.assertEqual(
                evaluate_sign_in(make_event(app=app, method="passkey", managed_device="yes"), 0, TRAVEL, EXCEPTIONS),
                evaluate_sign_in(make_event(app=app, method="password+app", managed_device="yes"), 0, TRAVEL, EXCEPTIONS),
            )
            r_allow = evaluate_sign_in(make_event(app=app, method="password+app", managed_device="yes"), 0, TRAVEL, EXCEPTIONS)
            self.assertEqual((r_allow.decision, r_allow.rule), ("allow", 6))

            r_ask = evaluate_sign_in(make_event(app=app, method="passkey", managed_device="no"), 0, TRAVEL, EXCEPTIONS)
            self.assertEqual((r_ask.decision, r_ask.rule), ("ask", 6))

            for weak in ("password+sms", "password"):
                r_blk = evaluate_sign_in(make_event(app=app, method=weak, managed_device="yes"), 0, TRAVEL, EXCEPTIONS)
                self.assertEqual((r_blk.decision, r_blk.rule), ("block", 6))

    def test_rule7_normal_apps(self) -> None:
        for app in ("Mail", "Roster", "Booking Console", "Bus Tracking"):
            self.assertEqual(
                evaluate_sign_in(make_event(app=app, method="passkey", managed_device="no"), 0, TRAVEL, EXCEPTIONS).decision,
                "allow",
            )
            self.assertEqual(
                evaluate_sign_in(make_event(app=app, method="password+app", managed_device="no"), 0, TRAVEL, EXCEPTIONS).decision,
                "allow",
            )
            self.assertEqual(
                evaluate_sign_in(make_event(app=app, method="password+sms", managed_device="yes"), 0, TRAVEL, EXCEPTIONS).decision,
                "allow",
            )
            self.assertEqual(
                evaluate_sign_in(make_event(app=app, method="password+sms", managed_device="no"), 0, TRAVEL, EXCEPTIONS).decision,
                "ask",
            )
            self.assertEqual(
                evaluate_sign_in(make_event(app=app, method="password", managed_device="yes"), 0, TRAVEL, EXCEPTIONS).decision,
                "ask",
            )

    def test_rule_order_precedence(self) -> None:
        """Verify strict top-to-bottom precedence across adjacent rules 1 > 2 > 3 > 4 > 5 > 6 > 7."""
        # 1 beats 4, 5, 6 (emergency-admin on Admin Portal, foreign, 20 fails, password-only)
        r1 = evaluate_sign_in(
            make_event(account="emergency-admin", app="Admin Portal", country="Other", managed_device="no", method="password"),
            20, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r1.decision, r1.rule, r1.alert), ("allow", 1, True))

        # 2 beats 3 & 5 (svc-scanner old Mail with active exception and unmanaged device + 20 fails)
        r2 = evaluate_sign_in(
            make_event(
                time="2026-11-10 11:15:00",
                account="svc-scanner",
                app="Mail",
                address="203.0.113.12",
                protocol="old",
                managed_device="no",
            ),
            20, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r2.decision, r2.rule), ("allow", 2))

        # 2 beats 6 (svc-backup Admin Portal password-only from allowed IP)
        r2_high = evaluate_sign_in(
            make_event(account="svc-backup", app="Admin Portal", address="203.0.113.10", method="password"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r2_high.decision, r2_high.rule), ("allow", 2))

        # 3 beats 4 & 7 (expired old Mail exception even if foreign or otherwise would `ask`)
        r3 = evaluate_sign_in(
            make_event(time="2026-11-05 08:41:00", account="GCL088", app="Mail", protocol="old", country="Other"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r3.decision, r3.rule), ("block", 3))

        # 4 beats 5 & 6 & 7 (unapproved country blocked at Rule 4, even with passkey on managed device)
        r4 = evaluate_sign_in(
            make_event(account="GCL150", app="Finance System", method="passkey", managed_device="yes", country="Other"),
            20, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r4.decision, r4.rule), ("block", 4))

        # 5 beats 6 & 7 (10+ fails on unmanaged device blocks even with passkey)
        r5 = evaluate_sign_in(
            make_event(account="GCL150", app="Finance System", method="passkey", managed_device="no"),
            10, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r5.decision, r5.rule), ("block", 5))

        # Approved travel does NOT skip Rule 6: GCL172 in Nepal on VPN with password-only is blocked by Rule 6
        r6_travel = evaluate_sign_in(
            make_event(time="2026-11-16 09:12:41", account="GCL172", country="Nepal", app="VPN", method="password"),
            0, TRAVEL, EXCEPTIONS,
        )
        self.assertEqual((r6_travel.decision, r6_travel.rule), ("block", 6))

    def test_proposed_policy_changes(self) -> None:
        # Change 1: IP spray catches unmanaged attack after 5 fails in 60 min
        r_spray = evaluate_sign_in(
            make_event(account="GCL007", app="Mail", method="password", managed_device="no"),
            recent_account_fails=1,
            travel_records=TRAVEL,
            exceptions=EXCEPTIONS,
            recent_ip_fails=5,
            mode="proposed",
        )
        self.assertEqual((r_spray.decision, r_spray.rule), ("block", 5))

        # Change 2: Managed VPN allows SMS and asks on password; Finance System stays strict
        r_vpn_sms = evaluate_sign_in(
            make_event(app="VPN", method="password+sms", managed_device="yes"),
            0, TRAVEL, EXCEPTIONS, mode="proposed",
        )
        self.assertEqual((r_vpn_sms.decision, r_vpn_sms.rule), ("allow", 6))

        r_vpn_pwd_mgr = evaluate_sign_in(
            make_event(app="VPN", method="password", managed_device="yes"),
            0, TRAVEL, EXCEPTIONS, mode="proposed",
        )
        self.assertEqual((r_vpn_pwd_mgr.decision, r_vpn_pwd_mgr.rule), ("ask", 6))

        r_vpn_pwd_unmgr = evaluate_sign_in(
            make_event(app="VPN", method="password", managed_device="no"),
            0, TRAVEL, EXCEPTIONS, mode="proposed",
        )
        self.assertEqual((r_vpn_pwd_unmgr.decision, r_vpn_pwd_unmgr.rule), ("block", 6))

        r_fin_sms = evaluate_sign_in(
            make_event(app="Finance System", method="password+sms", managed_device="yes"),
            0, TRAVEL, EXCEPTIONS, mode="proposed",
        )
        self.assertEqual((r_fin_sms.decision, r_fin_sms.rule), ("block", 6))

        # Change 3: Kolhapur copier svc-scanner stays allowed with IP+app+device lock
        r_scan = evaluate_sign_in(
            make_event(
                time="2026-11-25 11:15:00",
                account="svc-scanner",
                app="Mail",
                address="203.0.113.12",
                device="copier",
                protocol="old",
                managed_device="no",
            ),
            0, TRAVEL, EXCEPTIONS, mode="proposed",
        )
        self.assertEqual((r_scan.decision, r_scan.rule), ("allow", 2))

    def test_full_kit_replay_counts(self) -> None:
        import tempfile

        kit_dir = ROOT.parent / "torodo-cyber-security-task-5"
        if not kit_dir.exists():
            self.skipTest("Task 5 kit directory not adjacent")
        with tempfile.TemporaryDirectory() as tmpdir:
            summary = replay_all(kit_dir, Path(tmpdir))
        self.assertEqual(summary["total"], 10362)
        self.assertEqual(dict(summary["draft_counts"]), {"allow": 3351, "ask": 5617, "block": 1394})
        self.assertEqual(dict(summary["prop_counts"]), {"allow": 3484, "ask": 5744, "block": 1134})
        self.assertEqual(summary["wrongly_blocked_count"], 630)
        self.assertEqual(summary["wrongly_blocked_human_rows"], 621)
        self.assertEqual(summary["wrongly_blocked_human_accounts"], 42)


if __name__ == "__main__":
    unittest.main()
