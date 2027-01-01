"""Replay tool for the Ghatpath Coach Lines sign-in policy.

Replays all sign-ins in ``sign_ins.csv`` under both the draft policy
(``sign_in_policy.md``) and the three-change proposed policy, writing:
- ``replay_results.csv``
- ``wrongly_blocked.csv``
"""

from __future__ import annotations

import argparse
import csv
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from policy import (
    evaluate_sign_in,
    load_exceptions,
    load_people,
    load_sign_ins,
    load_travel,
)

# Attacker infrastructure identified on 24 November 2026 (01:30:00 - 03:53:51).
ATTACK_IPS = frozenset(f"192.0.2.{i}" for i in range(100, 112))


def _classify_non_attack_block(event: dict[str, str], rule: int) -> tuple[str, str]:
    """Return (cause_group, required_fix) for a blocked non-attack sign-in."""
    acct = event["account"]
    app = event["app"]
    method = event["method"]

    if rule == 2 and acct == "svc-backup":
        return (
            "Service account from new/unregistered IP (203.0.113.200)",
            "Verify with IT whether 203.0.113.200 is legitimate; keep blocked until confirmed.",
        )
    if rule == 2 and acct == "svc-scanner":
        return (
            "Service account old Mail exception expired (ends 2026-11-20)",
            "Upgrade/relay Kolhapur copier to modern mail auth or renew IP-pinned written exception.",
        )
    if rule == 3 and acct == "GCL088":
        return (
            "Staff old Mail protocol (exception expired 2026-10-31)",
            "Retire old phone mail app for GCL088 and switch to modern mail client/webmail.",
        )
    if rule == 6:
        if app in ("Finance System", "Admin Portal"):
            return (
                f"High-risk Finance/IT app ({app}) using {method}",
                "Enroll passkey on smartphone (GCL151) or issue USB security key (GCL153, GCL200).",
            )
        return (
            f"Head office VPN using weak method ({method})",
            "Enroll Head office VPN users on passkeys/security keys or adopt managed-VPN transition.",
        )
    return (f"Rule {rule} block", "Review account and policy exception.")


def replay_all(kit_dir: Path, out_dir: Path) -> dict[str, object]:
    """Run draft and proposed replays over ``kit_dir`` and write output CSVs."""
    people = load_people(kit_dir / "people.csv")
    travel = load_travel(kit_dir / "travel.csv")
    exceptions = load_exceptions(kit_dir / "exceptions.csv")
    sign_ins = load_sign_ins(kit_dir / "sign_ins.csv")

    draft_fails_acct: dict[str, list[datetime]] = defaultdict(list)
    prop_fails_acct: dict[str, list[datetime]] = defaultdict(list)
    prop_fails_ip: dict[str, list[datetime]] = defaultdict(list)

    replay_rows: list[dict[str, str]] = []
    wrongly_blocked_rows: list[dict[str, str]] = []

    draft_counts = Counter()
    prop_counts = Counter()
    draft_rule_counts = Counter()
    prop_rule_counts = Counter()
    dept_draft = defaultdict(Counter)
    dept_prop = defaultdict(Counter)
    attack_draft = Counter()
    attack_prop = Counter()

    for idx, event in enumerate(sign_ins, start=1):
        ts = datetime.strptime(event["time"], "%Y-%m-%d %H:%M:%S")
        acct = event["account"]
        addr = event["address"]
        dept = people[acct]["department"]
        is_attack = addr in ATTACK_IPS

        # Prune sliding windows before evaluating current sign-in (not counting this one).
        draft_fails_acct[acct] = [
            pt for pt in draft_fails_acct[acct] if (ts - pt).total_seconds() <= 600
        ]
        prop_fails_acct[acct] = [
            pt for pt in prop_fails_acct[acct] if (ts - pt).total_seconds() <= 3600
        ]
        prop_fails_ip[addr] = [
            pt for pt in prop_fails_ip[addr] if (ts - pt).total_seconds() <= 3600
        ]

        draft_res = evaluate_sign_in(
            event,
            len(draft_fails_acct[acct]),
            travel,
            exceptions,
            mode="draft",
        )
        prop_res = evaluate_sign_in(
            event,
            len(prop_fails_acct[acct]),
            travel,
            exceptions,
            recent_ip_fails=len(prop_fails_ip[addr]),
            mode="proposed",
        )

        draft_counts[draft_res.decision] += 1
        prop_counts[prop_res.decision] += 1
        draft_rule_counts[(draft_res.rule, draft_res.decision)] += 1
        prop_rule_counts[(prop_res.rule, prop_res.decision)] += 1
        dept_draft[dept][draft_res.decision] += 1
        dept_prop[dept][prop_res.decision] += 1

        if is_attack:
            attack_draft[(draft_res.rule, draft_res.decision)] += 1
            attack_prop[(prop_res.rule, prop_res.decision)] += 1

        cause = ""
        required_fix = ""
        if not is_attack and draft_res.decision == "block":
            cause, required_fix = _classify_non_attack_block(event, draft_res.rule)
            # Exclude the suspicious svc-backup unknown-IP anomaly from "wrongly blocked" staff work
            if acct != "svc-backup":
                wrongly_blocked_rows.append(
                    {
                        "row_id": str(idx),
                        "time": event["time"],
                        "account": acct,
                        "kind": people[acct]["kind"],
                        "department": dept,
                        "app": event["app"],
                        "method": event["method"],
                        "device": event["device"],
                        "managed_device": event["managed_device"],
                        "address": addr,
                        "protocol": event["protocol"],
                        "draft_rule": str(draft_res.rule),
                        "proposed_decision": prop_res.decision,
                        "cause": cause,
                        "required_fix": required_fix,
                    }
                )

        replay_rows.append(
            {
                "row_id": str(idx),
                "time": event["time"],
                "account": acct,
                "department": dept,
                "app": event["app"],
                "method": event["method"],
                "device": event["device"],
                "managed_device": event["managed_device"],
                "address": addr,
                "country": event["country"],
                "protocol": event["protocol"],
                "result": event["result"],
                "is_attack_ip": "yes" if is_attack else "no",
                "draft_decision": draft_res.decision,
                "draft_rule": str(draft_res.rule),
                "draft_alert": "yes" if draft_res.alert else "no",
                "proposed_decision": prop_res.decision,
                "proposed_rule": str(prop_res.rule),
                "non_attack_block_cause": cause,
            }
        )

        if event["result"] == "failed":
            draft_fails_acct[acct].append(ts)
            prop_fails_acct[acct].append(ts)
            prop_fails_ip[addr].append(ts)

    out_dir.mkdir(parents=True, exist_ok=True)
    replay_path = out_dir / "replay_results.csv"
    with replay_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(replay_rows[0].keys()))
        writer.writeheader()
        writer.writerows(replay_rows)

    wb_path = out_dir / "wrongly_blocked.csv"
    with wb_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(wrongly_blocked_rows[0].keys()))
        writer.writeheader()
        writer.writerows(wrongly_blocked_rows)

    return {
        "total": len(sign_ins),
        "draft_counts": draft_counts,
        "prop_counts": prop_counts,
        "draft_rule_counts": draft_rule_counts,
        "prop_rule_counts": prop_rule_counts,
        "dept_draft": dept_draft,
        "dept_prop": dept_prop,
        "attack_draft": attack_draft,
        "attack_prop": attack_prop,
        "wrongly_blocked_count": len(wrongly_blocked_rows),
        "wrongly_blocked_accounts": len({r["account"] for r in wrongly_blocked_rows}),
        "wrongly_blocked_human_accounts": len(
            {r["account"] for r in wrongly_blocked_rows if r["kind"] == "person"}
        ),
        "wrongly_blocked_human_rows": sum(
            1 for r in wrongly_blocked_rows if r["kind"] == "person"
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay Ghatpath sign-in policy.")
    parser.add_argument(
        "--kit",
        type=Path,
        default=Path("../torodo-cyber-security-task-5"),
        help="Path to the Task 5 kit directory",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("."),
        help="Directory where replay_results.csv and wrongly_blocked.csv are written",
    )
    args = parser.parse_args()
    summary = replay_all(args.kit, args.out)

    print(f"Replayed {summary['total']} sign-ins.")
    print("Draft overall:   ", dict(summary["draft_counts"]))
    print("Proposed overall:", dict(summary["prop_counts"]))
    print("Draft by rule:   ", dict(sorted(summary["draft_rule_counts"].items())))
    print("Proposed by rule:", dict(sorted(summary["prop_rule_counts"].items())))
    print("Draft attack:    ", dict(sorted(summary["attack_draft"].items())))
    print("Proposed attack: ", dict(sorted(summary["attack_prop"].items())))
    print(
        f"Wrongly blocked operational rows: {summary['wrongly_blocked_count']} "
        f"({summary['wrongly_blocked_human_rows']} human rows across "
        f"{summary['wrongly_blocked_human_accounts']} real staff + 9 svc-scanner copier rows)"
    )


if __name__ == "__main__":
    main()
