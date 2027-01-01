"""Multi-factor sign-in policy evaluator for Ghatpath Coach Lines.

Implements the seven-rule draft policy (``sign_in_policy.md``) and the
three-change proposed policy as one deterministic, side-effect-free function
(``evaluate_sign_in``).
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

HIGH_APPS = frozenset({"Finance System", "Admin Portal", "VPN"})
NORMAL_APPS = frozenset({"Mail", "Roster", "Booking Console", "Bus Tracking"})

SERVICE_ACCOUNTS = {
    "svc-backup": "203.0.113.10",
    "svc-sms": "203.0.113.11",
    "svc-scanner": "203.0.113.12",
}


@dataclass(frozen=True)
class TravelRecord:
    account: str
    start_date: str  # YYYY-MM-DD (inclusive)
    end_date: str    # YYYY-MM-DD (inclusive)
    country: str


@dataclass(frozen=True)
class ExceptionRecord:
    account: str
    what: str
    approved_by: str
    ends: str  # YYYY-MM-DD (inclusive last allowed day)


@dataclass(frozen=True)
class PolicyDecision:
    decision: str          # "allow" | "ask" | "block"
    rule: int              # 1..7
    alert: bool = False
    reason: str = ""


def load_people(path: Path) -> dict[str, dict[str, str]]:
    """Load people.csv keyed by account."""
    with path.open(newline="", encoding="utf-8") as handle:
        return {row["account"]: row for row in csv.DictReader(handle)}


def load_travel(path: Path) -> list[TravelRecord]:
    """Load approved foreign travel windows from travel.csv."""
    with path.open(newline="", encoding="utf-8") as handle:
        return [
            TravelRecord(
                account=row["account"],
                start_date=row["from"],
                end_date=row["until"],
                country=row["country"],
            )
            for row in csv.DictReader(handle)
        ]


def load_exceptions(path: Path) -> dict[str, ExceptionRecord]:
    """Load written exceptions keyed by account."""
    with path.open(newline="", encoding="utf-8") as handle:
        return {
            row["account"]: ExceptionRecord(
                account=row["account"],
                what=row["what"],
                approved_by=row["approved_by"],
                ends=row["ends"],
            )
            for row in csv.DictReader(handle)
        }


def load_sign_ins(path: Path) -> list[dict[str, str]]:
    """Load sign_ins.csv rows as dictionaries."""
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _has_active_exception(
    account: str,
    day: str,
    exceptions: dict[str, ExceptionRecord],
) -> bool:
    exc = exceptions.get(account)
    return exc is not None and day <= exc.ends


def _has_approved_travel(
    account: str,
    day: str,
    country: str,
    travel_records: list[TravelRecord],
) -> bool:
    return any(
        tr.account == account
        and tr.country == country
        and tr.start_date <= day <= tr.end_date
        for tr in travel_records
    )


def evaluate_sign_in(
    event: dict[str, str],
    recent_account_fails: int,
    travel_records: list[TravelRecord],
    exceptions: dict[str, ExceptionRecord],
    *,
    recent_ip_fails: int = 0,
    mode: str = "draft",
) -> PolicyDecision:
    """Evaluate one sign-in event against Rules 1..7 from top to bottom.

    Args:
        event: Sign-in record containing ``time``, ``account``, ``app``,
            ``method``, ``managed_device``, ``address``, ``country``, ``protocol``.
        recent_account_fails: Prior failed tries for ``account`` in the lookback
            window (10 min for ``draft``, 60 min for ``proposed``), not counting
            this event.
        travel_records: Approved travel entries from ``travel.csv``.
        exceptions: Written exceptions keyed by account from ``exceptions.csv``.
        recent_ip_fails: Prior failed tries from ``event['address']`` across any
            account in the lookback window (used in ``proposed`` mode).
        mode: ``"draft"`` (``sign_in_policy.md`` draft 3) or ``"proposed"``
            (three recommended refinements).

    Returns:
        PolicyDecision with ``decision`` (allow/ask/block), winning ``rule``
        (1..7), ``alert`` flag, and short human-readable ``reason``.
    """
    if mode not in ("draft", "proposed"):
        raise ValueError(f"Unsupported policy mode: {mode!r}")

    account = event["account"]
    app = event["app"]
    method = event["method"]
    managed = event["managed_device"] == "yes"
    address = event["address"]
    country = event["country"]
    protocol = event["protocol"]
    day = event["time"][:10]
    device = event.get("device", "")

    # Rule 1: Emergency break-glass account always allowed with mandatory alert.
    if account == "emergency-admin":
        return PolicyDecision(
            decision="allow",
            rule=1,
            alert=True,
            reason="emergency-admin break-glass access (alert raised)",
        )

    # Rule 2: Service accounts allowed only from fixed IP + modern protocol
    # (or old protocol until end date of a written exception).
    if account in SERVICE_ACCOUNTS:
        expected_ip = SERVICE_ACCOUNTS[account]
        exc_active = _has_active_exception(account, day, exceptions)
        if (
            mode == "proposed"
            and account == "svc-scanner"
            and address == expected_ip
            and app == "Mail"
            and device == "copier"
        ):
            # Proposed Change 3: renew Kolhapur copier exception behind IP+app+device lock.
            exc_active = True

        if address == expected_ip and (
            protocol == "modern" or (protocol == "old" and exc_active)
        ):
            return PolicyDecision(
                decision="allow",
                rule=2,
                reason=f"service account {account} from pinned IP {expected_ip}",
            )
        return PolicyDecision(
            decision="block",
            rule=2,
            reason=f"service account {account} failed IP ({address}) or protocol ({protocol})/exception check",
        )

    # Rule 3: Old Mail protocol cannot prompt for a second step.
    # Ambiguity note: if a non-service account holds an active written exception
    # on old Mail, Rule 3 does not block; it skips to Rule 4/5 for geo/rate checks
    # and allows if safe (since old protocol cannot handle an interactive `ask`).
    old_mail_exempt = False
    if protocol == "old" and app == "Mail":
        if not _has_active_exception(account, day, exceptions):
            return PolicyDecision(
                decision="block",
                rule=3,
                reason="old Mail protocol without active written exception",
            )
        old_mail_exempt = True

    # Rule 4: Foreign country blocked unless matched in approved travel list.
    if country != "India" and not _has_approved_travel(
        account, day, country, travel_records
    ):
        return PolicyDecision(
            decision="block",
            rule=4,
            reason=f"country {country!r} on {day} not covered by travel.csv",
        )

    # Rule 5: Brute-force / password-spray rate limit on unmanaged devices.
    if mode == "draft":
        if recent_account_fails >= 10 and not managed:
            return PolicyDecision(
                decision="block",
                rule=5,
                reason=f"{recent_account_fails} prior fails in 10 min on unmanaged device",
            )
    else:
        # Proposed Change 1: catch slow/distributed spraying (5/60m acct or 5/60m IP).
        if not managed and (recent_account_fails >= 5 or recent_ip_fails >= 5):
            return PolicyDecision(
                decision="block",
                rule=5,
                reason=(
                    f"spray protection on unmanaged device "
                    f"(acct_60m={recent_account_fails}, ip_60m={recent_ip_fails})"
                ),
            )

    # If an old-Mail user had an active written exception and passed Rules 4 & 5,
    # allow here because legacy Mail clients cannot perform an interactive MFA `ask`.
    if old_mail_exempt:
        return PolicyDecision(
            decision="allow",
            rule=3,
            reason="active written exception for old Mail protocol",
        )

    # Rule 6: High-risk applications (Finance System, Admin Portal, VPN).
    if app in HIGH_APPS:
        if method in ("password+app", "passkey"):
            if managed:
                return PolicyDecision("allow", 6, reason=f"high app {app} with strong MFA on managed device")
            return PolicyDecision("ask", 6, reason=f"high app {app} with strong MFA on unmanaged device")

        if mode == "proposed" and app == "VPN":
            # Proposed Change 2: transitional VPN rule while Finance System and
            # Admin Portal stay strictly phishing-resistant.
            if method == "password+sms":
                if managed:
                    return PolicyDecision(
                        "allow",
                        6,
                        reason="transitional VPN policy: SMS accepted on managed corporate laptop",
                    )
                return PolicyDecision(
                    "ask",
                    6,
                    reason="transitional VPN policy: step-up required for SMS on unmanaged device",
                )
            if method == "password" and managed:
                return PolicyDecision(
                    "ask",
                    6,
                    reason="transitional VPN policy: prompt managed laptop for MFA instead of silent block",
                )

        return PolicyDecision(
            decision="block",
            rule=6,
            reason=f"high app {app} rejects weak method {method!r}",
        )

    # Rule 7: Normal applications (Mail, Roster, Booking Console, Bus Tracking).
    if app in NORMAL_APPS:
        if method in ("passkey", "password+app"):
            return PolicyDecision("allow", 7, reason=f"normal app {app} with strong MFA")
        if method == "password+sms":
            if managed:
                return PolicyDecision("allow", 7, reason=f"normal app {app} with SMS on managed device")
            return PolicyDecision("ask", 7, reason=f"normal app {app} with SMS on unmanaged device")
        if method == "password":
            return PolicyDecision("ask", 7, reason=f"normal app {app} with password only -> ask for 2nd step")

    # Fail closed on any unexpected app or authentication method.
    return PolicyDecision("block", 7, reason=f"unrecognized app/method ({app!r}, {method!r})")
