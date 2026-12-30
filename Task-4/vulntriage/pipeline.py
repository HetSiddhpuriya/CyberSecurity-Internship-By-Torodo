"""The triage pipeline: VULN-POLICY.md sections 4 to 11.

Suggested order of work (each step can be unit-tested on its own):
    1. is_affected            - ranges and explicit versions (VERSION-RULES.md section 5)
    2. exploitation           - exploited.csv / exploit_maturity.csv, any ID of the group, date rule
    3. vex_decision           - which statement applies, valid or invalid
    4. priority               - the 8-row table plus the mission-critical raise
    5. ticket_decision        - NEW / EXISTING / REOPEN / EXCEPTION_* and the dates
    6. upgrade_target         - lowest safe, non-pre-release version above the installed one
    7. run                    - glue everything together and write the four files in out/
"""
from __future__ import annotations

import csv
import functools
import json
from datetime import date, timedelta
from pathlib import Path

from .cvss import base_score, severity_band
from .feeds import alias_groups, load_opa, load_sec
from .purl import package_name, parse_purl
from .sbom import load_components
from .versions import compare, is_prerelease, major_part, normalise_name

PLAN_DATE = date(2026, 12, 1)
SLA_DAYS = {1: 7, 2: 30, 3: 90, 4: 180}

ALLOWED_VEX_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}

FINDINGS_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "advisory_id", "aliases",
    "cvss_score", "severity_band", "exploitation", "exposure", "criticality",
    "vex_status", "priority", "ticket_id", "ticket_action", "first_detected",
    "due_date", "overdue",
]
CLOSE_COLUMNS = ["ticket_id", "app", "component", "advisory_id", "reason"]
UPGRADE_COLUMNS = [
    "app", "component", "ecosystem", "installed_version", "target_version",
    "advisories_fixed", "highest_priority", "major_upgrade",
]


def is_affected(advisory: dict, ecosystem: str, package: str, version: str) -> bool:
    if advisory.get("ecosystem") != ecosystem:
        return False
    if normalise_name(ecosystem, advisory["package"]) != normalise_name(ecosystem, package):
        return False
    for exact in advisory.get("versions", []):
        if compare(ecosystem, version, exact) == 0:
            return True
    for rg in advisory.get("ranges", []):
        intro = rg.get("introduced") or "0"
        intro_ok = True if intro == "0" else compare(ecosystem, version, intro) >= 0
        if not intro_ok:
            continue
        fixed = rg.get("fixed")
        last_affected = rg.get("last_affected")
        if fixed is not None:
            if compare(ecosystem, version, fixed) < 0:
                return True
        elif last_affected is not None:
            if compare(ecosystem, version, last_affected) <= 0:
                return True
        else:
            return True
    return False


def exploitation(
    group_ids: list[str],
    exploited_rows: list[dict],
    maturity_rows: list[dict],
    plan_date: date = PLAN_DATE,
) -> str:
    """Return "active", "poc" or "none"."""
    ids = set(group_ids)
    for row in exploited_rows:
        if row["advisory_id"].strip() in ids:
            added = date.fromisoformat(row["date_added"].strip())
            if added <= plan_date:
                return "active"
    for row in maturity_rows:
        if row["advisory_id"].strip() in ids and row.get("maturity", "").strip().lower() == "poc":
            return "poc"
    return "none"


def _subcomponent_matches(sub_id: str, ecosystem: str, norm_pkg: str, version: str) -> bool:
    try:
        parsed = parse_purl(sub_id)
    except ValueError:
        return False
    if parsed["ecosystem"] != ecosystem or parsed["version"] is None:
        return False
    if package_name(parsed) != norm_pkg:
        return False
    return compare(ecosystem, version, parsed["version"]) == 0


def vex_decision(
    app: str,
    ecosystem: str,
    package: str,
    version: str,
    group_ids: list[str],
    statements: list[dict],
) -> str:
    """Return "not_affected", "invalid", "affected", "under_investigation" or "none"."""
    ids = set(group_ids)
    norm_pkg = normalise_name(ecosystem, package)
    matched_statuses: list[str] = []

    for st in statements:
        vuln_name = (st.get("vulnerability") or {}).get("name", "")
        if vuln_name not in ids:
            continue
        sub_matched = False
        for prod in st.get("products", []):
            prod_id = prod.get("@id")
            if prod_id is not None and prod_id not in (app, f"app:{app}"):
                continue
            for sub in prod.get("subcomponents", []):
                if _subcomponent_matches(sub.get("@id", ""), ecosystem, norm_pkg, version):
                    sub_matched = True
                    break
            if sub_matched:
                break
        if not sub_matched:
            continue

        status = (st.get("status") or "").strip().lower()
        if status == "not_affected":
            if st.get("justification") in ALLOWED_VEX_JUSTIFICATIONS:
                matched_statuses.append("not_affected")
            else:
                matched_statuses.append("invalid")
        elif status in ("affected", "under_investigation"):
            matched_statuses.append(status)
        else:
            matched_statuses.append("invalid")

    if not matched_statuses:
        return "none"
    for candidate in ("not_affected", "affected", "under_investigation", "invalid"):
        if candidate in matched_statuses:
            return candidate
    return matched_statuses[0]


def priority(exploitation_level: str, exposure: str, band: str, criticality: str) -> int:
    """Return 1, 2, 3 or 4."""
    if exploitation_level == "active" and exposure in ("internet", "partner"):
        p = 1
    elif exploitation_level == "active" and band == "critical":
        p = 1
    elif exploitation_level == "active":
        p = 2
    elif exploitation_level == "poc" and exposure == "internet" and band in ("critical", "high"):
        p = 2
    elif band == "critical" and exposure in ("internet", "partner"):
        p = 2
    elif band in ("critical", "high"):
        p = 3
    elif exploitation_level == "poc":
        p = 3
    else:
        p = 4

    if criticality == "mission-critical" and p in (3, 4):
        p -= 1
    return p


def ticket_decision(ticket: dict | None, plan_date: date = PLAN_DATE) -> tuple[str, date | None]:
    """Return (ticket_action, first_detected) for an actionable finding."""
    if ticket is None:
        return "NEW", plan_date
    status = ticket["status"].strip().lower()
    if status == "open":
        return "EXISTING", date.fromisoformat(ticket["opened_on"].strip())
    if status == "fixed":
        return "REOPEN", plan_date
    if status == "risk_accepted":
        exc_until = date.fromisoformat(ticket["exception_until"].strip())
        if exc_until >= plan_date:
            return "EXCEPTION_ACTIVE", date.fromisoformat(ticket["opened_on"].strip())
        return "EXCEPTION_EXPIRED", plan_date
    raise ValueError(f"unknown ticket status {status!r}")


def upgrade_target(
    ecosystem: str,
    package: str,
    installed: str,
    releases: list[str],
    advisories_for_package: list[dict],
) -> str | None:
    active_advs = [adv for adv in advisories_for_package if not adv.get("withdrawn")]
    candidates = []
    for rel in releases:
        if compare(ecosystem, rel, installed) <= 0:
            continue
        if is_prerelease(ecosystem, rel):
            continue
        if any(is_affected(adv, ecosystem, package, rel) for adv in active_advs):
            continue
        candidates.append(rel)
    if not candidates:
        return None
    candidates.sort(key=functools.cmp_to_key(lambda a, b: compare(ecosystem, a, b)))
    return candidates[0]


def _read_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def run(kit: Path, out: Path) -> dict:
    """Read the kit, write out/findings.csv, out/tickets_to_close.csv, out/upgrade_plan.csv
    and out/summary.json. Return the summary dict."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    kit = Path(kit)

    assets = {r["app"]: r for r in _read_csv(kit / "assets.csv")}

    # Load and deduplicate components per app (VULN-POLICY.md section 2)
    unique_components: list[dict] = []
    unversioned_components: list[str] = []
    for app, asset in assets.items():
        _, raw_comps = load_components(kit / asset["sbom_file"])
        seen_for_pkg: dict[tuple[str, str], list[str | None]] = {}
        for comp in raw_comps:
            parsed = parse_purl(comp["purl"])
            eco = parsed["ecosystem"]
            comp_name = package_name(parsed)
            ver = parsed["version"] if parsed["version"] is not None else comp.get("version")
            pkg_key = (eco, comp_name)
            existing_vers = seen_for_pkg.setdefault(pkg_key, [])
            if ver is None:
                if None in existing_vers:
                    continue
                existing_vers.append(None)
                unversioned_components.append(f"{app}:{comp_name}")
            else:
                if any(ev is not None and compare(eco, ver, ev) == 0 for ev in existing_vers):
                    continue
                existing_vers.append(ver)
            unique_components.append({
                "app": app,
                "ecosystem": eco,
                "component": comp_name,
                "version": ver,
            })

    # Load advisories and compute alias groups (VULN-POLICY.md section 3)
    all_advs = load_opa(kit / "advisories" / "opa-feed.json") + load_sec(
        kit / "advisories" / "sec-bulletins.csv"
    )
    groups = alias_groups(all_advs)
    adv_by_id: dict[str, list[dict]] = {}
    for adv in all_advs:
        adv_by_id.setdefault(adv["id"], []).append(adv)

    withdrawn_primary_ids = {
        pid for pid in groups if any(a["withdrawn"] for a in adv_by_id.get(pid, []))
    }
    active_groups = {pid: gids for pid, gids in groups.items() if pid not in withdrawn_primary_ids}
    id_to_primary = {gid: pid for pid, gids in groups.items() for gid in gids}

    active_advs_by_pkg: dict[tuple[str, str], list[dict]] = {}
    active_primary_by_pkg: dict[tuple[str, str], list[str]] = {}
    for pid in sorted(active_groups):
        for rec in adv_by_id.get(pid, []):
            key = (rec["ecosystem"], normalise_name(rec["ecosystem"], rec["package"]))
            active_advs_by_pkg.setdefault(key, []).append(rec)
            if pid not in active_primary_by_pkg.setdefault(key, []):
                active_primary_by_pkg[key].append(pid)

    exploited_rows = _read_csv(kit / "advisories" / "exploited.csv")
    maturity_rows = _read_csv(kit / "advisories" / "exploit_maturity.csv")
    tickets = _read_csv(kit / "tickets" / "tickets_last_quarter.csv")

    vex_statements: list[dict] = []
    vex_dir = kit / "vex"
    if vex_dir.is_dir():
        for vfile in sorted(vex_dir.glob("*.vex.json")):
            vdoc = json.loads(vfile.read_text(encoding="utf-8"))
            vex_statements.extend(vdoc.get("statements", []))

    releases_by_pkg: dict[tuple[str, str], list[str]] = {}
    for row in _read_csv(kit / "registry" / "releases.csv"):
        eco = row["ecosystem"].strip()
        pkg = normalise_name(eco, row["package"])
        releases_by_pkg.setdefault((eco, pkg), []).append(row["version"].strip())

    # Match findings (VULN-POLICY.md sections 4 to 9)
    findings: list[dict] = []
    actionable_ticket_ids: set[str] = set()
    not_affected_ticket_ids: set[str] = set()

    for comp in unique_components:
        ver = comp["version"]
        if ver is None:
            continue
        app = comp["app"]
        eco = comp["ecosystem"]
        pkg = comp["component"]
        asset = assets[app]
        exposure = asset["exposure"]
        criticality = asset["criticality"]

        for pid in active_primary_by_pkg.get((eco, pkg), []):
            primary_recs = adv_by_id.get(pid, [])
            if not any(is_affected(rec, eco, pkg, ver) for rec in primary_recs):
                continue

            gids = groups[pid]
            vector = next((r["vector"] for r in primary_recs if r["vector"]), None)
            score = base_score(vector) if vector else None
            cvss_str = f"{score:.1f}" if score is not None else ""
            band = severity_band(score)
            expl = exploitation(gids, exploited_rows, maturity_rows, PLAN_DATE)
            vex_st = vex_decision(app, eco, pkg, ver, gids, vex_statements)

            matched_ticket = next(
                (
                    t for t in tickets
                    if t["app"] == app
                    and normalise_name(eco, t["component"]) == pkg
                    and id_to_primary.get(t["advisory_id"], t["advisory_id"]) == pid
                ),
                None,
            )
            ticket_id = matched_ticket["ticket_id"] if matched_ticket else ""

            if vex_st == "not_affected":
                prio_str = "-"
                t_act = "NOT_AFFECTED"
                fd_str = ""
                dd_str = ""
                overdue_str = "no"
                if ticket_id:
                    not_affected_ticket_ids.add(ticket_id)
            else:
                prio = priority(expl, exposure, band, criticality)
                prio_str = f"P{prio}"
                t_act, fd = ticket_decision(matched_ticket, PLAN_DATE)
                assert fd is not None
                fd_str = fd.isoformat()
                if t_act == "EXCEPTION_ACTIVE":
                    dd_str = ""
                    overdue_str = "no"
                else:
                    dd = fd + timedelta(days=SLA_DAYS[prio])
                    dd_str = dd.isoformat()
                    overdue_str = "yes" if dd < PLAN_DATE else "no"
                if ticket_id:
                    actionable_ticket_ids.add(ticket_id)

            aliases_str = ";".join(sorted(x for x in gids if x != pid))
            findings.append({
                "app": app,
                "component": pkg,
                "ecosystem": eco,
                "installed_version": ver,
                "advisory_id": pid,
                "aliases": aliases_str,
                "cvss_score": cvss_str,
                "severity_band": band,
                "exploitation": expl,
                "exposure": exposure,
                "criticality": criticality,
                "vex_status": vex_st,
                "priority": prio_str,
                "ticket_id": ticket_id,
                "ticket_action": t_act,
                "first_detected": fd_str,
                "due_date": dd_str,
                "overdue": overdue_str,
            })

    findings.sort(key=lambda r: (r["app"], r["component"], r["installed_version"], r["advisory_id"]))

    # Tickets to close (VULN-POLICY.md section 9)
    tickets_to_close: list[dict] = []
    for t in tickets:
        if t["status"].strip().lower() not in ("open", "risk_accepted"):
            continue
        tid = t["ticket_id"]
        if tid in actionable_ticket_ids:
            continue
        pid = id_to_primary.get(t["advisory_id"], t["advisory_id"])
        if pid in withdrawn_primary_ids:
            reason = "advisory_withdrawn"
        elif tid in not_affected_ticket_ids:
            reason = "vex_not_affected"
        else:
            reason = "no_longer_present"
        tickets_to_close.append({
            "ticket_id": tid,
            "app": t["app"],
            "component": t["component"],
            "advisory_id": t["advisory_id"],
            "reason": reason,
        })
    tickets_to_close.sort(key=lambda r: r["ticket_id"])

    # Upgrade plan (VULN-POLICY.md section 10)
    by_comp_findings: dict[tuple[str, str, str, str], list[dict]] = {}
    for f in findings:
        if f["ticket_action"] == "NOT_AFFECTED":
            continue
        key = (f["app"], f["component"], f["ecosystem"], f["installed_version"])
        by_comp_findings.setdefault(key, []).append(f)

    upgrade_plan: list[dict] = []
    for app, comp, eco, installed in sorted(by_comp_findings, key=lambda k: (k[0], k[1], k[3])):
        comp_findings = by_comp_findings[(app, comp, eco, installed)]
        target = upgrade_target(
            eco,
            comp,
            installed,
            releases_by_pkg.get((eco, comp), []),
            active_advs_by_pkg.get((eco, comp), []),
        )
        if target is None:
            target_str = "none"
            advs_fixed = 0
            major_str = ""
        else:
            target_str = target
            advs_fixed = len(comp_findings)
            major_str = "yes" if major_part(eco, target) != major_part(eco, installed) else "no"
        highest_prio = min(f["priority"] for f in comp_findings)
        upgrade_plan.append({
            "app": app,
            "component": comp,
            "ecosystem": eco,
            "installed_version": installed,
            "target_version": target_str,
            "advisories_fixed": str(advs_fixed),
            "highest_priority": highest_prio,
            "major_upgrade": major_str,
        })

    actionable_findings = [f for f in findings if f["ticket_action"] != "NOT_AFFECTED"]
    summary = {
        "plan_date": PLAN_DATE.isoformat(),
        "apps": len(assets),
        "components_total": len(unique_components),
        "unversioned_components": sorted(unversioned_components),
        "advisories_loaded": len(groups),
        "withdrawn_skipped": len(withdrawn_primary_ids),
        "findings_total": len(findings),
        "by_priority": {p: sum(f["priority"] == p for f in actionable_findings) for p in ("P1", "P2", "P3", "P4")},
        "not_affected_by_vex": len(findings) - len(actionable_findings),
        "invalid_vex_statements": len({
            (f["app"], f["component"], f["installed_version"], f["advisory_id"])
            for f in findings if f["vex_status"] == "invalid"
        }),
        "overdue": sum(f["overdue"] == "yes" for f in actionable_findings),
        "tickets_to_close": len(tickets_to_close),
        "by_app": {app: sum(f["app"] == app for f in actionable_findings) for app in assets},
    }

    _write_csv(out / "findings.csv", FINDINGS_COLUMNS, findings)
    _write_csv(out / "tickets_to_close.csv", CLOSE_COLUMNS, tickets_to_close)
    _write_csv(out / "upgrade_plan.csv", UPGRADE_COLUMNS, upgrade_plan)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary
