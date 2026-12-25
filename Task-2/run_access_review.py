import argparse
import csv
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
UTC = timezone.utc

REVIEW_DATE = date(2026, 11, 30)
CUTOFF_90D_IST = datetime(2026, 9, 1, 0, 0, 0, tzinfo=IST)
CREATED_CUTOFF = date(2026, 10, 31)

RULES = {
    "POST_EXIT_ACTIVITY": ("AR-2", "Critical", "Escalate to the security lead today as a possible incident. Disable all of the person's accounts. Keep all logs. Do not contact the former employee."),
    "LEAVER_ENABLED": ("AR-1", "High", "Disable within 1 working day."),
    "CONTRACTOR_EXPIRED": ("AR-3", "High", "Disable within 1 working day and tell the sponsor."),
    "UNMATCHED_ACCOUNT": ("AR-6", "High", "Disable within 1 working day unless an owner is found and recorded."),
    "SOD_CONFLICT": ("SOD-", "High", "Remove one of the two roles, or record a signed exception with a compensating control."),
    "EXCESS_ROLE": ("AR-4", "Medium", "Remove the extra roles within 5 working days."),
    "UNREGISTERED_SERVICE": ("AR-7", "Medium", "Register with an owner within 5 working days, or disable. In finance, replace the shared login with named accounts."),
    "ORPHANED_OWNER": ("AR-8", "Medium", "Assign a new owner within 5 working days."),
    "DORMANT": ("AR-5", "Low", "Ask the manager to confirm the need; disable if there is no reply in 10 working days."),
}
SEV_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def parse_date(s):
    s = s.strip()
    if not s:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return datetime.strptime(s, "%Y-%m-%d").date()
    return datetime.strptime(s, "%d-%m-%Y").date()


def utc_to_ist(s):
    s = s.strip()
    if not s:
        return None
    fmt = "%Y-%m-%dT%H:%M:%SZ" if s.endswith("Z") else "%Y-%m-%d %H:%M:%S UTC"
    return datetime.strptime(s, fmt).replace(tzinfo=UTC).astimezone(IST)


def parse_bc_ist(s):
    s = s.strip()
    if not s:
        return None
    return datetime.strptime(s, "%d/%m/%Y %H:%M").replace(tzinfo=IST)


def clean_name(s):
    s = " ".join(s.strip().split())
    if "," in s:
        last, first = [x.strip() for x in s.split(",", 1)]
        s = f"{first} {last}"
    return " ".join(s.lower().split())


def norm_email(s):
    s = s.strip().lower()
    if s.endswith("@ghatpathcoaches.example"):
        return s.replace("@ghatpathcoaches.example", "@ghatpath.example")
    return s


def read_rows(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_people(kit):
    people = {}
    # Keep only the latest join_date row when an employee_id appears twice
    for r in read_rows(kit / "hr/hr_roster.csv"):
        eid = r["employee_id"].strip()
        jdate = parse_date(r["join_date"])
        edate = parse_date(r["exit_date"])
        if eid in people and jdate <= people[eid]["join_date"]:
            continue
        people[eid] = {
            "id": eid,
            "name": " ".join(r["full_name"].strip().split()),
            "norm": clean_name(r["full_name"]),
            "role": r["job_title"].strip(),
            "join_date": jdate,
            "exit_date": edate,
            "email": "",
            "sponsor": "",
            "leaver": r["status"].strip() == "Left" and edate is not None and edate <= REVIEW_DATE,
            "expired": False,
        }

    for r in read_rows(kit / "hr/contractors.csv"):
        cid = r["contractor_id"].strip()
        end = parse_date(r["access_end"])
        people[cid] = {
            "id": cid,
            "name": " ".join(r["full_name"].strip().split()),
            "norm": clean_name(r["full_name"]),
            "role": r["contractor_role"].strip(),
            "join_date": parse_date(r["access_start"]),
            "exit_date": end,
            "email": r["work_email"].strip().lower(),
            "sponsor": r["sponsor_employee_id"].strip(),
            "leaver": False,
            "expired": end < REVIEW_DATE,
        }
    return people


def load_policy(kit):
    matrix = {}
    for r in read_rows(kit / "policy/role_matrix.csv"):
        matrix[r["job_title"].strip()] = {
            "booking_console": {x.strip() for x in r["booking_console"].split(";") if x.strip() and x.strip() != "none"},
            "finance": {x.strip() for x in r["finance"].split("|") if x.strip() and x.strip() != "none"},
            "vpn": {x.strip() for x in r["vpn"].split(";") if x.strip() and x.strip() != "none"},
        }
    reg = {(r["system"].strip(), r["account"].strip().lower()): r for r in read_rows(kit / "policy/service_accounts_register.csv")}
    sod = read_rows(kit / "policy/sod_rules.csv")
    return matrix, reg, sod


def match_all(kit, people):
    by_name = {}
    ctr_emails = {}
    for pid, p in people.items():
        by_name.setdefault(p["norm"], []).append(pid)
        if p["email"]:
            ctr_emails[p["email"]] = pid

    accounts = []
    dir_user, dir_mail = {}, {}

    # 1. Directory
    for r in read_rows(kit / "exports/directory_accounts.csv"):
        u = r["username"].strip()
        atype = r["account_type"].strip()
        eid = r["employee_id"].strip()
        mail = r["email"].strip().lower()
        dname = clean_name(r["display_name"])

        if atype != "user":
            pid, how = "", "non_person"
        elif eid in people:
            pid, how = eid, "employee_id"
        elif not eid and mail in ctr_emails:
            pid, how = ctr_emails[mail], "contractor_email"
        elif not eid and len(by_name.get(dname, [])) == 1:
            pid, how = by_name[dname][0], "name"
        else:
            pid, how = "", "unmatched"

        cr = utc_to_ist(r["created_utc"])
        rec = {
            "system": "directory", "account": u, "person_id": pid, "matched_by": how,
            "is_person": atype == "user", "enabled": r["enabled"].strip() == "TRUE",
            "kind": atype, "roles": set(), "status": r["enabled"].strip(),
            "created": cr.date() if cr else None, "last_ist": utc_to_ist(r["last_logon_utc"]),
            "sessions": [],
        }
        accounts.append(rec)
        dir_user[u.lower()] = rec
        dir_mail[mail] = rec

    # 2. Booking Console (Locked counts as enabled)
    for r in read_rows(kit / "exports/booking_console_users.csv"):
        lemail = r["login_email"].strip()
        utype = r["user_type"].strip()
        nmail = norm_email(lemail)

        if utype != "staff":
            pid, how = "", "non_person"
        elif nmail in dir_mail and dir_mail[nmail]["person_id"]:
            pid, how = dir_mail[nmail]["person_id"], "directory_email"
        elif nmail in ctr_emails:
            pid, how = ctr_emails[nmail], "contractor_email"
        else:
            pid, how = "", "unmatched"

        accounts.append({
            "system": "booking_console", "account": lemail, "person_id": pid, "matched_by": how,
            "is_person": utype == "staff", "enabled": r["status"].strip() in ("Active", "Locked"),
            "kind": utype, "roles": {x.strip() for x in r["roles"].split(";") if x.strip()},
            "status": r["status"].strip(), "created": people[pid]["join_date"] if pid else None,
            "last_ist": parse_bc_ist(r["last_login_ist"]), "sessions": [],
        })

    # 3. Finance
    for r in read_rows(kit / "exports/finance_users.csv"):
        code = r["user_code"].strip()
        ftype = r["type"].strip()
        if ftype != "named":
            pid, how = "", "non_person"
        elif re.fullmatch(r"GCL\d{4}", code) and f"GCL-{code[3:]}" in people:
            pid, how = f"GCL-{code[3:]}", "user_code"
        else:
            pid, how = "", "unmatched"

        accounts.append({
            "system": "finance", "account": code, "person_id": pid, "matched_by": how,
            "is_person": ftype == "named", "enabled": r["active"].strip() == "Y",
            "kind": ftype, "roles": {x.strip() for x in r["roles"].split("|") if x.strip()},
            "status": r["active"].strip(), "created": people[pid]["join_date"] if pid else None,
            "last_ist": utc_to_ist(r["last_login"]), "sessions": [],
        })

    # 4. VPN
    sessions = {}
    for r in read_rows(kit / "exports/vpn_sessions.csv"):
        sessions.setdefault(r["username"].strip().lower(), []).append({
            "id": r["session_id"].strip(),
            "start": utc_to_ist(r["start_utc"]),
            "end": utc_to_ist(r["end_utc"]),
            "ip": r["client_ip"].strip(),
            "in": int(r["bytes_in"]),
            "out": int(r["bytes_out"]),
        })

    for r in read_rows(kit / "exports/vpn_accounts.csv"):
        u = r["username"].strip()
        d = dir_user.get(u.lower())
        pid, how = (d["person_id"], "vpn_username") if d and d["person_id"] else ("", "unmatched")
        sess = sorted(sessions.get(u.lower(), []), key=lambda x: x["start"])
        accounts.append({
            "system": "vpn", "account": u, "person_id": pid, "matched_by": how,
            "is_person": True, "enabled": r["enabled"].strip() == "yes",
            "kind": "vpn", "roles": {r["group"].strip()}, "status": r["enabled"].strip(),
            "created": parse_date(r["created_on"]), "last_ist": sess[-1]["start"] if sess else None,
            "sessions": sess,
        })

    return accounts


def add_finding(findings, ftype, system, account, person_id, evidence, rule_ref=None):
    default_rule, sev, action = RULES[ftype]
    findings.append({
        "finding_type": ftype,
        "rule_ref": rule_ref or default_rule,
        "system": system,
        "account": account,
        "person_id": person_id,
        "evidence": evidence,
        "severity": sev,
        "action": action,
    })


def find_issues(accounts, people, matrix, reg, sod):
    findings = []

    for a in accounts:
        pid = a["person_id"]
        p = people.get(pid)

        # AR-2: check post-exit activity even on disabled accounts
        if p and (p["leaver"] or p["expired"]):
            cutoff = datetime(p["exit_date"].year, p["exit_date"].month, p["exit_date"].day, 23, 59, 59, tzinfo=IST)
            if a["system"] == "vpn":
                post = [s for s in a["sessions"] if s["start"] > cutoff]
                if post:
                    txt = "; ".join(
                        f"{s['id']} on {s['start'].strftime('%d %b %Y %H:%M:%S IST')} to {s['end'].strftime('%H:%M:%S IST')} "
                        f"from IP {s['ip']} (bytes_in={s['in']:,}, bytes_out={s['out']:,})"
                        for s in post
                    )
                    add_finding(
                        findings, "POST_EXIT_ACTIVITY", "vpn", a["account"], pid,
                        f"{p['name']} left on {p['exit_date'].strftime('%d %b %Y')}, but VPN account {a['account']} had post-exit session(s): {txt}.",
                    )
            elif a["last_ist"] and a["last_ist"] > cutoff:
                add_finding(
                    findings, "POST_EXIT_ACTIVITY", a["system"], a["account"], pid,
                    f"{p['name']} left on {p['exit_date'].strftime('%d %b %Y')}, but {a['system']} account {a['account']} recorded a login on {a['last_ist'].strftime('%d %b %Y at %H:%M:%S IST')}.",
                )

        if not a["enabled"]:
            continue

        # Non-person accounts (AR-7, AR-8)
        if not a["is_person"]:
            key = (a["system"], a["account"].lower())
            if a["system"] == "finance" and a["kind"] == "shared":
                add_finding(findings, "UNREGISTERED_SERVICE", "finance", a["account"], "",
                            f"Shared login {a['account']} is enabled in finance, where shared logins are not allowed.")
            elif key not in reg:
                add_finding(findings, "UNREGISTERED_SERVICE", a["system"], a["account"], "",
                            f"Enabled {a['kind']} account {a['account']} is not listed in service_accounts_register.csv.")
            else:
                oid = reg[key]["owner_employee_id"].strip()
                owner = people.get(oid)
                if not owner or owner["leaver"]:
                    why = f"{owner['name']} ({oid}) left on {owner['exit_date'].strftime('%d %b %Y')}" if owner else f"{oid} is missing from HR"
                    add_finding(findings, "ORPHANED_OWNER", a["system"], a["account"], oid,
                                f"Service account {a['account']} owner {why}.")
            continue

        if not p:
            add_finding(findings, "UNMATCHED_ACCOUNT", a["system"], a["account"], "",
                        f"Enabled account {a['account']} ({a['status']}) could not be matched to any employee or contractor.")
            continue

        # AR-1 / AR-3 suppress AR-4, AR-5, and SoD
        if p["leaver"]:
            extra = f" with roles {', '.join(sorted(a['roles']))}" if a["roles"] else ""
            add_finding(findings, "LEAVER_ENABLED", a["system"], a["account"], pid,
                        f"{p['name']} ({pid}) left on {p['exit_date'].strftime('%d %b %Y')}, but {a['system']} account {a['account']} is still enabled ({a['status']}{extra}).")
            continue

        if p["expired"]:
            add_finding(findings, "CONTRACTOR_EXPIRED", a["system"], a["account"], pid,
                        f"Contractor {p['name']} ({pid}) access ended on {p['exit_date'].strftime('%d %b %Y')}, but {a['system']} account {a['account']} is still enabled ({a['status']}).")
            continue

        # AR-4: excess roles
        if a["system"] in ("booking_console", "finance", "vpn"):
            allowed = matrix[p["role"]][a["system"]]
            extra = sorted(a["roles"] - allowed)
            if extra:
                ok = ", ".join(sorted(allowed)) if allowed else "none"
                add_finding(findings, "EXCESS_ROLE", a["system"], a["account"], pid,
                            f"{p['name']} ({p['role']}) has extra role(s) {', '.join(extra)} on {a['account']}; role matrix allows {ok}.")

        # AR-5: dormant
        if a["last_ist"] and a["last_ist"] < CUTOFF_90D_IST:
            add_finding(findings, "DORMANT", a["system"], a["account"], pid,
                        f"Account {a['account']} ({a['status']}) last logged in on {a['last_ist'].strftime('%d %b %Y at %H:%M:%S IST')}, before 1 Sep 2026.")
        elif a["last_ist"] is None and a["created"] and a["created"] < CREATED_CUTOFF:
            add_finding(findings, "DORMANT", a["system"], a["account"], pid,
                        f"Account {a['account']} was created/joined on {a['created'].strftime('%d %b %Y')} (before 31 Oct 2026) and has never been used.")

    # SOD-1..4 for active staff
    for pid, p in sorted(people.items()):
        if p["leaver"] or p["expired"]:
            continue
        bc = [a for a in accounts if a["person_id"] == pid and a["system"] == "booking_console" and a["enabled"] and a["is_person"]]
        fin = [a for a in accounts if a["person_id"] == pid and a["system"] == "finance" and a["enabled"] and a["is_person"]]
        roles = {
            "booking_console": set().union(*(a["roles"] for a in bc)),
            "finance": set().union(*(a["roles"] for a in fin)),
        }
        for rule in sod:
            sa, ra, sb, rb = rule["system_a"].strip(), rule["role_a"].strip(), rule["system_b"].strip(), rule["role_b"].strip()
            if ra not in roles[sa] or rb not in roles[sb]:
                continue
            if sa == sb:
                sys_name = sa
                acc_str = "; ".join(a["account"] for a in (bc if sa == "booking_console" else fin))
            else:
                sys_name = "booking_console+finance"
                acc_str = f"{'; '.join(a['account'] for a in bc)}; {'; '.join(a['account'] for a in fin)}"
            add_finding(findings, "SOD_CONFLICT", sys_name, acc_str, pid,
                        f"{p['name']} ({p['role']}) holds both {ra} and {rb} on {acc_str}.", rule["rule_id"])

    findings.sort(key=lambda x: (SEV_RANK[x["severity"]], x["rule_ref"], x["system"], x["account"].lower()))
    return findings


def main():
    here = Path(__file__).resolve().parent
    default_kit = here if (here / "policy/ACCESS-POLICY.md").is_file() else here.parent / "torodo-cyber-security-task-2"

    ap = argparse.ArgumentParser()
    ap.add_argument("--kit", type=Path, default=default_kit)
    ap.add_argument("--out", type=Path, default=here)
    args = ap.parse_args()

    people = load_people(args.kit)
    matrix, reg, sod = load_policy(args.kit)
    accounts = match_all(args.kit, people)
    findings = find_issues(accounts, people, matrix, reg, sod)

    args.out.mkdir(parents=True, exist_ok=True)
    with open(args.out / "identity_map.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["system", "account", "person_id", "matched_by"])
        for a in accounts:
            w.writerow([a["system"], a["account"], a["person_id"], a["matched_by"]])

    cols = ["finding_id", "finding_type", "rule_ref", "system", "account", "person_id", "evidence", "severity", "action"]
    with open(args.out / "findings.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for i, row in enumerate(findings, 1):
            w.writerow({"finding_id": f"F-{i:03d}", **row})

    print(f"Wrote {len(accounts)} rows to identity_map.csv and {len(findings)} rows to findings.csv")


if __name__ == "__main__":
    main()
