# Q3 2026-27 User Access Review — Ghatpath Coach Lines (fictional)

Prepared by: Het Siddhpuriya · Date: 30 November 2026 · Review date: 30 November 2026

## 1. Summary

This review checked 261 accounts across `directory`, `booking_console`, `finance`, and `vpn` against 210 HR staff and 14 contractors as of 30 November 2026 (09:00 IST). It found 48 issues: 3 Critical (`POST_EXIT_ACTIVITY`), 22 High, 12 Medium, and 11 Low. Today's top priority is escalating post-exit activity by Aarti Deshpande (`GCL-0181`, VPN and directory logins after exit with ~1.00 GB `bytes_out`) and Ashwini Ghorpade (`GCL-0138`, Booking Console login 2 days after exit), disabling their remaining accounts, keeping all logs, and not contacting them.

## 2. Findings by type and system

| finding_type | directory | booking_console | finance | vpn | booking_console+finance | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| POST_EXIT_ACTIVITY | 1 | 1 | 0 | 1 | 0 | 3 |
| LEAVER_ENABLED | 2 | 3 | 1 | 3 | 0 | 9 |
| CONTRACTOR_EXPIRED | 1 | 1 | 0 | 1 | 0 | 3 |
| UNMATCHED_ACCOUNT | 1 | 1 | 1 | 1 | 0 | 4 |
| SOD_CONFLICT | 0 | 2 | 2 | 0 | 2 | 6 |
| EXCESS_ROLE | 0 | 4 | 3 | 1 | 0 | 8 |
| UNREGISTERED_SERVICE | 1 | 1 | 1 | 0 | 0 | 3 |
| ORPHANED_OWNER | 1 | 0 | 0 | 0 | 0 | 1 |
| DORMANT | 6 | 2 | 1 | 2 | 0 | 11 |
| **Total** | **13** | **15** | **9** | **9** | **2** | **48** |

## 3. Top three risks

1. **Post-exit remote access and data transfer (Critical, F-001 to F-003):** Aarti Deshpande (`GCL-0181`, left 14 Nov) connected to VPN twice after leaving (15 Nov 00:35 IST and 21 Nov 22:10 IST) from IP `192.0.2.201` with 1,002,455,545 bytes (~1.00 GB) in `bytes_out`, and signed into `directory` at 21 Nov 22:11:07 IST. Ashwini Ghorpade (`GCL-0138`, left 31 Oct) logged into `booking_console` on 2 Nov 2026 at 10:12 IST. For a bus operator, unrevoked post-exit access exposes customer, route, and financial data and allows unauthorized ticket/refund changes. Fix: escalate today, disable all remaining accounts, preserve logs, and do not contact the former staff.
2. **Enabled leaver and expired contractor accounts (High, F-004 to F-015):** Nine leaver accounts and three expired contractor accounts (`CTR-04`, `CTR-12`) are still on. This includes Harshad Shaikh (`GCL0182`) with Finance `payment_creator`, Madhuri Gavade (`madhuri.gavade`) with VPN `admin`, and Pallavi Hiremath (`pallavi.hiremath@ghatpath.example`) in `Locked` status (still counts as enabled). Fix: disable all 12 within 1 working day, notify sponsors (`GCL-0154`, `GCL-0188`), and run one shared HR offboarding checklist across all four systems.
3. **SoD conflicts, excess privileges, and shared finance access (High/Medium, F-020 to F-033, F-036):** Six active staff hold conflicting payment or refund permissions, `GCL0084` holds an unauthorized `admin` role in Finance, `GCL0040` kept `payment_creator` after transferring to Depot Supervisor, and Finance has an active shared login (`ACCTSHARED`). Fix: remove conflicting/excess roles within 5 working days (or document a signed exception) and replace `ACCTSHARED` with named accounts.

## 4. Problems in the role matrix itself

Two SoD conflicts come straight from `policy/role_matrix.csv` rather than admin error:

- **SOD-2 (`Finance Manager`):** The matrix gives `Finance Manager` both `vendor_master` and `payment_approver` in `finance`, creating an automatic SOD-2 conflict for Ganesh Naik (`GCL-0013`). Suggested fix: move `vendor_master` to another role or enforce separate approval for vendor master changes.
- **SOD-4 (`Refunds Officer`):** The matrix gives `Refunds Officer` both `refund_approver` (`booking_console`) and `ap_clerk|payment_creator` (`finance`), creating automatic SOD-4 conflicts for Aarti Bhosale (`GCL-0053`) and Madhuri Lokhande (`GCL-0088`). Suggested fix: keep refund approval in Booking Console/Operations and restrict `payment_creator` to Finance Accounts Executives.

(SOD-1 for `GCL0093` and SOD-3 for `GCL-0116` and `GCL-0198` came from extra roles outside the matrix.)

## 5. Problems in the data

- **Mixed HR date formats:** `hr/hr_roster.csv` uses both `DD-MM-YYYY` (`GCL-0001`: `19-01-2026`) and `YYYY-MM-DD` (`GCL-0037`: `2026-09-30`). Handled by checking format before parsing.
- **Mixed timezones and day-first timestamps:** `directory_accounts.csv` (`2026-11-21T16:41:07Z`) and `vpn_sessions.csv` use ISO UTC, `finance_users.csv` uses `2026-10-15 09:31:02 UTC`, while `booking_console_users.csv` uses IST in `DD/MM/YYYY HH:MM` (e.g., `02/11/2026 10:12` is 2 November 2026, not 11 February). Handled by converting all UTC times to IST (`UTC+05:30`).
- **Duplicate `employee_id` in HR:** `hr/hr_roster.csv` has two rows for `GCL-0060` (Komal Salunkhe: `Left` joined `01-07-2021`, `Active` joined `2026-02-02`). Handled by using the latest `join_date`.
- **Name format, extra spaces, and display name mismatch:** `hr/hr_roster.csv` includes `"MORE, Nikhil"` (`GCL-0015`) and `" Bhagyashree  Pujari"` (`GCL-0069`); `directory_accounts.csv` shows `Snehal Naik` for `GCL-0200` (HR: `Snehal Kamat`). Handled by normalizing names and matching `employee_id` first.
- **Legacy domain and email casing:** `exports/booking_console_users.csv` mixes `@ghatpathcoaches.example` (`anand.lokhande@ghatpathcoaches.example`) and uppercase (`SARIKA.NAIK@GHATPATH.EXAMPLE`). Handled by lowercasing and mapping `@ghatpathcoaches.example` to `@ghatpath.example`.
- **Missing IDs and differing delimiters/status words:** 12 person rows in `directory_accounts.csv` have blank `employee_id`; `booking_console_users.csv` uses `;` and `Locked`, while `finance_users.csv` uses `|` and `Y`/`N`. Handled using section 6 matching order and section 4 status rules.

## 6. Method

All 261 accounts were matched in section 6 order with Python 3 script `run_access_review.py` and checked with `tools/check_findings.py` (17 PASS, 0 FAIL):
- Matched to people (243): `employee_id` (99), `contractor_email` (1), `name` (11), `directory_email` (90), `user_code` (13), `vpn_username` (29).
- Non-person (12): `directory` (4), `booking_console` (6), `finance` (2).
- Unmatched (6): `test.booking` and `old.trainee` (disabled) in `directory`; `training01@ghatpath.example` and `training02@ghatpath.example` (disabled) in `booking_console`; `GCL0999` in `finance`; `r.kulkarni` in `vpn`.

To repeat:
```powershell
python run_access_review.py --kit "<kit-path>" --out "<submit-path>"
python "<kit-path>\tools\check_findings.py" "<submit-path>\findings.csv" --kit "<kit-path>"
```

## 7. Limits

- Point-in-time exports from 30 Nov 2026 09:00 IST only; no live systems were checked.
- `booking_console` and `finance` exports only show `last_login`, not what actions or transactions users performed.
- `directory_accounts.csv` has no group or privilege column, and `vpn_sessions.csv` starts on 1 Sep 2026.
- Next quarter, ask for Booking Console/Finance audit logs, directory group memberships, and HR offboarding ticket timestamps.
