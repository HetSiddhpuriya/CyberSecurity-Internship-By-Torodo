# Task 2: Quarterly User Access Review

## Leaver and Expired Contractor Accounts Still Enabled

| person | system | problem | what to do |
| --- | --- | --- | --- |
| Aarti Deshpande (GCL-0181) | vpn (`aarti.deshpande`) | Left 14 Nov 2026; VPN still `yes` and used after exit on 15 Nov (00:35 IST) and 21 Nov (22:10 IST) from IP 192.0.2.201 (~1.00 GB bytes_out). | Escalate to security lead today; disable all accounts, keep all logs, do not contact her. |
| Aarti Deshpande (GCL-0181) | directory (`aarti.deshpande`) | Left 14 Nov 2026; directory still `TRUE` and logged in after exit on 21 Nov 2026 at 22:11:07 IST. | Escalate to security lead today; disable all accounts, keep all logs, do not contact her. |
| Ashwini Ghorpade (GCL-0138) | booking_console (`ashwini.ghorpade@ghatpath.example`) | Left 31 Oct 2026; Booking Console still `Active` and logged in after exit on 2 Nov 2026 at 10:12 IST. | Escalate to security lead today; disable account, keep all logs, do not contact her. |
| Harshad Shaikh (GCL-0182) | finance (`GCL0182`) | Left 16 Oct 2026; Finance account still `Y` (`ap_clerk`, `payment_creator`, `gl_viewer`). | Disable within 1 working day. |
| Harshad Shaikh (GCL-0182) | directory (`harshad.shaikh`) | Left 16 Oct 2026; directory account still `TRUE`. | Disable within 1 working day. |
| Harshad Shaikh (GCL-0182) | vpn (`harshad.shaikh`) | Left 16 Oct 2026; VPN account still `yes`. | Disable within 1 working day. |
| Madhuri Gavade (GCL-0037) | vpn (`madhuri.gavade`) | Left 30 Sep 2026; VPN account still `yes` with `admin` group. | Disable within 1 working day. |
| Pallavi Hiremath (GCL-0049) | booking_console (`pallavi.hiremath@ghatpath.example`) | Left 30 Oct 2026; status is `Locked` (counts as enabled because it can be unlocked with roles intact). | Disable within 1 working day. |
| Nikhil Ghorpade (GCL-0028) | booking_console (`nikhil.ghorpade@ghatpath.example`) | Left 14 Aug 2026; Booking Console still `Active` (`counter_supervisor`, `agent`). | Disable within 1 working day. |
| Seema Pujari (CTR-04) | directory (`ext.seema.pujari`) | Contract ended 31 Oct 2026; directory still `TRUE`. | Disable within 1 working day and tell sponsor (GCL-0154). |
| Seema Pujari (CTR-04) | booking_console (`ext.seema.pujari@ghatpath.example`) | Contract ended 31 Oct 2026; Booking Console still `Active`. | Disable within 1 working day and tell sponsor (GCL-0154). |
| Kailas Sawant (CTR-12) | vpn (`ext.kailas.sawant`) | Contract ended 15 Nov 2026; VPN still `yes` (`vendor` group). | Disable within 1 working day and tell sponsor (GCL-0188). |

## Message to the IT Team

Hi IT team,

I finished checking the 30 November 2026 exports against the HR roster and contractor list, and found 12 accounts for leavers and expired contractors that are still switched on.

The most urgent issue is post-exit activity on two former employees' accounts, which needs action today:
- Aarti Deshpande (GCL-0181, left 14 Nov 2026) still has active VPN and directory accounts (`aarti.deshpande`). Her VPN was used twice after her exit date (15 Nov 00:35 IST and 21 Nov 22:10 IST) from IP 192.0.2.201 with ~1.00 GB outbound data (`bytes_out`), and her directory account signed in on 21 Nov at 22:11:07 IST.
- Ashwini Ghorpade (GCL-0138, left 31 Oct 2026) still has an Active Booking Console account (`ashwini.ghorpade@ghatpath.example`) that logged in on 2 Nov 2026 at 10:12 IST.

Please escalate both to the security lead today, disable those accounts right away, keep all logs, and do not contact either former employee.

After that, please disable the other 9 accounts in the table within 1 working day (starting with Harshad Shaikh's Finance `payment_creator` account and Madhuri Gavade's VPN `admin` account) and notify sponsors GCL-0154 and GCL-0188 for the two expired contractors.

Thanks,
Het Siddhpuriya

---

## Policy Notes (Sections 2, 4, 7)

- **Time rules:** Review date is 30 Nov 2026 (09:00 IST). HR/contractor dates are IST calendar days, so access is allowed until 23:59:59 IST on `exit_date` or `access_end`. UTC timestamps in directory, finance, and VPN sessions convert to IST (`UTC + 5:30`), VPN sessions count at their start time, and Booking Console timestamps are `DD/MM/YYYY HH:MM` IST. "Last 90 days" starts 1 Sep 2026 00:00 IST.
- **Enabled:** `directory` = `TRUE`; `booking_console` = `Active` or `Locked`; `finance` = `Y`; `vpn` = `yes`. Disabled accounts are not findings except as AR-2 evidence.
- **Precedence:** AR-1 or AR-3 blocks AR-4, AR-5, and SoD for that account/person. AR-2 is always raised in addition. Active staff can get both AR-4 and SoD. Non-person accounts only use AR-7 and AR-8.

## How to Repeat

```powershell
python run_access_review.py --kit "..\torodo-cyber-security-task-2" --out "."
python "..\torodo-cyber-security-task-2\tools\check_findings.py" ".\findings.csv" --kit "..\torodo-cyber-security-task-2"
```

## Output of `tools/check_findings.py`

```text
PASS  file is UTF-8
PASS  header is exactly: finding_id,finding_type,rule_ref,system,account,person_id,evidence,severity,action
PASS  file has finding rows (48)
PASS  every row has 9 columns
PASS  every finding_id looks like F-001
PASS  finding_id values are unique
PASS  finding_type is one of the 9 codes
PASS  rule_ref matches the finding_type
PASS  severity matches the finding_type
PASS  system is one of the allowed names
PASS  SOD-4 rows use system booking_console+finance
PASS  every account exists in the export of that system (exact spelling)
PASS  every person_id exists in hr_roster.csv or contractors.csv
PASS  person_id is filled in where the policy needs it
PASS  no duplicate findings for the same rule and account
PASS  every row has evidence
PASS  every row has an action

Your counts by finding_type (for your report, not a score):
  LEAVER_ENABLED         9
  POST_EXIT_ACTIVITY     3
  CONTRACTOR_EXPIRED     3
  EXCESS_ROLE            8
  DORMANT                11
  UNMATCHED_ACCOUNT      4
  UNREGISTERED_SERVICE   3
  ORPHANED_OWNER         1
  SOD_CONFLICT           6

17 PASS, 0 FAIL
```
