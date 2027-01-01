# Task 5: Multi-Factor Sign-In Policy and Rollout

**Author:** Het Siddhpuriya · **Company:** Ghatpath Coach Lines (fictional) · **Dataset:** `2026-11-02` to `2026-11-29` (`10,362` sign-ins across `208` accounts)

---

## Certificate Summary (Steps 1–8)

### 1. Decision Chart of the Rules (`sign_in_policy.md`)

Rules are evaluated **top-to-bottom (1 → 7)**; the first matching rule returns `allow`, `ask` (prompt for second step), or `block`.

```mermaid
flowchart TD
    S["Sign-in event"] --> R1{"1. emergency-admin?"}
    R1 -- Yes --> A1["ALLOW + Alert"]
    R1 -- No --> R2{"2. Service account (svc-*)?"}
    R2 -- Yes --> R2c{"Own IP AND (modern OR active exception)?"}
    R2c -- Yes --> A2["ALLOW"]
    R2c -- No --> B2["BLOCK"]
    R2 -- No --> R3{"3. Old Mail protocol?"}
    R3 -- Yes --> R3c{"Active exception?"}
    R3c -- No --> B3["BLOCK"]
    R3c -- Yes --> R4
    R3 -- No --> R4{"4. Country != India?"}
    R4 -- Yes --> R4c{"In travel.csv (account, day, country)?"}
    R4c -- No --> B4["BLOCK"]
    R4c -- Yes --> R5
    R4 -- No --> R5{"5. >=10 prior fails in 10m & unmanaged?"}
    R5 -- Yes --> B5["BLOCK"]
    R5 -- No --> R6{"6. High app (Finance, Admin, VPN)?"}
    R6 -- Yes --> R6c{"passkey or password+app?"}
    R6c -- Yes --> R6m{"Managed device?"}
    R6m -- Yes --> A6["ALLOW"]
    R6m -- No --> K6["ASK"]
    R6c -- No --> B6["BLOCK"]
    R6 -- No --> R7{"7. Normal app method"}
    R7 -- "passkey / password+app" --> A7["ALLOW"]
    R7 -- "password+sms" --> R7m{"Managed device?"}
    R7m -- Yes --> A7s["ALLOW"]
    R7m -- No --> K7s["ASK"]
    R7 -- "password only" --> K7p["ASK"]
```

*(Full chart plus ambiguity analysis and resolution table are in [policy_changes.md](policy_changes.md).)*

---

### 2. Sign-In Counts by Method, App, and Country (`sign_ins.csv` — `10,362` rows)

| Method | Count | App | Count | Country | Count |
| --- | ---: | --- | ---: | --- | ---: |
| `password` | `5,546` | `Mail` | `4,141` | `India` | `9,696` |
| `password+sms` | `3,198` | `Roster` | `2,178` | `Other` | `651` |
| `password+app` | `1,296` | `Booking Console` | `1,623` | `Nepal` | `8` |
| `passkey` | `322` | `Bus Tracking` | `1,202` | `Singapore` | `7` |
| | | `VPN` | `825` | | |
| | | `Finance System` | `221` | | |
| | | `Admin Portal` | `172` | | |
| **Total** | **`10,362`** | **Total** | **`10,362`** | **Total** | **`10,362`** |

---

### 3. Strange Foreign Sign-Ins Without Approved Travel (`travel.csv`)

Checking all `666` non-India rows against `travel.csv`:
- **Approved travel (`15` rows, `2` staff):** `GCL172` (`Nepal`, `2026-11-16..2026-11-20`, `8` rows) and `GCL166` (`Singapore`, `2026-11-23..2026-11-27`, `7` rows).
- **Strange unapproved sign-ins (`651` `Other` rows across `40` accounts on `2026-11-24`):**
  - **Call centre (`11` accounts):** `GCL007`, `GCL015`, `GCL017`, `GCL033`, `GCL036`, `GCL037`, `GCL041`, `GCL048`, `GCL049`, `GCL054`, `GCL055`.
  - **Depots (`16` accounts):** `GCL067`, `GCL075`, `GCL078`, `GCL080`, `GCL086`, `GCL087`, `GCL097`, `GCL103`, `GCL109`, `GCL112`, `GCL125`, `GCL129`, `GCL130`, `GCL132`, `GCL135`, `GCL140`.
  - **Head office (`13` accounts):** `GCL162`, `GCL163`, `GCL164`, `GCL167`, `GCL168`, `GCL173`, `GCL174`, `GCL179`, `GCL180`, `GCL181`, `GCL183`, `GCL184`, `GCL190`.

*(Note: Inspecting source IPs `192.0.2.100–111` shows those exact same 40 accounts also received **`310` `India`-tagged attempts** during the same night window, totaling `961` attack attempts.)*

---

### 4. What Happened in the Night of 24 November

- **When & how:** On **24 November 2026 from `01:30:00` to `03:53:51` IST**, an external attacker rotated through `12` IPs (`192.0.2.100–111`) against `Mail` (`method=password`, `device=unknown`, `managed_device=no`).
- **How many accounts & tries:** **`40` staff accounts**, **`961` total attempts** (`651` labeled `Other` + `310` labeled `India`). `GCL140` received **`336` rapid tries** (`~1` every `27 s`), while the other `39` accounts received `16–17` slow-spaced tries (`~6–12 min` apart).
- **Did one work?** **Yes.** At **`03:15:04` IST**, **`GCL183`** (Head office, password-only) succeeded from `192.0.2.107` (`country=Other`, `app=Mail`). Full timeline and containment steps are in [night_of_24_november.md](night_of_24_november.md).

---

### 5. Choosing the Second Step (`people.csv` & `second_step_options.csv`)

Out of `204` human staff (`+ 3` service accounts `+ 1` `emergency-admin` = `208` accounts):
- **No smartphone (`34` staff):** `24` Depots, `6` Head office, `2` Call centre (`GCL031`, `GCL047`), `1` Finance (`GCL153`), `1` IT (`GCL200`). (`13` have `password` only; `21` have `password+sms`.)
- **Shared computer `SHARED-6` (`39` staff, all in Depots):** `27` with a smartphone, `12` without a smartphone.

| Group | Count | Chosen Second Step | Unit / Total Cost | Reason |
| --- | ---: | --- | --- | --- |
| **1. Own PC + Smartphone** (Finance, IT, Head office, Call centre, Depots) | `143` | **Passkey on own phone** | `₹0` / `₹0` | Zero cost, fastest tap on `06:00`/`20:00` shifts, and cannot be tricked on the phone (`can_be_tricked_out_of_a_person = no`) — required for Finance/IT/Head office VPN. |
| **2. Shared PC (`SHARED-6`) + Smartphone** (Depots) | `27` | **Code app (6-digit TOTP)** | `₹0` / `₹0` | Works on any shared terminal without Bluetooth/QR pairing, leaves zero secret on `SHARED-6`, and works offline at night/rural depots. |
| **3. No Smartphone** (`8` Finance/IT/Head office + `26` Call centre/Depots) | `34` | **Security key** (`8` Fin/IT/HO) + **Printed one-time codes** (`26` CC/Depots) | `₹1,900` / `₹5` -> **`₹15,330`** | Finance (`GCL153`), IT (`GCL200`), and `6` Head office VPN staff get non-phishable USB keys; `26` Normal-app Call centre/Depot staff get printed code cards that need no phone/signal and cannot be left plugged into `SHARED-6`. |

*(Complete 14-group plan covering all `208` accounts is in [second_step_plan.csv](second_step_plan.csv).)*

---

### 6. Five-Sentence Policy Summary & 20 Hand-Checked Decisions

**The rules in five sentences:**
1. Always allow `emergency-admin` (with an alert) and allow service accounts only from their fixed IP using a modern protocol or an unexpired exception.
2. Block the old Mail protocol unless an unexpired exception exists, and block any sign-in from outside India unless the account, day, and country are on the approved travel list.
3. Block sign-ins on unmanaged devices if the account had 10 or more failed tries in the last 10 minutes.
4. For High apps (`Finance System`, `Admin Portal`, `VPN`), allow `passkey` or `password+app` on managed devices, ask for the second step on unmanaged devices, and block anything weaker.
5. For Normal apps, allow `passkey` or `password+app` (and `password+sms` on managed devices), and ask for the second step for `password`-only or unmanaged SMS sign-ins.

| # | Log Row | Time | Account | App | Method | Managed | Country / Proto | Result | Decision (Rule) | Normal Worker Blocked by Mistake? |
| ---: | ---: | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `3756` | `2026-11-12 22:05:00` | `emergency-admin` | `Admin Portal` | `password` | `no` | `India` / `modern` | `success` | **allow** (Rule 1 + alert) | No |
| 2 | `1` | `2026-11-02 02:01:00` | `svc-backup` | `Admin Portal` | `password` | `yes` | `India` / `modern` | `success` | **allow** (Rule 2) | No (`203.0.113.10`) |
| 3 | `5748` | `2026-11-19 03:12:00` | `svc-backup` | `Admin Portal` | `password` | `no` | `India` / `modern` | `success` | **block** (Rule 2) | No (suspicious new IP `203.0.113.200`) |
| 4 | `47` | `2026-11-02 07:00:00` | `svc-sms` | `Booking Console` | `password` | `yes` | `India` / `modern` | `success` | **allow** (Rule 2) | No (`203.0.113.11`) |
| 5 | `218` | `2026-11-02 11:06:00` | `svc-scanner` | `Mail` | `password` | `no` | `India` / `old` | `success` | **allow** (Rule 2) | No (exception valid `<= 2026-11-20`) |
| 6 | `6651` | `2026-11-21 11:42:00` | `svc-scanner` | `Mail` | `password` | `no` | `India` / `old` | `success` | **block** (Rule 2) | **Yes** — Kolhapur copier blocked after expiry |
| 7 | `48` | `2026-11-02 08:41:00` | `GCL088` | `Mail` | `password` | `no` | `India` / `old` | `success` | **block** (Rule 3) | **Yes** — Depot worker (`ends=2026-10-31`) |
| 8 | `8078` | `2026-11-24 03:15:04` | `GCL183` | `Mail` | `password` | `no` | `Other` / `modern` | `success` | **block** (Rule 4) | No (Nov 24 attacker breach stopped!) |
| 9 | `7426` | `2026-11-24 01:37:30` | `GCL007` | `Mail` | `password` | `no` | `Other` / `modern` | `failed` | **block** (Rule 4) | No (Nov 24 attacker) |
| 10 | `4862` | `2026-11-16 10:11:37` | `GCL172` | `Mail` | `password` | `yes` | `Nepal` / `modern` | `success` | **ask** (Rule 7) | No (approved travel; asks MFA) |
| 11 | `4741` | `2026-11-16 09:12:41` | `GCL172` | `VPN` | `password` | `yes` | `Nepal` / `modern` | `success` | **block** (Rule 6) | **Yes** — approved Nepal trip, VPN `password` |
| 12 | `7257` | `2026-11-23 13:02:46` | `GCL166` | `Mail` | `password+sms` | `no` | `Singapore` / `modern` | `success` | **ask** (Rule 7) | No (approved travel; asks MFA) |
| 13 | `7406` | `2026-11-24 01:34:30` | `GCL140` | `Mail` | `password` | `no` | `India` / `modern` | `failed` | **block** (Rule 5) | No (Nov 24 rapid attack `>=10` fails) |
| 14 | `190` | `2026-11-02 10:25:07` | `GCL146` | `Finance System` | `password+app` | `yes` | `India` / `modern` | `success` | **allow** (Rule 6) | No |
| 15 | `134` | `2026-11-02 09:42:32` | `GCL153` | `Finance System` | `password+sms` | `yes` | `India` / `modern` | `success` | **block** (Rule 6) | **Yes** — Finance worker without smartphone |
| 16 | `191` | `2026-11-02 10:25:54` | `GCL200` | `Admin Portal` | `password+sms` | `yes` | `India` / `modern` | `success` | **block** (Rule 6) | **Yes** — IT admin without smartphone |
| 17 | `4300` | `2026-11-14 13:17:36` | `GCL157` | `VPN` | `password` | `yes` | `India` / `modern` | `success` | **block** (Rule 6) | **Yes** — Head office managed laptop VPN |
| 18 | `2` | `2026-11-02 06:02:11` | `GCL080` | `Mail` | `password` | `yes` | `India` / `modern` | `success` | **ask** (Rule 7) | No (prompts on `SHARED-6`) |
| 19 | `6` | `2026-11-02 06:03:35` | `GCL088` | `Roster` | `password+sms` | `yes` | `India` / `modern` | `success` | **allow** (Rule 7) | No (`SHARED-6` managed) |
| 20 | `22` | `2026-11-02 06:28:17` | `GCL034` | `Roster` | `password+sms` | `no` | `India` / `modern` | `success` | **ask** (Rule 7) | No (unmanaged SMS asks MFA) |

**Was a normal worker blocked by mistake?** **Yes.** Across all 4 weeks, the draft blocks **`630` legitimate operational sign-ins** (`621` human rows across **`42` staff** — `38` Head office on `VPN`, `2` Finance `GCL151`/`GCL153`, `1` IT `GCL200`, `1` Depot `GCL088` — plus `9` `svc-scanner` copier scans).

---

### 7. One-Page Help Guide for Bus Drivers & Counter Staff (`staff_guide.pdf`)

Delivered as a plain-English, single-page printable PDF ([staff_guide.pdf](staff_guide.pdf)) covering:
- **What changes:** Passwords stay the same; after typing the password, staff complete one quick check (`Tap phone` on own PC, `6-digit code app` on `SHARED-6`, or `Printed code card` if no smartphone).
- **When a phone is lost:** Report to the Depot Manager / Help Desk immediately to freeze the lost phone; verify in person with the Depot Supervisor (who receives a direct callback on the official depot line) or via live video ID — never via DOB or employee ID.

---

### 8. Four-Week Rollout & Stop Plan (`rollout_plan.md`)

- **Week 0 (Pre-launch):** Reset `GCL183`, check `svc-backup` (`203.0.113.200`), issue `8` USB keys + `26` printed cards, move `GCL088` off `old` Mail, pin `svc-scanner`, and run Report-Only mode.
- **Wave 1 (Week 1):** **IT (`8`) + Finance (`14`)** — `22` staff, Mon–Sat `09:00–18:00`, `Passkey` + `2` USB keys.
- **Wave 2 (Week 2):** **Head office (`40`)** — `34` `Passkey` + `6` USB keys + transitional managed-VPN rule.
- **Wave 3 (Week 3):** **Call centre (`64`)** — `62` `Passkey` + `2` printed cards; IT staffed **`05:30–09:00` & `19:30–22:30`** Mon–Wed for `06:00` & `20:00` shifts.
- **Wave 4 (Week 4):** **Depots (`78`)** — `27` `Passkey` + `27` `Code app` (`SHARED-6`) + `24` printed cards; Depot Supervisors hold sealed backup envelopes + `05:30` IT cover.
- **When to stop:** Pause/roll back the active wave group to Report-Only in `<5` minutes if `>= 3` shift-start staff are locked out for `>15` minutes, unexpected block rate `> 5%`, critical app/service outage occurs, or Help Desk wait `> 15` minutes.

---

## Full Project Deliverables

| Deliverable | Description |
| --- | --- |
| [policy.py](policy.py) | Single-function 7-rule policy evaluator (`evaluate_sign_in`) supporting `draft` and `proposed` modes. |
| [replay.py](replay.py) | Replays all `10,362` sign-ins in `sign_ins.csv` and generates `replay_results.csv` & `wrongly_blocked.csv`. |
| [totp_check.py](totp_check.py) | RFC 6238 TOTP generator & stateful verifier (`±30 s` drift, single-use replay protection, 5-try lockout). |
| [tests/test_policy.py](tests/test_policy.py), [tests/test_totp.py](tests/test_totp.py) | `15` unit tests covering Rules 1–7, strict rule ordering, proposed changes, full kit replay, and RFC 6238 Appendix B test vectors. |
| [replay_results.csv](replay_results.csv) | All `10,362` events with draft & proposed decisions, rules, alerts, and attack tags. |
| [wrongly_blocked.csv](wrongly_blocked.csv) | All `630` legitimate operational blocks (`621` human + `9` copier) grouped by cause and required fix. |
| [night_of_24_november.md](night_of_24_november.md) | Incident report on the 24 November spray (`961` tries, `GCL183` breach) + `svc-backup` `.200` + expired exceptions. |
| [policy_changes.md](policy_changes.md) | Decision chart, ambiguities, department normal-day baselines, special accounts, and 3 changes (before vs. after). |
| [second_step_plan.csv](second_step_plan.csv) | Per-group second-step assignments across all `208` accounts (`₹15,330` total). |
| [rollout_plan.md](rollout_plan.md) | 4-week staged waves, night-shift coverage, help desk load, stop rules, and rollback plan. |
| [help_desk_script.md](help_desk_script.md) | Lost-phone verification script (forbids DOB/employee ID; mandates video ID or official supervisor callback). |
| [staff_guide.pdf](staff_guide.pdf) | 1-page plain-English guide for bus drivers & counter staff with readability review notes. |
| [decision_paper.pdf](decision_paper.pdf) | 2-page executive decision paper for the Security Lead with replay chart and budget. |
| [internship_report.md](internship_report.md), [internship_report.pdf](internship_report.pdf), [internship_slides.pdf](internship_slides.pdf) | Updated 5-project internship report (~2,136 words + Task 1 placeholder) and 9-slide presentation. |

---

## Self-Check Answers

1. **Who cannot sign in on Monday at 06:00 under your plan?**
   Under the **draft**, `GCL088` (blocked by Rule 3), plus `06:00`-shift Call centre/Depot staff without an enrolled second factor (`34` Call centre + `37` Depot `password`-only staff, including `26` without smartphones) would hit Rule 7 `ask` before IT arrives at `09:00`. Under **our staged plan**, `GCL088` is migrated in Week 0, printed code cards are distributed before Week 3/4, and IT covers `05:30–09:00`, so **nobody is locked out at 06:00** (anyone missing a card receives a supervisor-verified backup code at the depot).
2. **How would you find out within ten minutes?**
   Set a real-time alert for any wave group showing `>= 2` blocks or failed MFA prompts between `05:55` and `06:15`, monitor the Help Desk queue at `05:45`, and watch for `block` surges on `Booking Console`, `Roster`, or `Bus Tracking`.
3. **What would you say to a manager who wants an exception forever?**
   Permanent exceptions become invisible backdoors (`GCL088` and `svc-scanner` already ran past expired dates in November). Offer a **time-bounded 30-to-60-day exception** with compensating controls (fixed IP or managed laptop) and an assigned upgrade owner before renewal.
4. **Could a caller trick your recovery script?**
   Not with directory data: DOB, employee ID, phone number, and manager name are explicitly banned. Calling back the supervisor **only** via the official directory line plus live photo ID on video stops phone social engineers.
5. **Which of your changes makes the company less safe, and why did you accept it?**
   Change 2 (accepting `password+sms` on managed corporate laptops for `VPN` during Wave 2) and Change 3 (60-day renewal of `svc-scanner`'s legacy Mail protocol behind static IP `203.0.113.12`) temporarily retain weaker controls. Both are accepted because `Finance System` and `Admin Portal` stay strictly phishing-resistant, unmanaged `password` `VPN` stays blocked, and immediate Head Office VPN blocks fall `77.8%` (`505 -> 112`) while the Kolhapur copier stays online until replacement.

---

## How to Run & Verified Tool Outputs

```powershell
cd "d:\Torodo Internship\Submit-Task-5"
python -B -m unittest discover -s tests -v
python -B replay.py --kit "..\torodo-cyber-security-task-5" --out "."
```

### Output of `python -B -m unittest discover -s tests -v`

```text
test_full_kit_replay_counts (test_policy.PolicyRuleTests.test_full_kit_replay_counts) ... ok
test_proposed_policy_changes (test_policy.PolicyRuleTests.test_proposed_policy_changes) ... ok
test_rule1_emergency_admin_allows_with_alert (test_policy.PolicyRuleTests.test_rule1_emergency_admin_allows_with_alert) ... ok
test_rule2_service_accounts_ip_protocol_and_exception_end_date (test_policy.PolicyRuleTests.test_rule2_service_accounts_ip_protocol_and_exception_end_date) ... ok
test_rule3_old_mail_protocol_blocks_when_exception_ended (test_policy.PolicyRuleTests.test_rule3_old_mail_protocol_blocks_when_exception_ended) ... ok
test_rule4_foreign_country_travel_list_matching (test_policy.PolicyRuleTests.test_rule4_foreign_country_travel_list_matching) ... ok
test_rule5_failed_tries_threshold_and_managed_device (test_policy.PolicyRuleTests.test_rule5_failed_tries_threshold_and_managed_device) ... ok
test_rule6_high_apps (test_policy.PolicyRuleTests.test_rule6_high_apps) ... ok
test_rule7_normal_apps (test_policy.PolicyRuleTests.test_rule7_normal_apps) ... ok
test_rule_order_precedence (test_policy.PolicyRuleTests.test_rule_order_precedence)
Verify strict top-to-bottom precedence across adjacent rules 1 > 2 > 3 > 4 > 5 > 6 > 7. ... ok
test_base32_helper (test_totp.RFC6238TOTPTests.test_base32_helper) ... ok
test_clock_drift_window_accepts_plus_minus_one_step (test_totp.RFC6238TOTPTests.test_clock_drift_window_accepts_plus_minus_one_step) ... ok
test_rate_limit_locks_out_after_too_many_tries (test_totp.RFC6238TOTPTests.test_rate_limit_locks_out_after_too_many_tries) ... ok
test_replay_protection_refuses_reused_and_older_codes (test_totp.RFC6238TOTPTests.test_replay_protection_refuses_reused_and_older_codes) ... ok
test_rfc6238_appendix_b_vectors_8_and_6_digits (test_totp.RFC6238TOTPTests.test_rfc6238_appendix_b_vectors_8_and_6_digits) ... ok

----------------------------------------------------------------------
Ran 15 tests in 0.467s

OK
```

### Output of `python -B replay.py --kit "..\torodo-cyber-security-task-5" --out "."`

```text
Replayed 10362 sign-ins.
Draft overall:    {'allow': 3351, 'ask': 5617, 'block': 1394}
Proposed overall: {'allow': 3484, 'ask': 5744, 'block': 1134}
Draft by rule:    {(1, 'allow'): 1, (2, 'allow'): 131, (2, 'block'): 10, (3, 'block'): 28, (4, 'block'): 651, (5, 'block'): 112, (6, 'allow'): 595, (6, 'block'): 593, (7, 'allow'): 2624, (7, 'ask'): 5617}
Proposed by rule: {(1, 'allow'): 1, (2, 'allow'): 140, (2, 'block'): 1, (3, 'block'): 28, (4, 'block'): 651, (5, 'block'): 297, (6, 'allow'): 719, (6, 'ask'): 312, (6, 'block'): 157, (7, 'allow'): 2624, (7, 'ask'): 5432}
Draft attack:     {(4, 'block'): 651, (5, 'block'): 112, (7, 'ask'): 198}
Proposed attack:  {(4, 'block'): 651, (5, 'block'): 297, (7, 'ask'): 13}
Wrongly blocked operational rows: 630 (621 human rows across 42 real staff + 9 svc-scanner copier rows)
```
