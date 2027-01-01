# Incident Report: Night of 24 November 2026 & Pre-Launch Findings

**Prepared by:** Het Siddhpuriya · **Company:** Ghatpath Coach Lines (fictional) · **Incident Window:** `2026-11-24 01:30:00` – `2026-11-24 03:53:51` IST

---

## 1. Executive Summary

Between **`01:30:00` and `03:53:51` IST on Tuesday 24 November 2026** (2 hours, 23 minutes, 51 seconds), an external attacker rotated across **12 IP addresses (`192.0.2.100`–`192.0.2.111`)** to run an automated password-guessing attack against **`Mail`** (`protocol=modern`, `method=password`, `device=unknown`, `managed_device=no`).

- **Total malicious attempts:** **`961`** (`960 failed`, **`1 success`**) targeting **`40` employee accounts** (`11` Call centre, `16` Depots, `13` Head office; `0` Finance, IT, or service accounts).
- **Critical GeoIP finding:** While **`651` attempts** appeared as `country=Other`, **`310` attempts (`32.3%`) from the exact same `192.0.2.100–111` IPs appeared as `country=India`** — meaning country-blocking alone does **not** stop the entire campaign.
- **Compromised account:** **`GCL183`** (Head office, `sign_in_today=password`) succeeded at **`2026-11-24 03:15:04` IST** from **`192.0.2.107`** (`country=Other`, `app=Mail`, `method=password`).

---

## 2. Attack Pattern Breakdown

1. **Slow Password Spray Across 39 Accounts (`625` attempts):**
   - `38` accounts (`GCL007`, `GCL015`, `GCL017`, `GCL033`, `GCL036`, `GCL037`, `GCL041`, `GCL048`, `GCL049`, `GCL054`, `GCL055`, `GCL067`, `GCL075`, `GCL078`, `GCL080`, `GCL086`, `GCL087`, `GCL097`, `GCL103`, `GCL109`, `GCL112`, `GCL125`, `GCL129`, `GCL130`, `GCL132`, `GCL135`, `GCL162`, `GCL163`, `GCL164`, `GCL167`, `GCL168`, `GCL173`, `GCL174`, `GCL179`, `GCL180`, `GCL181`, `GCL184`, `GCL190`) received **`16` failed tries** each, spaced ~6–12 minutes apart across alternating IPs (`<= 2` fails per 10 minutes).
   - **`GCL183`** received **`17` tries** (`16` failed, **`1` success at `03:15:04`**). Notably, the attacker's automated script continued spraying `GCL183` (`03:19:03`–`03:43:03`) after the `03:15:04` hit, and no follow-on logins from `192.0.2.*` occurred later in the dataset; `GCL183` resumed normal managed-laptop (`D-183`, `198.51.100.184`) logins at `09:26:45`.
2. **High-Speed Brute Force on `GCL140` (`336` attempts):**
   - Depot worker **`GCL140`** was attacked every ~27 seconds across `192.0.2.100/103/106/109` (`221` `Other`, `115` `India`), totaling **`336` failed attempts** (`01:30:00`–`03:53:33`).

---

## 3. What Each Rule of the Policy Would Have Done

| Policy Rule | Draft Policy (`sign_in_policy.md`) on the 961 Attack Rows | Proposed Policy (`mode="proposed"`) on the 961 Attack Rows |
| --- | --- | --- |
| **Rule 1 (`emergency-admin`)** | `0` matched | `0` matched |
| **Rule 2 (Service accounts)** | `0` matched | `0` matched |
| **Rule 3 (`old` Mail)** | `0` matched (attack used `modern`) | `0` matched |
| **Rule 4 (Foreign country)** | **Blocked `651`** (`Other`), **including the `03:15:04` `GCL183` compromise** | **Blocked `651`** (`Other`) |
| **Rule 5 (Rate limit, unmanaged)** | **Blocked `112`** (`India` attempts on `GCL140` only, starting at `01:34:30`); **missed all `198` `India` slow-spray rows** on the other 39 accounts | **Blocked `297`** (`5/60m` account or `5/60m` IP catches distributed spray across all 40 accounts from `01:34` onward) |
| **Rule 6 (High apps)** | `0` matched (`Mail` is a Normal app) | `0` matched |
| **Rule 7 (Normal apps)** | Returned **`ask` on `198` `India` attempts** (including `6` `India` attempts on `GCL183`) | Returned **`ask` on only `13` initial probes** (`01:31:03`–`01:38:42`) |
| **Total Blocked Upfront** | **`763 / 961` (`79.4%`)** | **`948 / 961` (`98.6%`)** |

**Key lesson:** Under the draft policy, Rule 4 stopped the `03:15:04` `GCL183` breach, **but** if `GCL183`'s `192.0.2.107` IP had been geo-tagged `India` at `03:15:04` (just as `192.0.2.107` WAS tagged `India` at `01:31:03`, `01:49:03`, and `03:19:03`), **both Rule 4 and Rule 5 would have missed it**, leaving only **Rule 7's `ask`** (second step) between the attacker and `GCL183`'s mailbox! That proves why MFA must be enforced alongside a broadened Rule 5.

---

## 4. Three Additional Findings From the 4-Week Audit

1. **Service account from an unknown address (`svc-backup`):** On **`2026-11-19 03:12:00`**, `svc-backup` authenticated successfully to `Admin Portal` (`password`, `device=unknown`, `managed_device=no`) from **`203.0.113.200`** instead of its registered server IP `203.0.113.10`. Rule 2 blocks this immediately.
2. **Ended exceptions still in active use:**
   - **`GCL088`** (`Depots`): `old` Mail exception ended **`2026-10-31`**, yet used `28` days (`Nov 2–29`).
   - **`svc-scanner`** (`IT` Kolhapur copier): `old` Mail exception ended **`2026-11-20`**, yet ran `9` days past expiry (`Nov 21–29`).
3. **Break-glass account usage (`emergency-admin`):** Signed in once on **`2026-11-12 22:05:00`** (`Admin Portal`, `198.51.100.9`, `device=unknown`, `managed=no`). Needs ticket verification.

---

## 5. Immediate Action Plan (Do This Now)

1. **Contain `GCL183` today:** Force an immediate password reset for `GCL183`, revoke all active Mail/session/OAuth tokens, enroll `GCL183` on a `Passkey` today, and inspect `GCL183`'s mailbox for suspicious inbox/forwarding rules or data sent after `2026-11-24 03:15:04`.
2. **Reset passwords & prioritize the other 39 targeted accounts:** Check password strength/reuse across the 40 targeted staff (and prioritize moving all 40 off `password`-only auth).
3. **Investigate `svc-backup` from `203.0.113.200`:** Confirm with IT whether `203.0.113.200` is a new legitimate backup host; if not, rotate `svc-backup` credentials immediately and audit `Admin Portal` actions on `2026-11-19 03:12`.
4. **Verify `emergency-admin` (`2026-11-12 22:05`):** Match against an incident ticket and rotate the break-glass credential into a sealed safe.
5. **Block `192.0.2.100–111` at perimeter/mail gateway** and enable Proposed Rule 5 (`5/60m` account or IP limit) before go-live.
