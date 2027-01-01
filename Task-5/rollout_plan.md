# Four-Week Multi-Factor Sign-In Rollout Plan

**Author:** Het Siddhpuriya · **Scope:** `204` human staff + `4` infrastructure accounts (`208` total)

---

## 1. Guiding Principles

- **Zero first-morning lockouts (Monday 06:00 IST):** Call centre and Depot morning shifts begin at **06:00 IST** (7 days/week), three hours before Head Office/IT (`09:00` Mon–Sat). Every wave pre-enrolls its staff and resolves exceptions **before** switching enforcement ON.
- **No permanent exceptions:** Temporary exceptions carry a hard end date (max 60 days) and compensating controls (IP pinning).
- **Start small, protect highest risk first:** Wave 1 secures IT & Finance (`Admin Portal`, `Finance System`) with phishing-resistant MFA before expanding outward.

---

## 2. Pre-Launch Week (Week 0 — Before Wave 1)

1. **Incident cleanup:** Reset `GCL183` password/tokens, confirm `svc-backup` (`203.0.113.200`) and `emergency-admin` (`2026-11-12`), and block `192.0.2.100–111`.
2. **Hardware & code distribution (`15,330 INR` total):**
   - Procure and hand out **`8` USB Security Keys** (`15,200 INR`): `GCL153` (Finance), `GCL200` (IT), and `6` Head Office no-smartphone VPN users (`GCL158/160/178/180/182/186`).
   - Print sealed **`26` one-time recovery/login code sheets** (`130 INR`): `2` Call centre + `24` Depots (handed out via Depot/Shift Managers with signature log).
3. **Legacy protocol cleanup:** Migrate `GCL088` off the old phone Mail app (`old` protocol) onto modern webmail (`SHARED-6` / browser), and issue a 60-day IP-pinned renewal for Kolhapur copier `svc-scanner` (`203.0.113.12`) while scheduling SMTP relay replacement.
4. **Deploy Proposed Policy (`Changes 1–3`) in Report-Only mode:** Confirm `0` unexpected blocks on `svc-backup`, `svc-sms`, `svc-scanner`, and `GCL140`'s `06:37` shift.

---

## 3. Staged Four-Week Rollout Schedule

| Wave | Scope & Headcount | Daily Sign-Ins & Hours | Second Step Used | Entry Gate (Must Pass Before Go-Live) |
| --- | --- | --- | --- | --- |
| **Wave 1 (Week 1)** | **IT (`8` staff + `4` non-human)** & **Finance (`14` staff)** = `22` people | `~42.7/day`; Mon–Sat `09:00–18:00` (plus automated 24/7 service jobs) | `20` `Passkey on own phone`; `2` `Security key` (`GCL153`, `GCL200`); Rule 2 IP pinning for `svc-*`; Rule 1 alert test | `GCL151` switched from SMS to Passkey; `GCL153` & `GCL200` USB keys tested; `svc-backup` `.200` resolved; `svc-scanner` exception active. |
| **Wave 2 (Week 2)** | **Head office (`40` staff)** | `~66.3/day`; Mon–Sat `09:00–18:00` | `34` `Passkey on own phone`; `6` `Security key` (`GCL158/160/178/180/182/186`) | Wave 1 stable for 5 days (`0` P1 lockouts); `>= 90%` of Head Office enrolled; transitional managed-VPN rule (`Change 2`) active; travelers (`GCL166`, `GCL172`) enrolled. |
| **Wave 3 (Week 3)** | **Call centre (`64` staff)** | `~108.9/day`; Mon–Sun **`06:00`, `09–14:00`, `20:00`** shifts | `62` `Passkey on own phone`; `2` `Printed one-time codes` (`GCL031`, `GCL047`) | Wave 2 stable; `>= 95%` Call Centre pre-enrolled during daytime overlap; **on-call IT desk staffed `05:30–09:00` and `19:30–22:30` Mon–Wed.** |
| **Wave 4 (Week 4)** | **Depots (`78` staff; `39` on `SHARED-6`, `24` no-smartphone)** | `~130.8/day`; Mon–Sun **`06:00`, `09–14:00`, `20:00`** shifts | `27` `Passkey` (own PC); `27` `Code app` (`SHARED-6`); `24` `Printed one-time codes` | Wave 3 stable; `GCL088` verified off `old` Mail; Depot Supervisors briefed & holding printed code backup envelopes; **on-call IT staffed `05:30–09:00` & `19:30–22:30` Mon–Wed.** |

*(Post-Week 4 / Month 2: Tighten `VPN` on Head Office managed laptops from `password -> ask` / `SMS -> allow` to strict `passkey`/`password+app` once 100% of Head Office has used Passkey/Security Key cleanly for 2 weeks; complete Kolhapur copier replacement before Day 60.)*

---

## 4. Night Shift & Early-Morning Coverage (`06:00` & `20:00`)

- **Why normal IT hours fail:** Call centre and Depots log `~1,115` morning (`06:00`) and `~1,124` night (`20:00`) sign-ins over 4 weeks (`~40` early + `~40` night sign-ins **every single day**, including Sundays), whereas IT normally logs in at `09:00` Mon–Sat.
- **Required staffing:**
  - Two IT engineers rotate onto early/late cutover support (`05:30–09:00` and `19:30–22:30` IST) on **Monday–Wednesday** of Weeks 3 and 4.
  - Each Depot Shift Supervisor receives the **Help Desk escalation hotline** and sealed backup printed codes for their shift so a driver or clerk is never stranded waiting for HQ to open at `09:00`.

---

## 5. Estimated Help Desk Ticket Load

Based on `204` staff enrolling across 4 weeks (~12% onboarding questions + ~3% lockouts/lost-device tickets per wave):
- **Week 1 (`22` IT/Finance):** `2–4` tickets total (mostly handled internally by IT).
- **Week 2 (`40` Head office):** `5–7` tickets (`~2–3` on Monday `09:00–11:00` peak: VPN passkey pairing & unmanaged-laptop prompts).
- **Week 3 (`64` Call centre):** `8–11` tickets (`~3–4` on Monday `06:00–09:00` & `20:00` shift starts).
- **Week 4 (`78` Depots):** `10–14` tickets (`~4–5` on Monday `06:00` peak across `SHARED-6` counter terminals and printed code walkthroughs).
- **Steady state after Week 4:** `1–3` lost-phone / new-phone resets per week across `204` staff (~`1` engineer-hour/week).

---

## 6. Stop Rules & Rollback Path ("The Way Back")

### Stop Rules (Pause or Roll Back Immediately If Any Trigger Fires)
1. **`>= 3` legitimate staff in the active wave cannot sign in at shift start** (`06:00`, `09:00`, or `20:00`) for `> 15 minutes` due to policy/MFA error.
2. **Unexpected block rate exceeds `5%`** of normal sign-ins in any department over a `2-hour` window.
3. **Any outage on `Finance System`, `Booking Console`, `Bus Tracking`, or a service account (`svc-*`)**.
4. **Help desk wait queue exceeds `15 minutes`** during a shift change.

### How to Roll Back Safely (`< 5 Minutes`)
1. **Scoped wave revert (not global disable):** Switch only the failing **wave group** (e.g., `Depots-MFA-Enforce`) back to `Report-Only` in the identity policy console so staff immediately revert to password sign-in without blocking work.
2. **Keep core defenses ON during rollback:** **Never** disable Rule 2 (`svc-*` IP lock), Rule 4 (`country != India` without travel), or Rule 5 (`5/60m` brute-force/spray block) — those stop external attacks with zero impact on normal staff.
3. **Keep Finance & IT enforcement ON** once Wave 1 is verified; earlier waves are never downgraded because a later wave hit a snag.
4. **Root-cause review:** Diagnose within 24 hours, update the guide or fix device configuration, and reschedule the wave only after passing the Entry Gate again.
