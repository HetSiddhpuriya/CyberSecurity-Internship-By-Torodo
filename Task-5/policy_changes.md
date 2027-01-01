# Sign-In Policy Analysis, Normal Department Baselines, and Proposed Changes

**Author:** Het Siddhpuriya · **Scope:** Ghatpath Coach Lines (fictional) · **Dataset:** `2026-11-02` to `2026-11-29` (`10,362` sign-ins across `208` accounts)

---

## 1. Decision Chart of the Draft Policy (`sign_in_policy.md`)

Rules run strictly **top-to-bottom (1 → 7)**; the first matching rule decides (`allow`, `ask`, or `block`), and both `success` and `failed` log rows are evaluated identically.

```mermaid
flowchart TD
    S["Sign-in event"] --> R1{"Rule 1: account == emergency-admin?"}
    R1 -- Yes --> A1["ALLOW + Raise Alert"]
    R1 -- No --> R2{"Rule 2: Service account (svc-backup/sms/scanner)?"}
    R2 -- Yes --> R2c{"Own fixed IP AND (modern protocol OR active exception for old)?"}
    R2c -- Yes --> A2["ALLOW"]
    R2c -- No --> B2["BLOCK"]
    R2 -- No --> R3{"Rule 3: protocol == old AND app == Mail?"}
    R3 -- Yes --> R3c{"Active written exception (day <= ends)?"}
    R3c -- No --> B3["BLOCK"]
    R3c -- Yes --> R4
    R3 -- No --> R4{"Rule 4: country != India?"}
    R4 -- Yes --> R4c{"Matched in travel.csv (account, day, country)?"}
    R4c -- No --> B4["BLOCK"]
    R4c -- Yes --> R5
    R4 -- No --> R5{"Rule 5: >= 10 prior fails in 10 min AND unmanaged?"}
    R5 -- Yes --> B5["BLOCK"]
    R5 -- No --> R3e{"Came via active Rule 3 exception?"}
    R3e -- Yes --> A3["ALLOW (legacy Mail cannot prompt)"]
    R3e -- No --> R6{"Rule 6: High app (Finance System, Admin Portal, VPN)?"}
    R6 -- Yes --> R6m{"method in (passkey, password+app)?"}
    R6m -- Yes --> R6d{"managed_device == yes?"}
    R6d -- Yes --> A6["ALLOW"]
    R6d -- No --> K6["ASK (2nd step)"]
    R6m -- No --> B6["BLOCK"]
    R6 -- No --> R7{"Rule 7: Normal app method?"}
    R7 -- "passkey / password+app" --> A7["ALLOW"]
    R7 -- "password+sms" --> R7d{"managed_device == yes?"}
    R7d -- Yes --> A7s["ALLOW"]
    R7d -- No --> K7s["ASK (2nd step)"]
    R7 -- "password only" --> K7p["ASK (2nd step)"]
```

### Ambiguities in `sign_in_policy.md` and How We Decided

| Ambiguity | What is unclear in the draft | Decision implemented & tested | Impact on 4-week kit |
| --- | --- | --- | --- |
| **Rule 3 `unless` behavior** | If a human user has `old` Mail protocol *with* an active written exception, does Rule 3 `allow` directly or fall through to Rules 4–7? (Rule 7 would emit `ask` on `password`, which an `old` Mail client cannot do.) | Skip Rule 3 block to pass geo/velocity checks (Rules 4–5), then `allow` before Rule 6/7 so an approved old-Mail exception is never broken by an impossible `ask`. | `0` rows differ in `sign_ins.csv` (`GCL088` exception ended `2026-10-31`). |
| **Rule 4 `unless` behavior** | Does approved foreign travel `allow` immediately or continue to Rules 5–7? | Continue to Rules 5–7 (travel exempts only the country block, not MFA/rate checks). | Blocks `GCL172` using `password`-only `VPN` from Nepal (`3` rows) and `GCL166` `password+sms` `VPN` from Singapore (`1` row). |
| **Rule 5 window & fail scope** | Whether "last 10 minutes" is inclusive (`<= 600s`) or strict (`< 600s`), and whether foreign failed attempts count toward the 10-fail threshold. | Use inclusive `<= 600s` (`0` rows differ vs `< 600s` in dataset) and count all prior `failed` attempts for the account, matching "the policy runs for successful and failed sign-ins in the same way." | Blocks `112` `India`-tagged rapid attempts on `GCL140` (vs `39` if foreign fails were excluded). |
| **Rule 2 exception matching** | Whether an `old` protocol exception on a service account still requires its fixed IP (`203.0.113.12`). | Require **both** fixed IP and (`modern` or `day <= ends` inclusive). | Allows `svc-scanner` `2026-11-02..20` (`19` rows), blocks `2026-11-21..29` (`9` rows). |
| **Rule 6 "anything weaker"** | Only `password+app` and `passkey` are named as allowed/asked. | Both `password` and `password+sms` are treated as weaker -> `block` on High apps. | Blocks `593` real staff High-app sign-ins (`41` staff). |

---

## 2. Normal Day by Department (Excluding the 961 Nov 24 Night Attack Rows)

Across the 28-day window (`2026-11-02` to `2026-11-29`), legitimate activity accounts for **`9,401` sign-ins** (`8,865` success, `536` failed):

| Department | Accounts | Normal Rows (28d) | Avg / Active Day | Work Days & Peak Hours (IST) | Apps Used | Current Auth Mix | Managed Devices |
| --- | ---: | ---: | ---: | --- | --- | --- | --- |
| **Call centre** | `64` | `3,050` | `108.9` (`28d`) | Mon–Sun; shifts `06:00`, `09–14:00`, `20:00` | `Mail` (`1,045`), `Roster` (`1,003`), `Booking Console` (`1,002`) | `password` (`1,641`), `password+sms` (`1,070`), `password+app` (`289`), `passkey` (`50`) | `60.7%` (`1,850 yes` / `1,200 no`) |
| **Depots** | `78` | `3,663` | `130.8` (`28d`) | Mon–Sun; shifts `06:00`, `09–14:00`, `20:00`; **`SHARED-6` = `1,292` rows** | `Mail` (`1,286`), `Bus Tracking` (`1,202`), `Roster` (`1,175`) | `password` (`1,738`), `password+sms` (`1,539`), `password+app` (`283`), `passkey` (`103`) | `46.2%` (`1,693 yes` / `1,970 no`) |
| **Finance** | `14` | `590` | `24.6` (`24d`) | Mon–Sat (`0` Sun); `09:00`, `10:00`, `13:00`, `18:00` | `Finance System` (`221`), `VPN` (`191`), `Mail` (`178`) | `password+app` (`424`), `password+sms` (`86`), `passkey` (`80`) | `100.0%` (`590 yes`) |
| **Head office** | `40` | `1,592` | `66.3` (`24d`) | Mon–Sat (`0` Sun); `09:00`, `10:00`, `13:00`, `18:00` | `Booking Console` (`537`), `VPN` (`534`), `Mail` (`521`) | `password` (`1,064`), `password+sms` (`458`), `passkey` (`41`), `password+app` (`29`) | `65.3%` (`1,040 yes` / `552 no`) |
| **IT** | `8` staff + `4` non-human | `506` | `18.1` (`28d`) | Staff Mon–Sat `09–18:00`; automated jobs Mon–Sun (`02:00`, `07/12/17:00`, `11:00`) | `Admin Portal` (`172`), `Mail` (`150`), `VPN` (`100`), `Booking Console` (`84`) | `password+app` (`271`), `password` (`142`), `passkey` (`48`), `password+sms` (`45`) | `94.1%` (`476 yes` / `30 no`) |

---

## 3. Special Accounts, Exceptions, and Decisions Needed

| Account | Kind | Observed 4-Week Behavior | Draft Policy Outcome | Human Decision Required |
| --- | --- | --- | --- | --- |
| `emergency-admin` | `emergency` | `1` login (`2026-11-12 22:05:00`, `Admin Portal`, `198.51.100.9`, `device=unknown`, `managed=no`, `password`) | `allow` (Rule 1 + alert) | IT/Security Lead must confirm whether `2026-11-12 22:05` was an authorized emergency ticket, and rotate the break-glass password into a sealed safe afterward. |
| `svc-backup` | `service` | `28` scheduled runs at `02:01` from `203.0.113.10` (`server`, `managed=yes`) + **`1` unexpected login from `203.0.113.200`** on `2026-11-19 03:12:00` (`device=unknown`, `managed=no`, `success`) | `28 allow`, **`1 block`** (Rule 2) | **Urgent IT check:** Confirm whether `203.0.113.200` is an unrecorded backup server or compromised credential. Rotate `svc-backup` secret if unauthorized. |
| `svc-sms` | `service` | `84` runs (`3×/day` `07:00`, `12:00`, `17:00`) from `203.0.113.11` (`Booking Console`, `modern`) | `84 allow` (Rule 2) | None now; schedule periodic credential rotation. |
| `svc-scanner` | `service` | `28` runs (`~11:xx` daily) from `203.0.113.12` (`copier`, `Mail`, **`protocol=old`**). Exception ended **`2026-11-20`**. | `19 allow` (`Nov 2–20`), **`9 block`** (`Nov 21–29`) | **IT Head decision:** Renew exception for 60 days locked to `203.0.113.12` + `Mail` while budgeting an SMTP relay or copier replacement. |
| `GCL088` | `person` (Depots) | `28` daily `Mail` logins (`08:xx`) via `old` protocol on `D-088` (exception ended **`2026-10-31`**) + `47` `modern` logins (`SHARED-6`/`D-088`). | **`28 block`** (Rule 3) on old Mail; `modern` rows work | **Depot Manager + IT:** Do **not** renew; `GCL088` already uses `modern` Mail on `SHARED-6`. Disable old phone Mail client before Wave 4. |
| `GCL166`, `GCL172` | `person` (Head office) | Approved travel (`Singapore` `Nov 23–27`, `Nepal` `Nov 16–20`), logged in `15` times (`192.0.2.44`). | Rule 4 passes; Rule 6 **blocks `4` `VPN` rows** (`password`/`password+sms`) | Require `GCL166` & `GCL172` to enroll `Passkey` before international travel so `VPN` works abroad. |

---

## 4. Draft Replay Results & Wrongly Blocked Work

Running `replay.py` on all `10,362` events produces:
- **Draft Decisions:** **`3,351 allow`**, **`5,617 ask`**, **`1,394 block`** (`13.45%`).
- **Protection against Nov 24 Attack (`961` rows):** **`763 blocked`** (`651` by Rule 4 + `112` by Rule 5), **`198 ask`** (Rule 7 — stops password-only attacker once MFA is enrolled, though fails to block `India`-tagged slow sprays upfront).
- **Legitimate Operational Work Blocked (`630` rows across `42` human staff + `1` copier = `wrongly_blocked.csv`):**
  1. **`505` rows (`38` Head office staff, `80.2%`):** `VPN` using `password` (`345` rows: `233` managed, `112` unmanaged) or `password+sms` (`160` rows: `81` managed, `79` unmanaged).
  2. **`59` rows (`2` Finance staff — `GCL151` `27`, `GCL153` `32`):** `Finance System` (`28`) and `VPN` (`31`) using `password+sms`.
  3. **`29` rows (`1` IT admin — `GCL200`):** `Admin Portal` (`17`) and `VPN` (`12`) using `password+sms`.
  4. **`28` rows (`1` Depot worker — `GCL088`):** `Mail` via `old` protocol after `2026-10-31` exception expiry.
  5. **`9` rows (`svc-scanner` Kolhapur copier):** `Mail` via `old` protocol after `2026-11-20` exception expiry.
  *(Note: `1` additional non-attack block is `svc-backup` from `203.0.113.200` — rightly blocked as a security anomaly.)*

---

## 5. Three Proposed Policy Changes & Replay Comparison

We tested **three targeted changes** (`mode="proposed"` in `policy.py`):

1. **Change 1 — Broaden Rule 5 to stop slow & multi-account password spraying (More Protection):**
   On unmanaged devices, block when **either** the account has **`>= 5` failed tries in `60` minutes** **or** the source IP has **`>= 5` failed tries across any account in `60` minutes** (replacing `>= 10` in `10` minutes).
   *Why 60 minutes (not 180 minutes)?* Testing showed a 180-minute window would wrongly lock out Depot worker `GCL140` when starting his morning shift at `06:37:02` (163 min after the 03:53 attack ended), whereas 60 minutes causes **`0` false lockouts** across all `9,401` real staff rows.
2. **Change 2 — Transitional Rule 6 handling for `VPN` only (Usability + Explicit Trade-off):**
   Keep `Finance System` and `Admin Portal` strictly phishing-resistant (`passkey`/`password+app` only; anything weaker still `block`s). For **`VPN`** only:
   - `password+sms` on a **managed corporate device** (`managed_device == 'yes'`) -> **`allow`** (accepting device trust + SMS during rollout)
   - `password+sms` on an unmanaged device -> **`ask`** (require step-up)
   - `password` on a **managed corporate device** -> **`ask`** (prompt for second step instead of silent block)
   - `password` on an unmanaged device -> still **`block`** (`112` rows).
3. **Change 3 — Renew Kolhapur copier (`svc-scanner`) exception with IP + App + Device lock (Operations + Explicit Trade-off):**
   Extend `svc-scanner`'s `old` Mail exception for 60 days **only** when `address == '203.0.113.12'`, `app == 'Mail'`, and `device == 'copier'`, while tracking hardware replacement / SMTP relay setup. Do **not** extend `GCL088`.

### Before vs After Replay Results (`10,362` Sign-Ins)

| Metric | Draft Policy | Proposed Policy (3 Changes) | Delta |
| --- | ---: | ---: | --- |
| **Overall `allow` / `ask` / `block`** | `3,351` / `5,617` / `1,394` | `3,484` / `5,744` / `1,134` | `+133` allow, `+127` ask, `-260` block |
| **Nov 24 Attack Blocked (`961` total)** | **`763` (`79.4%`)** (`651` R4 + `112` R5) | **`948` (`98.6%`)** (`651` R4 + `297` R5) | **`+185` attack tries blocked (`+19.3 pp`)** |
| **Nov 24 Attack Remaining as `ask`** | `198` (`20.6%`) | `13` (`1.4%`, initial probes only) | `-185` unblocked attack probes |
| **Staff / Ops Wrongly Blocked (Total)** | **`630`** (`621` human + `9` copier) | **`228`** (`140` + `88` pre-Wave-1 Finance/IT) -> **`0` post-Wave-1/pre-req** | **`-402` blocks immediately (`-63.8%`)** |
| — Head Office `VPN` Blocks | `505` | **`112`** (unmanaged `password`-only only) | **`-393` blocks (`-77.8%`)** |
| — Kolhapur Copier (`svc-scanner`) | `9` | **`0`** | **`-9` blocks (`-100%`)** |
| — Finance & IT High-App Blocks (`GCL151/153/200`) | `88` (`59` Fin + `29` IT) | `45` (`28` Fin Sys + `17` Admin Portal; `0` after Wave 1 key/passkey enrollment) | Pre-Wave-1 enrollment clears all `45` |
| — `GCL088` Old Mail Protocol | `28` | `28` (must migrate off legacy client) | Must fix before Wave 4 |
| **Real Staff Locked Out by Rule 5** | `0` | **`0`** | Safe (`0` collateral lockouts) |

### Which Changes Make the Company Less Safe, and Why We Accepted Them

- **Change 2 (`VPN` transitional SMS/prompt on managed laptops) makes `VPN` slightly less safe** than the draft because `password+sms` (`can_be_tricked_out_of_a_person = yes`) is vulnerable to voice/SMS phishing, and prompting `password` on managed `VPN` relies on MFA enforcement rather than outright blocking.
  - **Why we accepted it:** It aligns with the security lead's requirement (*"cannot be given away on the phone, **at least for Finance and IT**"*), keeps `Finance System` and `Admin Portal` strictly phishing-resistant, still blocks all `112` unmanaged `password`-only `VPN` attempts, and eliminates **`393` immediate Head Office lockouts (`77.8%` of VPN friction)** while staff migrate to passkeys/security keys in Wave 2.
- **Change 3 (`svc-scanner` legacy `old` Mail exception renewal) temporarily retains an unencrypted/non-MFA legacy mail protocol** (`9` copier scans).
  - **Why we accepted it:** The Kolhapur office copier cannot run modern MFA today; pinning the exception strictly to static IP `203.0.113.12` + `Mail` + `device=copier` with a 60-day replacement deadline prevents an office operational halt without exposing any user account (`GCL088` remains blocked).
