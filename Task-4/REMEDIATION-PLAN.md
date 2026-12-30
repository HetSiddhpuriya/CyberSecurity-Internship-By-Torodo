# Remediation plan — December 2026 cycle

Ghatpath Coach Lines Pvt Ltd (fictional) · Plan date 1 December 2026 · Prepared by: Het Siddhpuriya

## 1. What changed since last quarter

Across all six applications (`315` unique components, including `2` unversioned packages `booking-web:pol-cache` and `ops-dashboard:mor-uuid`), the December 2026 run identified **`105` total findings** (`103` actionable, `2` `NOT_AFFECTED` by valid VEX statements) across `176` non-withdrawn advisory groups (`189` loaded, `13` withdrawn skipped). Compared with last quarter's `20` tickets: **`88` new** actionable findings were opened (`NEW`), **`10` existing** open tickets carried forward (`EXISTING`, of which `7` are now overdue), **`1` fixed ticket reopened** (`REOPEN`: `VUL-1003` on `kiosk-firmware`/`fenlib-c`), **`3` active exceptions** continued (`EXCEPTION_ACTIVE`), **`1` exception expired** (`EXCEPTION_EXPIRED`: `VUL-1006` on `depot-sync`/`vash-crypt`, expired `2026-11-15`), **`2` findings** were suppressed as `NOT_AFFECTED`, and **`4` open tickets** are ready to close in `out/tickets_to_close.csv` (`VUL-1007` withdrawn, `VUL-1008` VEX not affected, `VUL-1009` and `VUL-1010` no longer present). Ticket `VUL-1020` (`fixed`, `libvashtls@1:2.4.1-3`) remains resolved.

## 2. Do this week (P1)

All `7` P1 findings involve actively exploited vulnerabilities (`advisories/exploited.csv` on or before `2026-12-01`) and require action by **`2026-12-08`** (or immediately for the `2` already overdue tickets):

| App | Component | Upgrade | Advisory | Why P1 | Owner | Due |
| --- | --- | --- | --- | --- | --- | --- |
| `booking-web` | `kav-parse` | `2.4.0-rc.2` → `2.4.0` | `OPA-2026-0102` | Active exploitation + `internet` + critical (`9.8`), `EXISTING` (`VUL-1001`) | Web team | `2026-11-09` (**OVERDUE**) |
| `booking-web` | `bha-crypt` | `0.3.6` → `1.0.0` | `OPA-2026-0546` | Active exploitation + `internet` (`high`, `7.8`), major upgrade | Web team | `2026-12-08` |
| `booking-web` | `pex-auth` | `4.1.0` → `4.1.2` | `OPA-2026-0116` (`SEC-2026-063`) | Active exploitation + `internet` (`high`, `8.8`); partner VEX invalid | Web team | `2026-12-08` |
| `payments-adapter` | `nargzip` | `2.4.2` → `2.5.0` | `OPA-2026-0574` | Active exploitation + `partner` + critical (`9.9`), `EXISTING` (`VUL-1013`) | Payments team | `2026-08-28` (**OVERDUE**) |
| `payments-adapter` | `fen-pay` | `2.3.0` → `2.3.5` | `OPA-2026-0208` | Active exploitation + `partner` + critical (`9.1`) | Payments team | `2026-12-08` |
| `payments-adapter` | `rav-mime` | `1.7.3` → `none` | `OPA-2026-0623` | Active exploitation + `partner` (`medium`, `6.5`); no safe release available | Payments team | `2026-12-08` |
| `kiosk-firmware` | `libpolsql` | `1.2.13-2+deb12u1` → `1.2.13-2+deb12u2` | `OPA-2026-0303` | Active exploitation + critical (`9.8`) | Depot systems team | `2026-12-08` |

## 3. Per owner team

### Web team

`booking-web` (`internet`, `mission-critical`) — `25` upgrades addressing `27` actionable findings (`3` P1, `17` P2, `7` P3):

| App | Component | Upgrade | Findings closed | Highest priority | Due date | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| `booking-web` | `bha-crypt` | `0.3.6` → `1.0.0` | 1 (`OPA-2026-0546`) | P1 | `2026-12-08` | yes |
| `booking-web` | `kav-parse` | `2.4.0-rc.2` → `2.4.0` | 1 (`OPA-2026-0102`) | P1 | `2026-11-09` (**OVERDUE**) | no |
| `booking-web` | `pex-auth` | `4.1.0` → `4.1.2` | 1 (`OPA-2026-0116`) | P1 | `2026-12-08` | no |
| `booking-web` | `gol-queue` | `2.4.0` → `2.4.1` | 1 (`OPA-2026-0498`) | P2 | `2026-09-01` (**OVERDUE**) | no |
| `booking-web` | `nar-auth` | `0.6.0` → `1.2.2` | 1 (`OPA-2026-0418`) | P2 | `2026-09-24` (**OVERDUE**) | yes |
| `booking-web` | `bha-hub` | `6.1.0` → `6.1.2` | 1 (`OPA-2026-0414`) | P2 | `2026-12-31` | no |
| `booking-web` | `bha-pdf` | `4.0.1` → `4.1.0` | 2 (`OPA-2026-0533`, `SEC-2026-116`) | P2 | `2026-12-31` | no |
| `booking-web` | `bha-time` | `0.6.3` → `0.7.0` | 2 (`OPA-2026-0433`, `OPA-2026-0458`) | P2 | `2026-12-31` | no |
| `booking-web` | `cor-md` | `3.1.0` → `3.2.0` | 1 (`OPA-2026-0472`) | P2 | `2026-12-31` | no |
| `booking-web` | `fen-xml` | `0.9.1` → `0.9.3` | 1 (`OPA-2026-0110`) | P2 | `2026-12-31` | no |
| `booking-web` | `ira-crypt` | `3.2.6` → `4.0.0` | 1 (`OPA-2026-0404`) | P2 | `2026-12-31` | yes |
| `booking-web` | `mun-form` | `4.1.0` → `4.1.1` | 1 (`OPA-2026-0460`) | P2 | `2026-12-31` | no |
| `booking-web` | `osh-cors` | `2.0.7` → `none` | 0 (`OPA-2026-0530`) | P2 | `2026-12-31` | - |
| `booking-web` | `pol-upload` | `2.2.0` → `2.5.0` | 1 (`OPA-2026-0107`) | P2 | Exception active (`2027-01-31`) | no |
| `booking-web` | `tal-fmt` | `3.1.0` → `none` | 0 (`OPA-2026-0455`) | P2 | `2026-12-31` | - |
| `booking-web` | `tup-jwt` | `1.8.2` → `1.8.3` | 1 (`OPA-2026-0105`) | P2 | `2026-12-31` | no |
| `booking-web` | `tup-jwt` | `2.2.0` → `2.2.1` | 1 (`OPA-2026-0105`) | P2 | `2026-12-31` | no |
| `booking-web` | `yam-form` | `2.0.0` → `2.1.1` | 1 (`OPA-2026-0448`) | P2 | `2026-12-31` | no |
| `booking-web` | `cor-tmpl` | `2.0.1` → `2.0.2` | 1 (`OPA-2026-0500`) | P3 | `2027-03-01` | no |
| `booking-web` | `dap-json` | `3.5.3` → `none` | 0 (`OPA-2026-0486`) | P3 | `2027-03-01` | - |
| `booking-web` | `jum-cors` | `1.2.1` → `1.2.3` | 1 (`OPA-2026-0519`) | P3 | `2027-03-01` | no |
| `booking-web` | `kel-log` | `3.3.0` → `3.3.2` | 1 (`OPA-2026-0113`) | P3 | `2027-03-01` | no |
| `booking-web` | `lum-sanitize` | `1.4.2` → `1.5.0` | 1 (`OPA-2026-0109`) | P3 | `2027-03-01` | no |
| `booking-web` | `mel-fmt` | `v1.9.4` → `1.10.0` | 1 (`OPA-2026-0103`) | P3 | `2027-03-01` | no |
| `booking-web` | `sab-socket` | `6.2.0` → `6.2.3` | 1 (`OPA-2026-0118`) | P3 | `2027-03-01` | no |

### Platform team

`booking-api` (`internet`, `mission-critical`) and `ops-dashboard` (`internal`, `low`) — `22` upgrades addressing `25` actionable findings (`0` P1, `9` P2, `11` P3, `5` P4):

| App | Component | Upgrade | Findings closed | Highest priority | Due date | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| `booking-api` | `kav-pdf` | `3.1rc1` → `3.1` | 1 (`OPA-2026-0203`) | P2 | `2026-11-11` (**OVERDUE**) | no |
| `booking-api` | `bha-http` | `3.3.2` → `3.4` | 1 (`OPA-2026-0600`) | P2 | `2026-12-31` | no |
| `booking-api` | `daplog` | `0.10` → `0.12.4` | 2 (`OPA-2026-0622`, `OPA-2026-0641`) | P2 | `2026-12-31` | no |
| `booking-api` | `dapparse` | `0.2.5` → `0.2.6` | 1 (`OPA-2026-0582`) | P2 | `2026-12-31` | no |
| `booking-api` | `dhohttp` | `1.5.1` → `1.5.4` | 1 (`OPA-2026-0609`) | P2 | `2026-12-31` | no |
| `booking-api` | `halparse` | `4.6.1` → `none` | 0 (`OPA-2026-0620`, `OPA-2026-0635`) | P2 | `2026-12-31` | - |
| `booking-api` | `nar-mail` | `1.6.1` → `1.6.2` | 1 (`OPA-2026-0598`) | P2 | `2026-12-31` | no |
| `booking-api` | `simdiff` | `0.13.3` → `0.14` | 1 (`OPA-2026-0571`) | P2 | `2026-12-31` | no |
| `booking-api` | `tal-sms` | `4.12.4` → `none` | 0 (`OPA-2026-0565`) | P2 | `2026-12-31` | - |
| `booking-api` | `dap-md` | `0.2.1` → `0.7.0` | 1 (`OPA-2026-0619`) | P3 | `2027-03-01` | no |
| `booking-api` | `dhoretry` | `0.12.post1` → `0.12.1` | 1 (`OPA-2026-0578`) | P3 | `2027-03-01` | no |
| `booking-api` | `firdiff` | `2.3.0` → `2.4.2` | 1 (`SEC-2026-122`) | P3 | `2027-03-01` | no |
| `ops-dashboard` | `bha-pdf` | `4.0.1` → `4.1.0` | 2 (`OPA-2026-0533`, `SEC-2026-116`) | P3 | `2027-03-01` | no |
| `ops-dashboard` | `bha-time` | `0.6.4` → `0.7.0` | 1 (`OPA-2026-0458`) | P3 | `2027-03-01` | no |
| `ops-dashboard` | `jum-gzip` | `2.6.1` → `2.7.2` | 1 (`OPA-2026-0408`) | P3 | `2027-03-01` | no |
| `ops-dashboard` | `quil-orm` | `0.8.0` → `0.8.2` | 1 (`OPA-2026-0117`) | P3 | `2027-03-01` | no |
| `ops-dashboard` | `zor-zip` | `1.0.4` → `1.0.5` | 1 (`OPA-2026-0119`) | P3 | `2027-03-01` | no |
| `ops-dashboard` | `gar-http` | `3.2.0` → `3.2.4` | 1 (`OPA-2026-0111`) | P4 | `2027-05-19` | no |
| `ops-dashboard` | `dap-json` | `3.5.4` → `none` | 0 (`OPA-2026-0486`) | P4 | `2027-05-30` | - |
| `ops-dashboard` | `dex-template` | `4.0.2` → `4.0.3` | 1 (`OPA-2026-0106`) | P4 | `2027-05-30` | no |
| `ops-dashboard` | `hob-mail` | `1.1.0` → `1.1.2` | 1 (`SEC-2026-051`) | P4 | `2027-05-30` | no |
| `ops-dashboard` | `tup-cache` | `2.1.0+build.77` → `2.1.1` | 1 (`OPA-2026-0104`) | P4 | `2027-05-30` | no |

### Payments team

`payments-adapter` (`partner`, `high`) — `13` upgrades addressing `14` actionable findings (`3` P1, `4` P2, `6` P3, `1` P4):

| App | Component | Upgrade | Findings closed | Highest priority | Due date | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| `payments-adapter` | `nargzip` | `2.4.2` → `2.5.0` | 1 (`OPA-2026-0574`) | P1 | `2026-08-28` (**OVERDUE**) | no |
| `payments-adapter` | `fen-pay` | `2.3.0` → `2.3.5` | 1 (`OPA-2026-0208`) | P1 | `2026-12-08` | no |
| `payments-adapter` | `rav-mime` | `1.7.3` → `none` | 0 (`OPA-2026-0623`) | P1 | `2026-12-08` | - |
| `payments-adapter` | `tal-retry` | `2.9` → `2.10.1` | 1 (`OPA-2026-0572`) | P2 | `2026-11-02` (**OVERDUE**) | no |
| `payments-adapter` | `dapparse` | `0.2.4` → `0.2.6` | 2 (`OPA-2026-0582`, `OPA-2026-0593`) | P2 | `2026-12-31` | no |
| `payments-adapter` | `mel-xml` | `0.12.0` → `0.12.3` | 1 (`OPA-2026-0204`) | P2 | `2026-12-31` | no |
| `payments-adapter` | `rin-socket-utils` | `1.4.post1` → `1.4.post2` | 1 (`OPA-2026-0201`) | P2 | `2026-12-31` | no |
| `payments-adapter` | `dap-md` | `0.6.0` → `0.7.0` | 1 (`OPA-2026-0594`) | P3 | `2026-11-18` (**OVERDUE**) | no |
| `payments-adapter` | `abo-md` | `3.2.5` → `3.2.6` | 1 (`OPA-2026-0573`) | P3 | `2027-01-19` | no |
| `payments-adapter` | `bha-http` | `3.3.2` → `3.4` | 1 (`OPA-2026-0600`) | P3 | `2027-03-01` | no |
| `payments-adapter` | `daplog` | `0.12.3` → `0.12.4` | 1 (`OPA-2026-0622`) | P3 | Exception active (`2027-02-28`) | no |
| `payments-adapter` | `halparse` | `4.9.1` → `none` | 0 (`OPA-2026-0620`) | P3 | `2027-03-01` | - |
| `payments-adapter` | `abo-mime` | `0.12.0` → `0.13.0` | 1 (`OPA-2026-0560`) | P4 | `2027-05-30` | no |

### Depot systems team

`kiosk-firmware` (`internal`, `high`) and `depot-sync` (`internal`, `medium`) — `33` upgrades addressing `37` actionable findings (`1` P1, `1` P2, `25` P3, `10` P4):

| App | Component | Upgrade | Findings closed | Highest priority | Due date | Major upgrade |
| --- | --- | --- | --- | --- | --- | --- |
| `kiosk-firmware` | `libpolsql` | `1.2.13-2+deb12u1` → `1.2.13-2+deb12u2` | 1 (`OPA-2026-0303`) | P1 | `2026-12-08` | no |
| `depot-sync` | `rav-mime` | `1.7.3` → `none` | 0 (`OPA-2026-0623`) | P2 | `2026-12-31` | - |
| `kiosk-firmware` | `jum-json` | `8.2.1-1` → `8.2.2-1` | 1 (`OPA-2026-0662`) | P3 | `2027-01-02` | no |
| `kiosk-firmware` | `bel-auth` | `8.22.1-4` → `8.22.3-1` | 1 (`OPA-2026-0777`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `bel-json` | `2.8.6-1` → `none` | 0 (`OPA-2026-0725`) | P3 | `2027-03-01` | - |
| `kiosk-firmware` | `fenlib-c` | `2.31-13+deb11u5` → `2.31-13+deb11u7` | 1 (`OPA-2026-0306`, `REOPEN`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `hal-event` | `7.17.12-2` → `none` | 0 (`OPA-2026-0753`, `OPA-2026-0763`) | P3 | `2027-03-01` | - |
| `kiosk-firmware` | `libbhamime` | `0.29.0-1` → `0.30.0-1` | 1 (`OPA-2026-0786`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `libchasocket` | `5.25.0-3+deb12u1` → `5.25.4-1` | 2 (`OPA-2026-0731`, `OPA-2026-0747`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `libhali18n` | `1.21.2-2` → `1.21.2-3` | 1 (`OPA-2026-0678`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `libmelz` | `2.6.0~rc1-1` → `2.6.0-1` | 1 (`OPA-2026-0302`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `mun-http` | `3.9.2-2` → `3.9.2-3+deb12u1` | 1 (`OPA-2026-0780`) | P3 | `2027-03-01` | no |
| `kiosk-firmware` | `pal-uuid` | `5.26.0-1` → `5.27.0-1` | 1 (`OPA-2026-0719`) | P3 | Exception active (`2027-01-28`) | no |
| `kiosk-firmware` | `zen-gzip` | `3.4.1-4+deb12u1` → `3.4.2-1` | 1 (`OPA-2026-0721`) | P3 | `2027-03-01` | no |
| `depot-sync` | `bha-http` | `3.1.1` → `3.4` | 1 (`OPA-2026-0600`) | P3 | `2027-03-01` | no |
| `depot-sync` | `cha-mail` | `7.23.1-3` → `7.23.2-1` | 1 (`OPA-2026-0735`) | P3 | `2027-03-01` | no |
| `depot-sync` | `dap-md` | `0.4.0.post1` → `0.7.0` | 2 (`OPA-2026-0594`, `OPA-2026-0619`) | P3 | `2027-03-01` | no |
| `depot-sync` | `eko-queue` | `6.17.0-1+deb12u1` → `6.18.0-1` | 1 (`OPA-2026-0770`) | P3 | `2027-03-01` | no |
| `depot-sync` | `firdiff` | `2.2.1` → `2.4.2` | 2 (`OPA-2026-0649`, `SEC-2026-122`) | P3 | `2027-03-01` | no |
| `depot-sync` | `kor-event` | `0.0.7-2` → `0.0.8-1` | 1 (`OPA-2026-0674`) | P3 | `2027-03-01` | no |
| `depot-sync` | `libbhamime` | `0.28.2-2` → `0.30.0-1` | 1 (`OPA-2026-0786`) | P3 | `2027-03-01` | no |
| `depot-sync` | `libhali18n` | `1.21.2-2` → `1.21.2-3` | 1 (`OPA-2026-0678`) | P3 | `2027-03-01` | no |
| `depot-sync` | `libsimevent` | `8.5.1-1` → `8.5.1-1+deb12u1` | 1 (`OPA-2026-0784`) | P3 | `2027-03-01` | no |
| `depot-sync` | `lumssh-client` | `1:8.4p1-5` → `1:8.4p1-6` | 1 (`OPA-2026-0304`) | P3 | `2027-03-01` | no |
| `depot-sync` | `tal-sms` | `4.13` → `none` | 0 (`OPA-2026-0565`) | P3 | `2027-03-01` | - |
| `depot-sync` | `vash-crypt` | `1.9.8` → `2.0.0` | 1 (`OPA-2026-0202`, `EXCEPTION_EXPIRED`) | P3 | `2027-03-01` | yes |
| `kiosk-firmware` | `dho-sms` | `0.7.1-2` → `0.7.4-1` | 1 (`OPA-2026-0773`) | P4 | `2027-05-30` | no |
| `kiosk-firmware` | `hal-mime` | `5.1.8-3` → `5.2.0-2` | 1 (`OPA-2026-0757`) | P4 | `2027-05-30` | no |
| `kiosk-firmware` | `ira-tmpl` | `4.10.12-2` → `4.10.13-1` | 1 (`OPA-2026-0727`) | P4 | `2027-05-30` | no |
| `kiosk-firmware` | `libnarsms` | `5.17.0-1` → `5.17.4-2` | 1 (`OPA-2026-0761`) | P4 | `2027-05-30` | no |
| `kiosk-firmware` | `libvelretry` | `1.23.0-1` → `1.23.0-2` | 1 (`OPA-2026-0700`) | P4 | `2027-05-30` | no |
| `depot-sync` | `libchasocket` | `5.25.3-1` → `5.25.4-1` | 1 (`OPA-2026-0731`) | P4 | `2027-05-30` | no |
| `depot-sync` | `libnarsms` | `5.17.4-1` → `5.17.4-2` | 1 (`OPA-2026-0761`) | P4 | `2027-05-30` | no |

## 4. Upgrades that need extra care

- **Major version upgrades (`4`):** `booking-web/bha-crypt` (`0.3.6` → `1.0.0`, **P1**, due `2026-12-08`), `booking-web/ira-crypt` (`3.2.6` → `4.0.0`, P2), `booking-web/nar-auth` (`0.6.0` → `1.2.2`, P2 overdue), and `depot-sync/vash-crypt` (`1.9.8` → `2.0.0`, P3 expired exception). Suggest staging compatibility tests and regression runs before production cutover.
- **No safe release available (`target_version = none`, `12` app-component rows across `8` packages):**
  - **Urgent P1:** `payments-adapter/rav-mime@1.7.3` (`OPA-2026-0623`, active exploitation) and `depot-sync/rav-mime@1.7.3` (P2). Suggest blocking untrusted MIME inputs at the partner gateway, stripping dangerous content types, or replacing `rav-mime` with an actively maintained library.
  - **Other `none` targets:** `booking-api/halparse` (`4.6.1`, P2), `payments-adapter/halparse` (`4.9.1`, P3), `booking-api/tal-sms` (`4.12.4`, P2), `depot-sync/tal-sms` (`4.13`, P3), `booking-web/osh-cors` (`2.0.7`, P2), `booking-web/tal-fmt` (`3.1.0`, P2), `booking-web/dap-json` (`3.5.3`, P3), `ops-dashboard/dap-json` (`3.5.4`, P4), `kiosk-firmware/bel-json` (`2.8.6-1`, P3), and `kiosk-firmware/hal-event` (`7.17.12-2`, P3). Suggest vendor patches, WAF/input validation rules, or migrating to maintained alternatives.
- **Pre-release components in production:** Three vulnerable pre-releases are deployed (`booking-web/kav-parse@2.4.0-rc.2` P1 overdue, `booking-api/kav-pdf@3.1rc1` P2 overdue, `kiosk-firmware/libmelz@2.6.0~rc1-1` P3), plus three currently non-vulnerable pre-releases (`booking-web/zor-route@3.0.0-beta.10`, `booking-api/rav-mime@1.4rc1`, `booking-api/kel-dataframe@4.0.dev3`). Suggest enforcing a release gate blocking `-rc`/`beta`/`dev`/`~` builds from production SBOMs.
- **Unversioned & regression items:** `booking-web:pol-cache` and `ops-dashboard:mor-uuid` lack versions in their SBOMs and could not be checked; ask the partner to pin exact versions. Also investigate why `kiosk-firmware/fenlib-c@2.31-13+deb11u5` (`VUL-1003`, marked fixed in image `2026.09`) reappeared (`REOPEN`).

## 5. Tickets to close

| Ticket | App | Component | Advisory | Reason | Plain-English explanation |
| --- | --- | --- | --- | --- | --- |
| `VUL-1007` | `booking-web` | `jin-queue` | `OPA-2026-0112` | `advisory_withdrawn` | Advisory `OPA-2026-0112` was withdrawn on `2026-10-02`. |
| `VUL-1008` | `booking-web` | `nim-img` | `OPA-2026-0114` | `vex_not_affected` | Partner VEX confirms TIFF code path is never executed (PNG/JPEG only). |
| `VUL-1009` | `booking-api` | `sab-json` | `OPA-2026-0209` | `no_longer_present` | Component is no longer vulnerable or no longer in `booking-api` SBOM. |
| `VUL-1010` | `ops-dashboard` | `pex-chart` | `OPA-2026-0120` | `no_longer_present` | `pex-chart` has been removed from `ops-dashboard`. |

*(Note: `VUL-1020` on `kiosk-firmware`/`libvashtls` has status `fixed` and `1:2.4.1-3` is above the affected range, so it requires no action.)*

## 6. Exceptions and VEX

- **Active exceptions (`3`):** `VUL-1005` (`booking-web`/`pol-upload`, until `2027-01-31`, CTO-approved upload proxy limit), `VUL-1018` (`kiosk-firmware`/`pal-uuid`, until `2027-01-28`), and `VUL-1019` (`payments-adapter`/`daplog`, until `2027-02-28`). Schedule pre-expiry reviews in January–February 2027.
- **Expired exception (`1`):** `VUL-1006` (`depot-sync`/`vash-crypt@1.9.8`, expired `2026-11-15`) — status switched to `EXCEPTION_EXPIRED`; proceed with the `2.0.0` major upgrade (`2027-03-01`).
- **VEX statements (`5` evaluated):**
  - `booking-web`/`nim-img@2.0.4` (`OPA-2026-0114`): **Valid** (`vulnerable_code_not_in_execute_path`) → suppressed, `VUL-1008` closed.
  - `ops-dashboard`/`orv-form@1.3.0` (`SEC-2026-060` alias of `OPA-2026-0115`): **Valid** (`inline_mitigations_already_exist`) → suppressed.
  - `booking-web`/`sab-socket@6.2.0` (`OPA-2026-0118`): `under_investigation` → remains actionable (`P3`). Ask the partner for a confirmed assessment by mid-December.
  - `ops-dashboard`/`quil-orm@0.7.5` (`OPA-2026-0117`): **Does not apply** — SBOM runs `0.8.0`, not `0.7.5`. Ask the partner to verify `0.8.0` or supply an updated statement.
  - `booking-web`/`pex-auth@4.1.0` (`OPA-2026-0116` / `SEC-2026-063`): **Invalid (`not_affected` with no justification)** → ignored and kept as **P1**. Require the partner to either patch to `4.1.2` immediately (since `SEC-2026-063` is actively exploited) or provide a valid OpenVEX justification with code-level proof.
