# Task 4: SBOM Vulnerability Triage Tool

**Author:** Het Siddhpuriya · **Plan Date:** Tuesday 1 December 2026

---

## Certificate Summary (Steps 1–8)

### 1. What an SBOM Is (`sboms/booking-web.cdx.json`)
A **Software Bill of Materials (SBOM)** is a complete list of every software package ("ingredient") included inside an application, along with its exact version. Inspecting `sboms/booking-web.cdx.json` shows **74 top-level components plus 14 nested components inside `@ghatpath/booking-ui-kit` (88 entries total; 87 unique after deduplicating `kel-log@3.3.0`)**, including both internal libraries (`@ghatpath/booking-ui-kit@1.4.0`, `@ghatpath/seat-map@0.8.2`), packages with two installed versions (`tup-jwt` at `1.8.2` and `2.2.0`), one leading-`v` version (`mel-fmt@v1.9.4`), and one unversioned entry (`pol-cache`).

### 2. Reading `booking-web` and `booking-api` (`vulntriage/sbom.py`, `triage.py`)
Using `vulntriage/sbom.py` (with recursive nested-component walking) and `vulntriage/purl.py`:
- **`booking-web` (`jsreg`):** `87` unique components (`86` versioned, `1` unversioned `pol-cache`).
- **`booking-api` (`pyreg`):** `46` unique components (`47` entries minus duplicate `abo-sms@3.4.1`), including mixed-case/punctuated names (`Rin_Socket.Utils`, `Abo_Md`) and pre-releases (`kav-pdf@3.1rc1`, `kel-dataframe@4.0.dev3`).

You can print all components and versions for both apps directly from the package:
```powershell
python -c "from pathlib import Path; from vulntriage.sbom import load_components; [print(app, c['name'], c['version']) for fn in ('booking-web.cdx.json','booking-api.cdx.json') for app, cs in [load_components(Path(r'..\torodo-cyber-security-task-4\sboms') / fn)] for c in cs]"
```

### 3. Loading Security Advisories (`advisories/opa-feed.json`)
`vulntriage.feeds.load_opa()` parses all **`181` advisories** in `advisories/opa-feed.json` (`12` withdrawn advisories are skipped by the pipeline). Together with `advisories/sec-bulletins.csv` (`17` rows, `1` withdrawn), they form **`189` alias groups** (`176` active, `13` withdrawn).

### 4. Version Comparison Function & Six Test Pairs (`vulntriage/versions.py`)
`semver_compare` (for `jsreg`), `pep440_compare` (for `pyreg`), and `deb_compare` (for `osdeb`) parse version numbers numerically so `1.10.0` is correctly treated as newer than `1.9.3`. Tested across all **`63` vectors** in `tests/data/version_vectors.csv` plus the six verification pairs in `tests/test_starter_bugs.py` (`test_step4_six_version_pairs`):

| Pair (`a` vs `b`) | Ecosystem | Expected | Result | Why |
| --- | --- | --- | --- | --- |
| `1.10.0` vs `1.9.3` | `jsreg` | `1` (`a > b`) | `1` (PASS) | `10 > 9` numerically |
| `v1.9.4` vs `1.9.4` | `jsreg` | `0` (`a == b`) | `0` (PASS) | Leading `v` ignored |
| `3.0.0-beta.10` vs `3.0.0-beta.9` | `jsreg` | `1` (`a > b`) | `1` (PASS) | Numeric pre-release identifier `10 > 9` |
| `2.4.0-rc.2` vs `2.4.0` | `jsreg` | `-1` (`a < b`) | `-1` (PASS) | Pre-release sorts below release |
| `2.0` vs `2.0.0` | `pyreg` | `0` (`a == b`) | `0` (PASS) | Trailing zeros ignored |
| `1:2.4.1-3` vs `2.6.0-1` | `osdeb` | `1` (`a > b`) | `1` (PASS) | Higher Debian epoch `1 > 0` wins |

### 5. Security Holes Found in `booking-web` and `booking-api`
Matching both SBOMs against the active advisories produces **`41` actionable findings** across **`37` upgradable component versions** (`27` actionable findings in `booking-web` after excluding `nim-img@2.0.4` via valid VEX, plus `14` actionable findings in `booking-api`). Sample high-risk matches:
- `booking-web` | `kav-parse` (`2.4.0-rc.2`) | `OPA-2026-0102` (CVSS `9.8`, actively exploited) | Repaired version: **`2.4.0`**
- `booking-web` | `bha-crypt` (`0.3.6`) | `OPA-2026-0546` (CVSS `7.8`, actively exploited) | Repaired version: **`1.0.0`**
- `booking-web` | `pex-auth` (`4.1.0`) | `OPA-2026-0116` / `SEC-2026-063` (CVSS `8.8`, actively exploited) | Repaired version: **`4.1.2`**
- `booking-api` | `kav-pdf` (`3.1rc1`) | `OPA-2026-0203` (CVSS `7.8`, PoC, overdue) | Repaired version: **`3.1`**
- `booking-api` | `simdiff` (`0.13.3`) | `OPA-2026-0571` (CVSS `9.9`) | Repaired version: **`0.14`**

*(Full list of all 105 findings across all 6 apps is written in `out/findings.csv`.)*

### 6. Ordering Rules (`advisories/exploited.csv` & `assets.csv`)
Findings are ordered first by **active exploitation** (`advisories/exploited.csv` with `date_added <= 2026-12-01`), then by **network exposure** (`internet` → `partner` → `internal` in `assets.csv`), severity band, and application criticality (`mission-critical` bump). This yields **`7` P1 findings** (all actively exploited: `3` on internet-facing `booking-web`, `3` on partner-facing `payments-adapter`, `1` on internal `kiosk-firmware`), followed by **`30` P2**, **`49` P3**, and **`17` P4** findings.

### 7. First Five Upgrades to Perform (`out/upgrade_plan.csv`)

| Priority | Application | Component (What to Update) | Target Version | Owner Team | Due Date |
| --- | --- | --- | --- | --- | --- |
| 1 (P1) | `booking-web` | `kav-parse` (`2.4.0-rc.2`) | `2.4.0` | Web team | `2026-11-09` (**Overdue**) |
| 2 (P1) | `booking-web` | `bha-crypt` (`0.3.6`) | `1.0.0` (Major) | Web team | `2026-12-08` |
| 3 (P1) | `booking-web` | `pex-auth` (`4.1.0`) | `4.1.2` | Web team | `2026-12-08` |
| 4 (P1) | `payments-adapter` | `nargzip` (`2.4.2`) | `2.5.0` | Payments team | `2026-08-28` (**Overdue**) |
| 5 (P1) | `payments-adapter` | `fen-pay` (`2.3.0`) | `2.3.5` | Payments team | `2026-12-08` |

*(Two additional P1 items are also due `2026-12-08`: `payments-adapter`/`rav-mime@1.7.3` with no vendor fix yet, and `kiosk-firmware`/`libpolsql@1.2.13-2+deb12u1` → `1.2.13-2+deb12u2`.)*

### 8. Plain-English Manager Summary (`EXEC-SUMMARY.md`)
Our six coach booking and operations programs rely on `315` third-party building blocks. Checking December's ingredient lists against known safety warnings found `103` issues needing repair, including **`7` urgent dangers that criminals are already abusing online today**. Three sit on our public ticket booking website, three sit on our payment partner link, and one sits on station ticket kiosks—and two of them are already weeks past their repair deadline. One component (`rav-mime`) has no repaired release yet, and our development partner left two components unlabelled and rejected one urgent fix without proof. I am asking for approval to schedule emergency updates this week, add temporary protective rules where no update exists yet, and instruct our partner to fix their missing version labels and stop shipping test builds to live systems. *(See [EXEC-SUMMARY.md](EXEC-SUMMARY.md) for the standalone one-page brief.)*

---

## Full Project Deliverables

| File | Description |
| --- | --- |
| `vulntriage/` | Fixed & completed Python package (`versions.py`, `purl.py`, `sbom.py`, `cvss.py`, `feeds.py`, `pipeline.py`). |
| `triage.py` | CLI entry point (`python triage.py --kit ... --out out`). |
| `tests/` | All `16` starter tests (untouched) plus `27` new tests (`43` total) covering all 4 starter bugs and every policy table. |
| `.github/workflows/ci.yml` | GitHub Actions workflow running tests, pipeline, `check_outputs.py`, and output freshness diff check. |
| `out/` | Generated `findings.csv` (`105` rows), `upgrade_plan.csv` (`93` rows), `tickets_to_close.csv` (`4` rows), and `summary.json`. |
| `REMEDIATION-PLAN.md` | Full remediation plan with P1 actions, per-team grouped upgrades, major/no-fix risks, and VEX/exceptions. |
| `EXEC-SUMMARY.md` | One-page executive summary (`<300` words, plain language, no CVSS vectors or purls). |
| `DESIGN.md` | Run commands, the 4 starter bugs + tests, policy interpretations, and tool limits. |

---

## How to Run

### Option A — From `Submit-Task-4` (referencing `..\torodo-cyber-security-task-4`)
```powershell
cd "d:\Torodo Internship\Submit-Task-4"
python -m unittest discover -s tests -v
python triage.py --kit "..\torodo-cyber-security-task-4" --out out
python "..\torodo-cyber-security-task-4\tools\check_outputs.py" --out out --kit "..\torodo-cyber-security-task-4"
```

### Option B — Inside a standalone repository root (`ghatpath-vuln-triage` with kit data + `Submit-Task-4` files)
```bash
python -m unittest discover -s tests -v
python triage.py --kit . --out out
python tools/check_outputs.py --out out --kit .
```

**GitHub Actions CI:** The workflow file is included at `.github/workflows/ci.yml`. When copied alongside the kit data (`VULN-POLICY.md`, `VERSION-RULES.md`, `assets.csv`, `sboms/`, `advisories/`, `vex/`, `tickets/`, `registry/`, `tools/`) at a repository root, CI runs all `43` unit tests, regenerates `out/`, runs `check_outputs.py`, and verifies `git diff --exit-code -- out/`. Repository folder: `https://github.com/HetSiddhpuriya/CyberSecurity-Internship-By-Torodo/tree/main/Task-4`.

---

## Self-Check Verification

1. **`3.0.0-beta.10` vs `3.0.0-beta.9`, and `1:2.4.1-3` vs `2.6.0-1`:** `3.0.0-beta.10` is **higher** (`semver_compare` returns `1`), and `1:2.4.1-3` is **higher** (`deb_compare` returns `1`, because epoch `1 > 0`).
2. **Unique components across the 6 SBOMs:** **`315`** (`318` walked including `17` nested components, minus `3` exact duplicates: `booking-api/abo-sms@3.4.1`, `booking-web/kel-log@3.3.0`, and `kiosk-firmware/libdapevent@9.11.1-2+deb12u1`).
3. **VEX statements (`5` total):**
   - `booking-web` / `OPA-2026-0114` (`nim-img@2.0.4`): **Applies & Valid** (`not_affected`, `vulnerable_code_not_in_execute_path`) → finding marked `NOT_AFFECTED`, closes `VUL-1008`.
   - `booking-web` / `OPA-2026-0116` (`pex-auth@4.1.0`): **Applies & Invalid** (`not_affected` missing justification) → ignored (`invalid`), counted in `invalid_vex_statements: 1`, stays `P1`.
   - `booking-web` / `OPA-2026-0118` (`sab-socket@6.2.0`): **Applies (`under_investigation`)** → stays actionable `P3`.
   - `ops-dashboard` / `SEC-2026-060` (`orv-form@1.3.0`): **Applies via alias `OPA-2026-0115` & Valid** (`not_affected`, `inline_mitigations_already_exist`) → finding marked `NOT_AFFECTED`.
   - `ops-dashboard` / `OPA-2026-0117` (`quil-orm@0.7.5`): **Does not apply** — SBOM contains `quil-orm@0.8.0`, so `0.8.0` stays actionable `P3`.
4. **CVSS 3.1 base score of `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H`:**
   - `ISS = 1 - (1 - 0.56)^3 = 0.914816`
   - `Impact = 7.52 * (0.914816 - 0.029) - 3.25 * (0.914816 - 0.02)^15 = 6.044225...`
   - `Exploitability = 8.22 * 0.85 * 0.44 * 0.85 * 0.85 = 2.220233...`
   - `Base = Roundup(min(1.08 * (Impact + Exploitability), 10)) = Roundup(8.930410) = 9.0` (`critical`).
   - Standard rounding would round `8.9304` down to `8.9` (`high`); CVSS uses `Roundup` (ceiling to one decimal with `1e-5` float tolerance) so scores are never rounded down below their severity threshold. Our `cvss.base_score` returns **`9.0`**.
5. **`first_detected` for `open` tickets & effect on `overdue`:** Uses the ticket's original `opened_on` date (the SLA clock does not restart). For example, `VUL-1001` (`kav-parse`, P1 7-day SLA, opened `2026-11-02`) gets `due_date = 2026-11-09`, which is before `2026-12-01` (`overdue = yes`).
6. **Reproducibility check:** Deleting `out/`, rerunning `triage.py`, and comparing outputs produces zero differences (deterministic sorting across all CSVs and JSON).

---

## Output of `python -m unittest discover -s tests -v`

```text
test_bands (test_cvss.Cvss.test_bands) ... ok
test_critical_network_rce (test_cvss.Cvss.test_critical_network_rce) ... ok
test_no_impact_is_zero (test_cvss.Cvss.test_no_impact_is_zero) ... ok
test_roundup (test_cvss.Cvss.test_roundup) ... ok
test_scope_changed_maximum (test_cvss.Cvss.test_scope_changed_maximum) ... ok
test_opa_loads (test_feeds.Feeds.test_opa_loads) ... ok
test_alias_groups_chains_and_missing_records (test_feeds_full.FeedsFull.test_alias_groups_chains_and_missing_records) ... ok
test_kit_alias_groups_counts (test_feeds_full.FeedsFull.test_kit_alias_groups_counts) ... ok
test_sec_loads_and_merges_withdrawn (test_feeds_full.FeedsFull.test_sec_loads_and_merges_withdrawn) ... ok
test_sec_merges_multiple_rows_same_bulletin (test_feeds_full.FeedsFull.test_sec_merges_multiple_rows_same_bulletin) ... ok
test_major_part_all_ecosystems (test_feeds_full.VersionExtras.test_major_part_all_ecosystems) ... ok
test_prerelease_all_ecosystems (test_feeds_full.VersionExtras.test_prerelease_all_ecosystems) ... ok
test_full_kit_run_counts_and_traps (test_pipeline.EndToEndKitTests.test_full_kit_run_counts_and_traps) ... ok
test_exploitation_alias_and_date_cutoff (test_pipeline.ExploitationTests.test_exploitation_alias_and_date_cutoff) ... ok
test_all_eight_rules_and_mission_critical_bump (test_pipeline.PriorityTableTests.test_all_eight_rules_and_mission_critical_bump) ... ok
test_introduced_zero_and_fixed (test_pipeline.RangesMatching.test_introduced_zero_and_fixed) ... ok
test_last_affected_inclusive (test_pipeline.RangesMatching.test_last_affected_inclusive) ... ok
test_pyreg_normalised_name_match (test_pipeline.RangesMatching.test_pyreg_normalised_name_match) ... ok
test_unbounded_range_and_exact_versions (test_pipeline.RangesMatching.test_unbounded_range_and_exact_versions) ... ok
test_ticket_actions (test_pipeline.TicketRulesTests.test_ticket_actions) ... ok
test_returns_none_when_no_safe_release (test_pipeline.UpgradeTargetTests.test_returns_none_when_no_safe_release) ... ok
test_skips_prereleases_and_other_advisories (test_pipeline.UpgradeTargetTests.test_skips_prereleases_and_other_advisories) ... ok
test_different_version_does_not_apply (test_pipeline.VexTests.test_different_version_does_not_apply) ... ok
test_invalid_justification_value_is_invalid (test_pipeline.VexTests.test_invalid_justification_value_is_invalid) ... ok
test_invalid_not_affected_without_justification (test_pipeline.VexTests.test_invalid_not_affected_without_justification) ... ok
test_under_investigation_remains_actionable (test_pipeline.VexTests.test_under_investigation_remains_actionable) ... ok
test_valid_not_affected_via_alias (test_pipeline.VexTests.test_valid_not_affected_via_alias) ... ok
test_no_version (test_purl.Purl.test_no_version) ... ok
test_osdeb_epoch_and_qualifiers (test_purl.Purl.test_osdeb_epoch_and_qualifiers) ... ok
test_scoped_jsreg_name (test_purl.Purl.test_scoped_jsreg_name) ... ok
test_simple (test_purl.Purl.test_simple) ... ok
test_app_name_and_components (test_sbom.Sbom.test_app_name_and_components) ... ok
test_versions_are_strings_or_none (test_sbom.Sbom.test_versions_are_strings_or_none) ... ok
test_bug1_semver_numeric_prerelease_identifiers (test_starter_bugs.StarterBugs.test_bug1_semver_numeric_prerelease_identifiers) ... ok
test_bug2_purl_drops_qualifiers_and_unquotes_version (test_starter_bugs.StarterBugs.test_bug2_purl_drops_qualifiers_and_unquotes_version) ... ok
test_bug3_cvss_uses_roundup_not_bankers_rounding (test_starter_bugs.StarterBugs.test_bug3_cvss_uses_roundup_not_bankers_rounding) ... ok
test_bug4_sbom_loads_nested_components (test_starter_bugs.StarterBugs.test_bug4_sbom_loads_nested_components) ... ok
test_pyreg_name_normalisation_and_prerelease_helpers (test_starter_bugs.StarterBugs.test_pyreg_name_normalisation_and_prerelease_helpers) ... ok
test_step4_six_version_pairs (test_starter_bugs.StarterBugs.test_step4_six_version_pairs) ... ok
test_jsreg_prerelease (test_versions.Prerelease.test_jsreg_prerelease) ... ok
test_jsreg (test_versions.VersionVectors.test_jsreg) ... ok
test_osdeb (test_versions.VersionVectors.test_osdeb) ... ok
test_pyreg (test_versions.VersionVectors.test_pyreg) ... ok

----------------------------------------------------------------------
Ran 43 tests in 0.176s

OK
```

---

## Output of `tools/check_outputs.py`

```text
[PASS] 1. out/ has findings.csv, tickets_to_close.csv, upgrade_plan.csv, summary.json
[PASS] 2. findings.csv has exactly the policy header
[PASS] 3. findings.csv uses only allowed values
[PASS] 4. app, exposure and criticality agree with assets.csv
[PASS] 5. advisory_id and aliases are known IDs, aliases sorted, primary ID is OPA when the group has one
[PASS] 6. cvss_score has one decimal and matches severity_band (empty score -> high)
[PASS] 7. NOT_AFFECTED rows (and only they) have priority '-', no dates and vex_status not_affected
[PASS] 8. ticket_action, ticket_id, first_detected, due_date (SLA) and overdue agree with each other and the tickets file
[PASS] 9. every installed_version appears in that app's SBOM
[PASS] 10. findings.csv has no duplicate app+component+version+advisory rows
[PASS] 11. findings.csv is sorted by app, component, installed_version, advisory_id
[PASS] 12. upgrade_plan.csv has exactly the policy header
[PASS] 13. upgrade_plan.csv: one row per actionable component, targets exist in the registry, counts agree
[PASS] 14. tickets_to_close.csv: header, known open/risk_accepted tickets, allowed reasons, none still actionable
[PASS] 15. summary.json is valid JSON with exactly the policy keys
[PASS] 16. summary.json counts agree with findings.csv and tickets_to_close.csv
[PASS] 17. components_total, advisories_loaded, withdrawn_skipped and unversioned_components are well-formed

17 PASS, 0 FAIL
```
