# Design notes

## How to run

Requires **Python 3.10+** (standard library only, offline execution).

From `Submit-Task-4/` alongside `torodo-cyber-security-task-4/`:

```powershell
python -m unittest discover -s tests -v
python triage.py --kit ..\torodo-cyber-security-task-4 --out out
python ..\torodo-cyber-security-task-4\tools\check_outputs.py --out out --kit ..\torodo-cyber-security-task-4
```

Inside a combined repository root (matching `.github/workflows/ci.yml`):

```bash
python -m unittest discover -s tests -v
python triage.py --kit . --out out
python tools/check_outputs.py --out out --kit .
```

## Starter bugs I found and fixed

| # | File / function | What was wrong | Effect on the results | Test that catches it |
| --- | --- | --- | --- | --- |
| 1 | `vulntriage/versions.py` / `semver_compare` | Numeric pre-release identifiers were compared as strings (`x < y`), so `"10" < "9"` and `"2" > "11"`. | Wrong `jsreg` pre-release ordering (`3.0.0-beta.10` treated as older than `3.0.0-beta.9`), causing false range matches or missed upgrades. | `test_jsreg` and `test_bug1_semver_numeric_prerelease_identifiers` |
| 2 | `vulntriage/purl.py` / `parse_purl` | Did not drop `?qualifiers` before splitting `@version` and did not percent-decode (`unquote`) the version string. | `osdeb` versions kept `%3A` and `?arch=amd64&distro=bookworm`, breaking epoch parsing and SBOM matching on `kiosk-firmware` and `depot-sync`. | `test_osdeb_epoch_and_qualifiers` and `test_bug2_purl_drops_qualifiers_and_unquotes_version` |
| 3 | `vulntriage/cvss.py` / `base_score` | Used Python's `round(..., 1)` instead of CVSS v3.1 `Roundup` (ceiling to 1 decimal place with `1e-5` float-error correction). | Scores like `8.708...` became `8.7` instead of `8.8`, and `8.930...` became `8.9` (`high`) instead of `9.0` (`critical`), downgrading severity bands and priorities. | `test_roundup` and `test_bug3_cvss_uses_roundup_not_bankers_rounding` |
| 4 | `vulntriage/sbom.py` / `load_components` | Only read top-level `doc["components"]` and ignored nested `components` inside parent components (not caught by any starter test). | Missed 17 nested components (`14` in `booking-web`, `3` in `ops-dashboard`), dropping real findings on `bha-pdf`, `fen-xml`, `kel-log`, and `tup-jwt@2.2.0` (`301` raw instead of `318` walked / `315` unique). | `test_bug4_sbom_loads_nested_components` and `test_full_kit_run_counts_and_traps` |

Additionally, completed the `TODO` implementations: `pep440_compare`, `deb_compare`, `is_prerelease`, and `pyreg` `normalise_name` in `vulntriage/versions.py`; `load_sec` and `alias_groups` in `vulntriage/feeds.py`; and all pipeline stages in `vulntriage/pipeline.py` (including SBOM component deduplication per `(app, ecosystem, normalised_name, compared_version)` so duplicates like `abo-sms@3.4.1`, `kel-log@3.3.0`, and `libdapevent` count once, bringing `318` walked entries to `315` unique components).

## Decisions where the policy was unclear

- **Lower bound `introduced: "0"`:** Treated `"0"` explicitly as "from the very first version" rather than running `compare(eco, version, "0")`, because in `jsreg` a pre-release `0.0.0-alpha` would otherwise compare differently or fail integer parsing if compared directly against `"0"`.
- **Duplicate `ticket_id` on `NOT_AFFECTED` rows:** When an open ticket (`VUL-1008` on `booking-web`/`nim-img`) is suppressed by a valid VEX statement, `findings.csv` preserves `VUL-1008` in `ticket_id` alongside `priority="-"` and `ticket_action="NOT_AFFECTED"`, while `tickets_to_close.csv` lists `VUL-1008` with reason `vex_not_affected`.
- **Active exceptions in `upgrade_plan.csv`:** Following section 10 ("anything except `NOT_AFFECTED`") and `tools/check_outputs.py`, components with `EXCEPTION_ACTIVE` (`pol-upload`, `pal-uuid`, `daplog`) are treated as actionable and appear in `upgrade_plan.csv` so teams know the target version once the exception ends.
- **`tickets_last_quarter.csv` name normalisation:** Because the tickets CSV has no `ecosystem` column, ticket `component` names are normalised using the candidate finding's ecosystem (`normalise_name(eco, t["component"])`) when matching `(app, component, advisory_group)`.
- **Major upgrade check for `pyreg`:** Treated a change in either `epoch` or the first `RELEASE` segment as a major upgrade (consistent with `osdeb`'s epoch-or-first-number rule).
- **Precedence if multiple VEX statements match:** Evaluated valid `not_affected` ahead of `affected`/`under_investigation` and `invalid`; in this dataset at most one statement matches each finding.

## What I would change in the policy

- Require a 14-day triage SLA when an advisory lacks a CVSS vector (`severity_band = "high"` indefinitely otherwise), and flag `EXCEPTION_ACTIVE` rows explicitly in `upgrade_plan.csv` so teams do not accidentally ship an excepted upgrade ahead of schedule or miss an upcoming review.
- Allow `NOT_AFFECTED` VEX statements that become invalid (missing justification) to auto-open a partner follow-up action item alongside the finding.

## Limits

- Supports only CycloneDX 1.5 JSON SBOMs where every component carries a `purl`, OpenVEX-style statements matching `app:<name>`, and the three simplified ecosystems (`jsreg`, `pyreg`, `osdeb`).
- Works strictly offline against local kit files at a single fixed `PLAN_DATE = 2026-12-01` and relies on advisory feeds plus partner VEX rather than call-graph reachability analysis.
