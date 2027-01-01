# Cyber Security Internship Report

---

## 1. Cover Page

- **Student Name:** Het Siddhpuriya
- **Roll Number:** `[FILL IN: Your College Roll Number]`
- **Course & Semester:** `[FILL IN: Degree / Branch / Semester]`
- **College / University:** `[FILL IN: College Name]`
- **Internship Field:** Cyber Security
- **Internship ID:** `[FILL IN: Torodo Internship ID]`
- **Internship Duration:** `[FILL IN: Start Date]` to `[FILL IN: End Date]`
- **Training Organization:** Torodo (Online Cyber Security Internship)

---

## 2. Introduction

This report summarizes my online Cyber Security Internship with Torodo, completed over five progressive, hands-on defensive security projects. Each project was delivered through a self-contained data kit representing **Ghatpath Coach Lines**, a fictional Indian inter-city bus operator with head office, finance, IT, 24/7 call centre, and regional depot teams. Rather than reading abstract theory, I acted as a junior security analyst handling real operational messes: mixed date formats, conflicting logs, broken starter code, and rules that had to protect the company without stopping morning bus shifts.

For each project, I wrote Python analysis or policy scripts, validated every output using automated unit tests and dataset checkers, and packaged documentation, escalation briefs, and remediation plans for technical and non-technical stakeholders. Every deliverable was committed to my public GitHub repository (`HetSiddhpuriya/CyberSecurity-Internship-By-Torodo`) and reviewed against strict accuracy criteria.

---

## 3. Project Summaries

### Project 1: `[FILL IN: Task 1 Project Title]`

> *Note: Task 1 files were not stored in this local workspace (`d:\Torodo Internship`); replace the bracketed details below with your verified Task 1 numbers and repository link.*

- **What was asked and why it mattered:** `[FILL IN: Describe the business problem in Task 1 and why Ghatpath Coach Lines needed it solved.]`
- **What I did and tools used:** `[FILL IN: Summarize the steps you took, datasets inspected, and tools/scripts used.]`
- **Result:** `[FILL IN: State the key findings, numbers, and artifacts produced.]`
- **What went wrong and how I fixed it:** `[FILL IN: Mention one real snag or data issue encountered in Task 1 and how you resolved it.]`
- **Link to work:** `[FILL IN: https://github.com/HetSiddhpuriya/CyberSecurity-Internship-By-Torodo/tree/main/Task-1]`

---

### Project 2: Quarterly User Access Review (`Task 2`)

- **What was asked and why it mattered:** Ghatpath needed a quarterly audit of user accounts across four systems (`directory`, `booking_console`, `finance`, and `vpn`) as of 30 November 2026. If former staff or expired contractors kept active remote access, or if active staff held conflicting payment and refund permissions (Segregation of Duties), the company faced data theft and financial fraud risk.
- **What I did and tools used:** I wrote a reproducible Python script (`run_access_review.py`) to match `261` system accounts against `210` HR employees and `14` contractors using a six-step identity matching waterfall, evaluate leaver exit dates, contractor expiry dates, dormant accounts (90-day cutoff), and role conflicts (`SOD-1` to `SOD-4`), and verify results with `tools/check_findings.py`.
- **Result:** The review flagged **`48` findings** (`3` Critical, `22` High, `12` Medium, `11` Low), passing all `17` automated validation checks (`0` failures). Crucially, it uncovered **post-exit activity** by two former employees: `GCL-0181` (Aarti Deshpande) used VPN twice after her 14 November exit with `~1.00 GB` (`1,002,455,545` bytes) outbound transfer, and `GCL-0138` logged into Booking Console after exiting. It also found `12` enabled leaver/contractor accounts and two flawed role-matrix rules (`Finance Manager` and `Refunds Officer`) creating built-in SoD conflicts.
- **What went wrong and how I fixed it:** The source CSVs broke naive date and name parsing: HR mixed `DD-MM-YYYY` (`19-01-2026`) and `YYYY-MM-DD` (`2026-09-30`), Booking Console used IST `DD/MM/YYYY HH:MM` while directory, finance, and VPN exports used UTC, and one employee (`GCL-0060`) appeared twice. Additionally, disabled vs. `Locked` account statuses differed across systems (`Locked` in Booking Console still counts as enabled because roles remain intact). I normalized every timestamp to IST (`UTC+05:30`), standardized legacy domains (`@ghatpathcoaches.example`), stripped whitespace around `"MORE, Nikhil"`-style names, and selected the latest join date for duplicate HR rows.
- **Link to work:** `https://github.com/HetSiddhpuriya/CyberSecurity-Internship-By-Torodo/tree/main/Task-2`

---

### Project 3: Threat Hunt in DNS Logs (`Task 3`)

- **What was asked and why it mattered:** Depot staff reported that a Belagavi ticket counter PC had turned slow, and an ISP alert warned of suspicious queries. Without endpoint antivirus telemetry, I had to hunt a full week (`16–22 November 2026`) of DNS logs to find malware beacons, command-and-control lookups, and stolen data before more depots were infected.
- **What I did and tools used:** I completed helper functions in `starter/dnshunt.py` (8/8 unit tests passing), built `run_dns_hunt.py` in Python to clean and merge `dns-hq.jsonl.gz` (UTC) and `dns-depots.log.gz` (IST) with DHCP leases, stripped `17` known services (`78.8%` of traffic), and implemented behavioral rules (`H1` periodic beaconing, `H2` DGA `NXDOMAIN` bursts, `H3` high-entropy `TXT` tunneling, `H4` typosquatted look-alikes).
- **Result:** Across `120,605` cleaned DNS queries, the hunt produced **`15` structured findings** (`8` malicious, `7` benign look-alikes passing all `18` `check_hunt.py` checks) and an `8`-domain `blocklist.txt`. I confirmed three compromises: `BGM-CTR-02` beaconing `1,562` times (`~297.1 s` interval) to `status.cdn-mirror-sync.example`, Accounts laptop `HQ-LT-ACC07` generating `65` DGA bursts across `19–21 Nov`, and reporting server `HQ-SRV-RPT01` exfiltrating `72,677` bytes (`bookings_nov2026.csv`, `1,200` rows) via `1,062` Base32 `TXT` queries to `cloudsync-backup.example`.
- **What went wrong and how I fixed it:** Raw logs held `5` damaged JSON/text lines, `57` exact duplicate depot lines, mixed-case trailing-dot domains (`API.GHATPATH.EXAMPLE.`), and DHCP IP rotations after a Friday reboot (`10.23.0.42` -> `10.23.0.57` on `BGM-CTR-02`). Furthermore, legitimate bus kiosks (`*-KSK-01`) also sent 5-minute `api.ghatpath.example` heartbeats between `05:00` and `23:30` IST. I implemented time-windowed DHCP lease lookup (`host_at`), deduplicated exact lines, normalized query names (`normalise_qname`), and filtered out daytime known-service heartbeats so detection rules fired cleanly with zero false positives.
- **Link to work:** `https://github.com/HetSiddhpuriya/CyberSecurity-Internship-By-Torodo/tree/main/Task-3`

---

### Project 4: SBOM Vulnerability Triage Tool (`Task 4`)

- **What was asked and why it mattered:** Ghatpath runs six applications (`booking-web`, `booking-api`, `payments-adapter`, `kiosk-firmware`, `ops-dashboard`, `route-planner`) built from hundreds of open-source components. After a new critical flaw surfaced, the security team needed a reliable SBOM triage tool to find every vulnerable package, prioritize real risk, and produce team-ready upgrade schedules.
- **What I did and tools used:** I fixed four bugs in the starter `vulntriage` package (`versions.py`, `purl.py`, `cvss.py`, `sbom.py`), built the full advisory-matching, VEX-validation, and SLA priority pipeline (`pipeline.py`, `triage.py`), wrote `27` new unit tests (`43` total), and added a GitHub Actions CI workflow (`.github/workflows/ci.yml`).
- **Result:** Across **`315` unique components** and `189` merged advisory alias groups, the tool identified **`103` actionable vulnerabilities** (`7` P1, `30` P2, `49` P3, `17` P4) and closed `4` obsolete tickets (`17/17` checks passing in `tools/check_outputs.py`). Seven P1 flaws were under active exploitation, including two overdue fixes (`kav-parse` on `booking-web` and `nargzip` on `payments-adapter`) and one no-fix flaw (`rav-mime`) requiring temporary gateway mitigations.
- **What went wrong and how I fixed it:** The starter code compared SemVer strings alphabetically (`1.9.3 > 1.10.0`) and misordered pre-releases (`beta.9 > beta.10`), misparsed URL-encoded PURLs with qualifiers, used banker's rounding instead of CVSS 3.1 `Roundup` (`8.9` instead of `9.0` for critical vector `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H`), and ignored `17` nested components inside CycloneDX SBOMs (`@ghatpath/booking-ui-kit`). Fixing all four defects, enforcing `Strict` SLA dates from original ticket `opened_on` timestamps, and validating `2` unversioned components plus an invalid `not_affected` VEX claim (`pex-auth` missing justification) prevented critical blind spots.
- **Link to work:** `https://github.com/HetSiddhpuriya/CyberSecurity-Internship-By-Torodo/tree/main/Task-4`

---

### Project 5: Multi-Factor Sign-In Policy and Rollout (`Task 5`)

- **What was asked and why it mattered:** Most Ghatpath staff still logged in with passwords alone. On 24 November 2026, an attacker outside India tried passwords against `40` accounts for over two hours and broke into one (`GCL183`). The security lead drafted a seven-rule MFA policy, and I had to turn it into tested code, replay four weeks of sign-in logs (`10,362` events), prevent Monday 06:00 lockouts on shared depot PCs, build an RFC 6238 code verifier, and design a four-week rollout and safe recovery script.
- **What I did and tools used:** Using Python (`policy.py`, `replay.py`, `totp_check.py`, `unittest`) and HTML-to-PDF rendering, I modeled all 7 policy rules in strict top-to-bottom precedence, replayed `10,362` November sign-ins (`people.csv`, `travel.csv`, `exceptions.csv`), implemented RFC 6238 TOTP validation tested against Appendix B vectors (`SHA1`/`SHA256`/`SHA512`, `±30s` clock drift, single-use replay blocking, 5-try rate lockout), assigned fair second steps across all `204` human staff (`second_step_plan.csv`), and wrote a plain-language 1-page driver guide (`staff_guide.pdf`), anti-impersonation help desk recovery script (`help_desk_script.md`), staged rollout plan (`rollout_plan.md`), and 2-page executive decision paper (`decision_paper.pdf`).
- **Result:** All `15` unit and RFC 6238 vector tests pass. Replaying the draft policy gave `3,351 allow`, `5,617 ask`, and `1,394 block`. It stopped **`763 / 961` (`79.4%`)** of the 24 November attack (including the `03:15:04` `GCL183` breach) and flagged an unknown `svc-backup` login from `203.0.113.200`, an unverified `emergency-admin` login (`12 Nov 22:05`), plus two expired exceptions (`GCL088` `2026-10-31`, `svc-scanner` `2026-11-20`). However, the draft wrongly blocked **`630` legitimate operational sign-ins** (`621` human rows across `42` staff — mainly `505` Head office `VPN` logins — plus `9` Kolhapur copier jobs). My three proposed changes raised attack blocking to **`948 / 961` (`98.6%`)** with zero staff lockouts while cutting `VPN` blocks by **`77.8%`** (`505 -> 112`) and keeping total deployment cost at **`15,330 INR`** (`8` USB security keys at `1,900 INR` + `26` printed code cards at `5 INR`; `143` passkey users and `27` shared-PC TOTP code-app users at `0 INR`).
- **What went wrong and how I fixed it:** First, `310` of the `961` attack rows from `192.0.2.100–111` were geo-tagged `India` and spaced `6–12` minutes apart, sneaking past Rules 4 and 5 in the draft. When I first tested a 3-hour lockout window, it accidentally locked out Depot worker `GCL140` on his `06:37` morning shift (`163` minutes after the 03:53 attack ended). Shortening the window to `60` minutes (`>= 5` fails per account or per IP) preserved `0` false staff lockouts while blocking `98.6%` of attack attempts. Second, requiring employees to verify lost phones with DOB or employee ID is trivial to spoof, so the help desk script strictly forbids directory facts and enforces video photo-ID or live supervisor callback verification.
- **Link to work:** `https://github.com/HetSiddhpuriya/CyberSecurity-Internship-By-Torodo/tree/main/Task-5`

---

## 4. What I Learned

Across these five projects, I built practical defensive engineering skills I did not have before:

1. **Data hygiene before security logic:** In every dataset, raw fields hid traps — mixed `DD-MM-YYYY` and UTC/IST timestamps (Task 2), uppercase trailing dots and DHCP IP changes (Task 3), URL-encoded PURLs and nested SBOM trees (Task 4), and GeoIP-mislabeled attack IPs (Task 5). Writing defensive normalizers first saved hours of wrong conclusions.
2. **Evaluating security controls against business operations:** Testing Ghatpath's draft MFA policy on real past logs revealed `630` unexpected staff blocks before go-live (including `505` Head Office VPN blocks and `06:00` depot shift collision risks), teaching me how to pair security enforcement with phased waves, exception expiry hygiene, and safe human fallback processes.
3. **Writing verifiable security code:** Using deterministic Python scripts, unit tests (`unittest`), RFC test vectors (RFC 6238), and CI freshness checks made every conclusion repeatable and auditable.
4. **Plain-language security communication:** Translating complex rules into a one-page driver guide without jargon (`staff_guide.pdf`) and a two-page executive brief (`decision_paper.pdf`) showed me that clarity drives adoption just as much as technical accuracy.

---

## 5. How It Connects to My Course

This internship bridged core subjects from `[FILL IN: Your Degree Program]` directly to operational security work:

- **Computer Networks & Protocols:** Applied DNS record structure (`A`, `TXT`, `NXDOMAIN`), DHCP lease time-windows, HTTP/SMTP legacy vs modern protocols, and reserved IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- **Cryptography & Authentication:** Implemented HMAC-SHA1/256/512 dynamic truncation for RFC 6238 TOTP, constant-time string comparison (`hmac.compare_digest`), and FIDO2/passkey threat models (phishing resistance vs SMS/OTP interception).
- **Software Engineering & Data Structures:** Built modular Python packages, deterministic sorting/comparison algorithms (`SemVer`, `PEP 440`, `Deb`), sliding time-window counters, and automated regression test suites.

---

## 6. Conclusion

Looking back, if I repeated this internship from day one, I would check timezones, encoding edge cases, and policy rule precedence with small boundary unit tests before writing any report numbers. The hardest lesson across all five tasks is that real-world security is never just "turn on the strictest rule": blocking `VPN` or locking accounts for three hours without checking shift schedules hurts real workers (`06:00` bus depots and `09:00` head office teams) just as surely as a poorly configured control leaves attackers open. Next, I want to deepen my skills in SIEM detection engineering (Sigma/KQL queries), cloud IAM policy-as-code, and automated incident response playbooks.

---

## 7. Honest Disclosure & Attachments

- **Tools & AI Assistance Disclosure:** All datasets were supplied by Torodo's synthetic training kits. I used Python 3 (`unittest`, `csv`, `hmac`, `hashlib`), Git/GitHub, and an AI coding assistant to help scaffold test harnesses, format Markdown/PDF deliverables, and double-check edge cases; I verified all outputs, counts, and test runs directly against the kit checkers and Python test suites.
- **Attachments (to append upon completion):**
  - `[FILL IN: Torodo Internship Certificate]`
  - `[FILL IN: Torodo College Completion Report]`
