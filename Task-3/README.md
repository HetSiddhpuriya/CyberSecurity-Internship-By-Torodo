# Task 3: Threat Hunt in DNS Logs

**Author:** Het Siddhpuriya · **Dataset Window:** Monday 16 November 2026 00:00 IST – Sunday 22 November 2026 23:59 IST

---

## Certificate Summary (Steps 1–6)

### 1. What DNS Is
Every time a computer opens a website or connects to a service by name (such as `book.ghatpath.example`), it first asks a DNS resolver to translate that human-readable name into a numeric IP address. Because malware and data-theft tools also use domain names to locate attacker servers or sneak out stolen data, saving and reviewing DNS query logs lets defenders spot infections even when no endpoint security software is installed.

### 2. First Look (`starter/first_look.py`)
Running `python starter/first_look.py logs/dns-hq.jsonl.gz` shows: **82,834 valid head-office DNS records (plus 3 damaged JSON lines) spanning `2026-11-16 00:00:07` to `2026-11-22 23:59:48 IST`, led by `gcl.internal` and `fastcdn.example` with normal office traffic peaking between 10:00 and 17:00 IST.**

### 3. Top 20 Domains and Top 10 Devices (Cleaned Combined Logs)
After merging both `dns-hq.jsonl.gz` (UTC) and `dns-depots.log.gz` (IST), normalising names (`API.GHATPATH.EXAMPLE.` -> `api.ghatpath.example`), dropping `5` damaged lines (`3` HQ, `2` depot) and `57` exact duplicate depot lines, and resolving every IP to a device hostname via `network/assets.csv` and `network/dhcp_leases.csv` (`120,605` clean records total):

| Rank | Top 20 Registered Domains | Queries | Known Service? | Rank | Top 10 Devices | Queries | Device Type |
| ---: | --- | ---: | --- | ---: | --- | ---: | --- |
| 1 | `ghatpath.example` | 24,650 | Yes | 1 | `BGM-CTR-02` | 3,123 | Ticket counter PC |
| 2 | `gcl.internal` | 21,992 | Yes | 2 | `HQ-LT-ACC07` | 2,812 | Staff laptop |
| 3 | `fastcdn.example` | 17,479 | Yes | 3 | `HQ-CC-11` | 2,121 | Call centre PC |
| 4 | `avshield.example` | 10,326 | Yes | 4 | `HQ-SRV-BKG01` | 2,118 | Server |
| 5 | `officecloud.example` | 8,642 | Yes | 5 | `HQ-SRV-BKG02` | 2,108 | Server |
| 6 | `jobsbatmya360.example` | 4,232 | No | 6 | `HQ-CC-20` | 2,060 | Call centre PC |
| 7 | `typeface.example` | 3,705 | Yes | 7 | `HQ-CC-17` | 2,035 | Call centre PC |
| 8 | `gaonportal.example` | 2,000 | No | 8 | `HQ-CC-13` | 2,021 | Call centre PC |
| 9 | `osvendor.example` | 1,564 | Yes | 9 | `HQ-CC-08` | 1,995 | Call centre PC |
| 10 | `cdn-mirror-sync.example` | 1,562 | No | 10 | `HQ-CC-02` | 1,994 | Call centre PC |
| 11 | `browsercorp.example` | 1,549 | Yes | | | | |
| 12 | `camvault.example` | 1,456 | Yes | | | | |
| 13 | `hoteltools.example` | 1,351 | No | | | | |
| 14 | `osupdates.example` | 1,115 | Yes | | | | |
| 15 | `cloudsync-backup.example` | 1,063 | No | | | | |
| 16 | `lodgestore.example` | 991 | No | | | | |
| 17 | `rasoi-club.example` | 782 | No | | | | |
| 18 | `sahyapay.example` | 744 | No (in change log) | | | | |
| 19 | `yogakatta.example` | 661 | No | | | | |
| 20 | `paysetu.example` | 600 | Yes | | | | |

### 4. Removing Normal Services (`network/known_services.csv`)
Removing the `17` known services (`95,004` queries, `78.8%` of traffic) leaves **`25,601` queries across `442` unknown registered domains**. Most are ordinary news/utility sites visited by ~50–66 staff PCs (`jobsbatmya360.example`, `gaonportal.example`, `hoteltools.example`, `lodgestore.example`), plus `sahyapay.example` (`744` queries on `HQ-SRV-BKG01`/`BKG02`, authorised in `change_log.csv` `CHG-2026-118`). However, two high-volume single-device domains immediately stand out: **`cdn-mirror-sync.example`** (`1,562` queries from **`BGM-CTR-02`** only) and **`cloudsync-backup.example`** (`1,063` queries from **`HQ-SRV-RPT01`** only).

### 5. Strange Things Found
1. **Regular 24/7 Beaconing (H1):** `BGM-CTR-02` queried `status.cdn-mirror-sync.example` `1,562` times with a steady `~297.1 s` (5-minute) gap day and night (`302` overnight queries), after visiting typosquatted `ghatpaht-refunds.example` and `dl.quickfile-share.example` on 17 Nov.
2. **DGA `NXDOMAIN` Bursts (H2):** `HQ-LT-ACC07` (which missed re-imaging in `CHG-2026-119`) visited `invoice-viewer-pro.example` on 19 Nov and then ran `65` bursts of `17–31` random `NXDOMAIN` domains every 20 minutes across 19–21 Nov, resolving `bzd4oepvbncride.example` (19 Nov), `vxecauqwrzert.example` (20 Nov), and `ijskfrgluefp.example` (21 Nov).
3. **DNS Tunnelling Exfiltration (H3):** `HQ-SRV-RPT01` sent `1,062` long Base32 `TXT` queries (`00000`–`01038`) to `cloudsync-backup.example` on 21 Nov (`01:11:41–02:35:17 IST`), exfiltrating `72,677` bytes (`bookings_nov2026.csv`, `1,200` rows).

### 6. Primary Finding (6–8 Sentences + Next Steps)
The Belagavi depot ticket counter PC **`BGM-CTR-02`** (identified via `network/assets.csv` and `network/dhcp_leases.csv`) is compromised and beaconing to **`status.cdn-mirror-sync.example`**. On Tuesday `2026-11-17` at `14:18:52 IST` (`10.23.0.42`), `BGM-CTR-02` visited the typosquatted look-alike `ghatpaht-refunds.example`, followed by `dl.quickfile-share.example` at `14:20:31 IST`, and began querying `status.cdn-mirror-sync.example` at `14:25:07 IST`. From `2026-11-17 14:25:07` through `2026-11-22 23:59:12 IST`, the PC sent `1,562` `A` queries solely to this unknown domain at an almost fixed `~5-minute` interval (`median_gap_s=297.1`, `CV=0.09`), including `302` queries overnight between `00:00` and `04:59 IST` when the counter is closed. Unlike legitimate kiosk heartbeats (`api.ghatpath.example` on `*-KSK-01`, `05:00–23:30 IST`), this counter PC has no valid service using `cdn-mirror-sync.example` and explains why depot staff reported it "very slow since Tuesday." Even after staff restarted `BGM-CTR-02` on Friday `2026-11-20 06:10 IST` (`CHG-2026-121`), causing its DHCP IP to change from `10.23.0.42` to `10.23.0.57`, the beaconing resumed within minutes and continued for the rest of the week. Two additional compromises were also identified: Accounts laptop `HQ-LT-ACC07` (`19–21 Nov` DGA bursts matching the 19 Nov ISP alert) and reporting server `HQ-SRV-RPT01` (`21 Nov 01:11–02:35 IST` Base32 DNS `TXT` exfiltration of `bookings_nov2026.csv`). Next, I would isolate `BGM-CTR-02` (plus `HQ-LT-ACC07` and `HQ-SRV-RPT01`) from the network, block `cdn-mirror-sync.example` and the other seven malicious domains in `blocklist.txt` at both DNS resolvers, preserve forensic disk images, and re-image the infected machines.

---

## Full Project Deliverables

| File | Description |
| --- | --- |
| `starter/dnshunt.py` | Completed helper module (`parse_depot_line`, `normalise_qname`, `Leases.host_at`), passing all 8 starter unit tests. |
| `run_dns_hunt.py` | Reproducible Python 3.9+ standard-library script that cleans both logs, profiles baselines, runs H1–H4 detection rules, decodes the tunnel payload in memory, and writes `findings.csv` and `blocklist.txt`. |
| `findings.csv` | `15` structured findings (`8` malicious across H1–H4 + `7` benign look-alikes) passing `tools/check_hunt.py` with 0 FAILs. |
| `blocklist.txt` | `8` confirmed malicious registered domains to block at both resolvers (zero company or known-vendor domains). |
| `detections.md` | Daily detection rules for H1, H2, H3 (and H4) with thresholds, anti-abuse allow-lists, Python logic, and exact alert/false-alarm counts. |
| `HUNT-REPORT.md` | Full hunt report with summary, log quality issues, baseline profile, H1–H4 evidence, IST timelines, exfiltration analysis, benign look-alikes, and recommendations. |
| `README.md` | Certificate steps summary, reproduction instructions, and pasted test/checker outputs. |

---

## How to Repeat From a Fresh Copy

### Option A — From `Submit-Task-3` (referencing `..\torodo-cyber-security-task-3`)
```powershell
cd "d:\Torodo Internship\Submit-Task-3"
python run_dns_hunt.py --kit "..\torodo-cyber-security-task-3" --out "."
```

### Option B — Inside a combined repository (`ghatpath-dns-hunt` with kit + `Submit-Task-3` files)
```powershell
python starter/first_look.py logs/dns-hq.jsonl.gz
python starter/test_dnshunt.py -v
python run_dns_hunt.py --kit "." --out "."
python tools/check_hunt.py findings.csv blocklist.txt
```

---

## Output of `starter/test_dnshunt.py -v`

```text
test_entropy (test_dnshunt.TestComplete.test_entropy) ... ok
test_parse_hq_damaged (test_dnshunt.TestComplete.test_parse_hq_damaged) ... ok
test_parse_hq_ok (test_dnshunt.TestComplete.test_parse_hq_ok) ... ok
test_registered_domain (test_dnshunt.TestComplete.test_registered_domain) ... ok
test_host_at (test_dnshunt.TestYours.test_host_at) ... ok
test_normalise (test_dnshunt.TestYours.test_normalise) ... ok
test_parse_depot_damaged (test_dnshunt.TestYours.test_parse_depot_damaged) ... ok
test_parse_depot_ok (test_dnshunt.TestYours.test_parse_depot_ok) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.011s

OK
```

## Output of `tools/check_hunt.py`

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 7)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (8)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```
