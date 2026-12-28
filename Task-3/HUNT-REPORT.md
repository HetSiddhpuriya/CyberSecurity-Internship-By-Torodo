# Task 3: Threat Hunt in DNS Logs

**Author:** Het Siddhpuriya · **Scope:** Ghatpath Coach Lines (fictional) · **Window:** Mon 16 Nov 2026 00:00 IST – Sun 22 Nov 2026 23:59 IST

## Executive Summary

Across `120,605` deduplicated DNS queries from both resolvers (`87/87` assets mapped via static IPs and DHCP leases), **three separate host compromises** were confirmed: **`BGM-CTR-02`** (Belagavi counter PC) visited look-alike `ghatpaht-refunds.example` and `dl.quickfile-share.example` on 17 Nov before beaconing every ~5 min to `status.cdn-mirror-sync.example` through 22 Nov (persisting across Friday's reboot `CHG-2026-121` and DHCP IP change); **`HQ-LT-ACC07`** (Accounts laptop missed during re-imaging `CHG-2026-119`) visited `invoice-viewer-pro.example` on 19 Nov and ran daily DGA bursts resolving one C2 domain per day on 19–21 Nov (explaining the 19 Nov ISP threat-list notice); and **`HQ-SRV-RPT01`** (reporting server) exfiltrated `72,677` bytes (`bookings_nov2026.csv`, `1,200` booking rows) via Base32 DNS `TXT` tunnelling to `cloudsync-backup.example` 13 minutes after server patching (`CHG-2026-123`) on 21 Nov. Seven high-volume benign look-alikes (`api.ghatpath.example` kiosks, `camvault.example` NVRs, `vaultbox.example` backups, `wpad.gcl.internal` printers, `avshield.example` reputation hashes, `fastcdn.example` image hashes, and `sahyapay.example` payment cutover) were verified and ruled out. Immediate containment, blocking of 8 malicious domains (`blocklist.txt`), forensic preservation, and endpoint rebuilds are recommended.

---

## 1. Log Quality, Time Zones, and Data Cleaning

| Source / File | Time Zone in File | Raw Non-Empty Lines | Exact Duplicates Removed | Damaged Lines Dropped | Clean Records |
| --- | --- | ---: | ---: | ---: | ---: |
| `logs/dns-hq.jsonl.gz` | UTC (`Z` suffix) | 82,837 | 0 | 3 | 82,834 |
| `logs/dns-depots.log.gz` | IST (`UTC+05:30`, no marker) | 37,830 | 57 | 2 | 37,771 |
| `network/dhcp_leases.csv` | UTC (`Z` suffix) | 346 intervals | — | — | 0 overlaps |
| `network/change_log.csv` | IST (`when_ist`) | 5 changes | — | — | — |
| **Combined Dataset** | **Normalised to UTC / displayed in IST** | **120,667** | **57** | **5** | **120,605** |

### Problems Found & How They Were Handled
1. **Unmarked time zones (`dns-depots.log.gz`):** Depot timestamps lack a zone suffix (e.g., `2026-11-16 00:00:11.000` is `00:00:11 IST` = `2026-11-15 18:30:11 UTC`). `parse_depot_line()` attaches `IST` (`UTC+05:30`), while `parse_hq_line()` and `Leases` attach `UTC`, allowing accurate cross-log sorting and lease matching.
2. **Case and trailing-dot inconsistencies (`dns-depots.log.gz`):** `6,326` depot records had uppercase letters (`5,060`) and/or trailing dots (`1,353`, e.g. `API.GHATPATH.EXAMPLE.`). `normalise_qname()` strips trailing dots and lowercases all names prior to counting (`0` mismatches in HQ logs).
3. **Exact duplicate block (`dns-depots.log.gz`):** Lines `18316–18372` (`2026-11-19 11:00:00` to `11:09:53 IST`) are an exact duplicate replay of lines `18259–18315` (`57` records). All exact duplicate lines were dropped before any counts.
4. **Damaged lines (`5` total):**
   - `dns-hq.jsonl.gz`: `3` truncated JSON lines on 18 Nov (lines `30789`, `30790` at `07:34:09.512Z`, and `34498` at `11:11:00.512Z`).
   - `dns-depots.log.gz`: `2` lines — line `17123` (`2026-11-19 07:15:02.900`, missing `rcode`/`ancount`/`resp_len`) and line `32521` (`2026-11-21 20:02:44.900`, empty `qtype=` and `qname=`).
5. **Logging outage gap (`dns-hq.jsonl.gz`):** A `25.7-minute` (`1,541.4 s`) gap occurred on `2026-11-20` from `01:59:48` to `02:25:29 IST` (no HQ queries recorded; `HQ-SRV-FILE01` missed its scheduled `02:05` `upload.vaultbox.example` check-in). No gaps `>= 10 min` occurred in `dns-depots.log.gz`.
6. **DHCP IP churn and reuse:** Across the week, `11` DHCP IPs were shared by multiple hosts at different times and `27` hosts changed IPs. Using `Leases.host_at(ip, ts)` mapped `100%` of clean records (`0` unmapped records across all `87` assets):
   - `BGM-CTR-02` held `10.23.0.42` until `2026-11-20 06:09:40 IST` (`CHG-2026-121` restart), then leased `10.23.0.57` from `06:13:55 IST` onward; `BGM-OFF-01` later leased `10.23.0.42`.
   - `HQ-LT-ACC07` used `10.10.1.189` (16–18 Nov), `10.10.1.37` (19 Nov; later reused by `HQ-LT-OPE05` on 20 Nov), `10.10.1.112` (20 Nov; previously held by `HQ-LT-FIN16` on 19 Nov), and `10.10.1.64` (21 Nov).

---

## 2. Baseline Network Profile

- **Queries by Device Type:** Call centre PCs (`39,787` across `20` devices, avg `1,989.3`), Staff laptops (`33,591` / `26`, avg `1,292.0`), Ticket counter PCs (`20,469` / `12`, avg `1,705.8`), Servers (`7,425` / `6`, avg `1,237.5`), Depot office PCs (`6,798` / `8`, avg `849.8`), Ticket kiosks (`6,332` / `4`, avg `1,583.0`), Printers (`4,747` / `7`, avg `678.1`), CCTV recorders (`1,456` / `4`, avg `364.0`).
- **Queries by Record Type & Result:** `A NOERROR` (`96,501`), `A NXDOMAIN` (`6,473`), `AAAA NOERROR` (`4,365`), `SRV NOERROR` (`3,208`), `TXT NOERROR` (`10,058`).
- **Busiest Devices (Top 5):** **`BGM-CTR-02`** (`3,123`), **`HQ-LT-ACC07`** (`2,812`), `HQ-CC-11` (`2,121`), `HQ-SRV-BKG01` (`2,118`), `HQ-SRV-BKG02` (`2,108`). Notice the two highest-volume endpoints in the entire company are the two compromised workstations.
- **Normal vs Unknown Traffic:** `95,004` queries (`78.8%`) belong to the `17` domains in `known_services.csv`. Removing them leaves `25,601` queries across `442` domains—mostly normal employee web browsing (`jobsbatmya360.example` `4,232`, `gaonportal.example` `2,000`, `hoteltools.example` `1,351`), authorised cutover `sahyapay.example` (`744`), and the malicious domains below.
- **Change Log Explanations:** `CHG-2026-109` explains kiosks polling `api.ghatpath.example` every `5 min`; `CHG-2026-118` explains `api.sahyapay.example` starting `18 Nov 11:20 IST` on `HQ-SRV-BKG01/02`; `CHG-2026-119` notes `HQ-LT-ACC01/02/03` were re-imaged on `19 Nov 09:00 IST` while `HQ-LT-ACC07` was deferred to next week; `CHG-2026-121` marks the `20 Nov 06:10 IST` restart of `BGM-CTR-02`; `CHG-2026-123` shows `HQ-SRV-*` patching `osupdates.example` during `00:30–00:58 IST` on `21 Nov`.

---

## 3. Hypothesis Testing & Evidence

### H1 — Periodic Beaconing (**CONFIRMED** on `BGM-CTR-02`)
We computed per-`(host, registered_domain)` query counts, active hours, night-hour counts (`00:00–04:59 IST`), median inter-query gap, MAD, CV, and share of gaps within `±20%` of median.

| Verdict | Host | Domain | Queries | Median Gap | MAD / CV | Night Queries | Explanation |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| **Malicious** | `BGM-CTR-02` | `cdn-mirror-sync.example` | 1,562 | `297.1 s` | `22.1 s` / `0.09` | 302 | Only host querying `status.cdn-mirror-sync.example`; 24/7 ~5-min C2 beacon from `17 Nov 14:25:07` through `22 Nov 23:59:12 IST`, surviving reboot `CHG-2026-121` (`10.23.0.42` -> `10.23.0.57`). |
| **Benign** | `*-KSK-01` (4) | `ghatpath.example` | 6,216 | `300.0 s` | `0.1 s` / `3.26` | 0 | Kiosk heartbeat to `api.ghatpath.example` strictly `05:00–23:30 IST` (`known_services.csv`, `CHG-2026-109`). |
| **Benign** | `*-NVR-01` (4) | `camvault.example` | 1,456 | `1,798.0 s` | `~5.5 s` / `0.22` | 308 | CCTV recorder `cloud.camvault.example` every `30 min` (`1,344`) & `time.camvault.example` every `6 h` (`112`). |
| **Benign** | `HQ-SRV-FILE01` | `vaultbox.example` | 574 | Hourly `:05` | — | 427 | Authorised hourly `:05` check-ins (`147`) and `01:00–04:00 IST` nightly cloud backups (`427`). |

### H2 — Domain Generation Algorithms / DGA (**CONFIRMED** on `HQ-LT-ACC07`)
We grouped `NXDOMAIN` queries into 10-minute per-host buckets and by `(host, day)` to find bursts of distinct non-existent random names alongside one resolving domain.

| Verdict | Host | Date (IST) | IP Address | Bursts | NX Names / Burst | Total NX | Resolved Domain (`NOERROR`) | Resolved IP / Count |
| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- |
| **Malicious** | `HQ-LT-ACC07` | 2026-11-19 | `10.10.1.37` | 25 | 23 | 575 | `bzd4oepvbncride.example` | `198.51.100.201` (25) |
| **Malicious** | `HQ-LT-ACC07` | 2026-11-20 | `10.10.1.112` | 27 | 31 | 837 | `vxecauqwrzert.example` | `198.51.100.202` (27) |
| **Malicious** | `HQ-LT-ACC07` | 2026-11-21 | `10.10.1.64` | 13 | 17 | 221 | `ijskfrgluefp.example` | `198.51.100.203` (13) |
| **Benign** | `*-PRN-*` (7) | `gcl.internal` | Static printer IPs | ~672/host | 1 (`wpad.gcl.internal`) | 4,698 | None | Known misconfig `INC-2291` |

*ISP Notice Link:* `HQ-LT-ACC07`'s resolution of `bzd4oepvbncride.example` on `2026-11-19` (`10:02:06–18:01:50 IST`) explains the ISP's threat-list warning for Head Office on 19 November. All other `NXDOMAIN`s across the company (`142` queries across `96` domains, max `4`/host-day) were isolated 1-character browsing typos (`print-duinya.example`, `jobsbtamya360.example`).

### H3 — DNS Tunnelling (**CONFIRMED** on `HQ-SRV-RPT01`)
We scored domains by unique subdomain count, maximum label length, average subdomain length, Shannon entropy, and `TXT` volume.

| Verdict | Host | Domain | Queries | Unique Subdomains | Max Label / Avg Subdomain | Record Types | Explanation |
| --- | --- | --- | ---: | ---: | --- | --- | --- |
| **Malicious** | `HQ-SRV-RPT01` | `cloudsync-backup.example` | 1,063 | 1,040 | `56` / `125.8` chars | `A` (1), `TXT` (1,062) | Base32-encoded data chunks (`00000`–`01038`, `22` retries, `end.01038`) on `21 Nov 01:11:41–02:35:17 IST`. |
| **Benign** | `ALL` (66 PCs) | `avshield.example` | 8,996 TXT | 8,996 | `32` / `32.1` chars | `TXT` (8,996) | Antivirus reputation queries of exact 32-char lowercase hex MD5 hashes (`<hash>.rep.avshield.example`). |
| **Benign** | `ALL` (66 PCs) | `fastcdn.example` | 11,179 img | 11,179 | `8` / `9.8` chars | `A` (11,179) | CDN image hashes (`<8-hex>.img.fastcdn.example`) during normal web browsing. |

### H4 — Rare & Look-Alike Domains (**CONFIRMED** — 3 Initial-Access Domains)
We checked all `240` single-host unknown domains (`98` with `NOERROR`) and tested Levenshtein edit distance against `known_services.csv`.

| Verdict | Host | Domain | Window (IST) | Queries | Context |
| --- | --- | --- | --- | ---: | --- |
| **Malicious** | `BGM-CTR-02` | `ghatpaht-refunds.example` | `2026-11-17 14:18:52–14:18:53` | 2 | Look-alike of `ghatpath.example` (`NOERROR`), `6m15s` before H1 beacon. |
| **Malicious** | `BGM-CTR-02` | `quickfile-share.example` | `2026-11-17 14:20:31` | 1 | `dl.quickfile-share.example` (`NOERROR`), `98 s` after look-alike and `4m36s` before H1 beacon. |
| **Malicious** | `HQ-LT-ACC07` | `invoice-viewer-pro.example` | `2026-11-19 09:58:14` | 2 | `invoice-viewer-pro.example` & `cdn.invoice-viewer-pro.example` (`198.51.100.171/172`), `3m49s` before DGA started. |
| **Benign** | `HQ-SRV-BKG01/02` | `sahyapay.example` | `2026-11-18 11:20:04`–`22 Nov` | 744 | New online payment gateway live at `18 Nov 11:00 IST` (`CHG-2026-118`). |

---

## 4. Compromised Device Timelines (IST)

### Device 1: `BGM-CTR-02` (Belagavi Depot Ticket Counter PC)
- **Tue 2026-11-17 14:18:52–14:18:53:** On IP `10.23.0.42`, queries `ghatpaht-refunds.example` and `www.ghatpaht-refunds.example` (`NOERROR`).
- **Tue 2026-11-17 14:20:31:** Queries `dl.quickfile-share.example` (`NOERROR`) — probable payload download.
- **Tue 2026-11-17 14:25:07:** First C2 beacon `status.cdn-mirror-sync.example` (`A`, `NOERROR`), repeating every `~297.1 s` (24/7, including overnight). Staff later report PC "very slow since Tuesday".
- **Fri 2026-11-20 06:05:10 -> 06:09:40:** Last beacon on `10.23.0.42` (`770` queries total) before DHCP lease ends right before staff restart (`CHG-2026-121` at `06:10 IST`).
- **Fri 2026-11-20 06:13:55 -> 06:15:55:** Acquires new DHCP IP `10.23.0.57` and immediately resumes `status.cdn-mirror-sync.example` beaconing (`792` more queries through `22 Nov 23:59:12 IST`). `10.23.0.42` is later leased to `BGM-OFF-01` (`08:52:55 IST`), which shows zero malicious queries.

### Device 2: `HQ-LT-ACC07` (Head Office Accounts Laptop)
- **Thu 2026-11-19 09:00:00:** `CHG-2026-119` re-images `HQ-LT-ACC01/02/03`; `HQ-LT-ACC07` is skipped until next week.
- **Thu 2026-11-19 09:36:12:** `HQ-LT-ACC07` leases IP `10.10.1.37`.
- **Thu 2026-11-19 09:58:14:** Queries `invoice-viewer-pro.example` and `cdn.invoice-viewer-pro.example` (`198.51.100.171`, `198.51.100.172`).
- **Thu 2026-11-19 10:02:03 – 18:01:50:** Launches `25` DGA bursts (~20 min apart); `23` `NXDOMAIN`s per burst (`575` total) + `bzd4oepvbncride.example` -> `198.51.100.201` (`25` queries, triggering the ISP threat-list notice).
- **Fri 2026-11-20 09:49:00 – 18:28:19:** Leases `10.10.1.112`; runs `27` DGA bursts (`31` `NXDOMAIN`s/burst = `837`) + `vxecauqwrzert.example` -> `198.51.100.202` (`27` queries).
- **Sat 2026-11-21 09:53:48 – 13:55:35:** Leases `10.10.1.64`; runs `13` DGA bursts (`17` `NXDOMAIN`s/burst = `221`) + `ijskfrgluefp.example` -> `198.51.100.203` (`13` queries) until lease ends `14:04:00 IST`.

### Device 3: `HQ-SRV-RPT01` (Head Office Reporting Server, Static `10.10.5.21`)
- **Sat 2026-11-21 00:30:00 – 00:59:08:** Monthly server patching (`CHG-2026-123`); `HQ-SRV-RPT01` queries `osupdates.example` up to `00:59:08 IST`.
- **Sat 2026-11-21 01:11:41:** Resolves `cloudsync-backup.example` (`A` -> `203.0.113.90`).
- **Sat 2026-11-21 01:12:03 – 02:35:17:** Sends `1,062` `TXT` queries (`00000`–`01038`, `22` retransmitted sequence numbers, ending with `end.01038.k7q2.t.cloudsync-backup.example`), receiving `"ok"` on each.

---

## 5. Data Exfiltration Analysis (Offline Decode)

- **Source Device & Window:** `HQ-SRV-RPT01` (`10.10.5.21`), `2026-11-21 01:11:41` to `02:35:17 IST` (`83 min 36 sec`).
- **Encoding & Structure:** Subdomain labels under `<b32_part1>.<b32_part2>.<seq:05d>.k7q2.t.cloudsync-backup.example` using standard uppercase/lowercase **Base32** without padding (`00000` to `01038`, `1,039` unique chunks + `22` retries + `1` `end` marker).
- **Decoded Data Description:**
  - **Total decoded size:** **`72,677` bytes** (`20`-byte filename header `bookings_nov2026.csv` in chunk `00000` + **`72,657` bytes** of UTF-8 CSV data in chunks `00001–01038`).
  - **Content & row count:** **`1,200` booking rows** (`GB-2611001` through `GB-2612200`) containing columns `booking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref`.
  - **First 3 lines preview (redacted compliance — full payload not stored or published):**
    ```text
    bookings_nov2026.csvbooking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
    GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759
    GB-2611002,2026-11-09,KLP-BOM,GC-111,U2,799,web,P-142804
    ```

---

## 6. Benign Look-Alikes Ruled Out (and Abuse Risks)

1. **`api.ghatpath.example` on `*-KSK-01` (H1 look-alike):** `6,216` queries every `300.0 s` (`05:00–23:30 IST`, `0` night queries). Normal kiosk heartbeat (`CHG-2026-109`). *Abuse risk:* An attacker could beacon to another `ghatpath.example` subdomain or overnight; restrict allow-list to `api.ghatpath.example` during `05:00–23:30 IST` on kiosks only.
2. **`camvault.example` on `*-NVR-01` (H1 look-alike):** `1,456` queries (`cloud.` every `30 min`, `time.` every `6 h`, 24/7). Normal CCTV cloud check-in. *Abuse risk:* Could hide subdomain tunnelling or non-NVR beacons; enforce exact qname and `*-NVR-01` host binding.
3. **`upload.vaultbox.example` on `HQ-SRV-FILE01` (H1 night look-alike):** `574` queries (`147` hourly at `:05`, `427` nightly `01:00–04:00 IST`). Normal backup schedule. *Abuse risk:* Compromise of `HQ-SRV-FILE01` could exfiltrate via variable subdomains or `TXT`; restrict allow-list to `A` queries for `upload.vaultbox.example`.
4. **`wpad.gcl.internal` on printers `*-PRN-*` (H2 NXDOMAIN look-alike):** `4,698` `NXDOMAIN`s every `900 s` across `7` printers (`72.6%` of all `NXDOMAIN`s). Normal misconfiguration (`INC-2291`). *Abuse risk:* Only 1 static name (`wpad.gcl.internal`) is expected; distinct NXDOMAIN bursts (`>= 10` names) are never suppressed.
5. **`<32-hex>.rep.avshield.example` (`TXT`, H3 look-alike):** `8,996` unique high-entropy 32-char hex queries across `66` endpoints. Normal AV hash checks. *Abuse risk:* **High** — an attacker could hex-encode stolen files into 32-char `rep.avshield.example` `TXT` queries. Allow-list only when matching `^[0-9a-f]{32}\.rep\.avshield\.example$` from endpoints (not servers) under daily rate limits.
6. **`<8-hex>.img.fastcdn.example` (H3 look-alike):** `11,179` unique 8-char hex subdomains from `66` endpoints. Normal CDN image loading. *Abuse risk:* Low bandwidth (`8` hex chars), but still enforce `^[0-9a-f]{8}\.img\.fastcdn\.example$` format and exclude servers.
7. **`api.sahyapay.example` on `HQ-SRV-BKG01/02` (H4 rare-domain look-alike):** `744` queries starting `18 Nov 11:20 IST` from booking servers only. Normal payment cutover (`CHG-2026-118`). *Abuse risk:* Unexpected queries from workstations or variable subdomains would still trigger alerts.

---

## 7. Recommendations

1. **Contain and Rebuild Compromised Endpoints Immediately:**
   - Isolate **`BGM-CTR-02`**, **`HQ-LT-ACC07`**, and **`HQ-SRV-RPT01`** from the network; preserve disk/memory forensic images before wiping or re-imaging.
   - Audit `HQ-SRV-RPT01` for how `bookings_nov2026.csv` was staged and exfiltrated right after `CHG-2026-123` patching (check SSH/RDP logins, scheduled tasks, and post-patch scripts), and notify privacy/compliance stakeholders regarding the `1,200` booking records (`P-xxxxxx` passenger refs).
   - Prioritize the scheduled re-image of **`HQ-LT-ACC07`** (`CHG-2026-119`) and deploy EDR/endpoint protection across all PCs, laptops, and servers.
2. **Apply DNS Resolver Blocks (Without Changing Historical Logs):**
   - Block the `8` confirmed malicious registered domains in `blocklist.txt` at both `dns-hq` and `dns-depots`, and alert immediately on any query to them.
3. **Operational & Logging Improvements:**
   - Configure `dns-depots` to log timestamps in **UTC ISO-8601 (`Z`)**, lowercase/strip trailing dots consistently, log response `answers`, and fix the collector/export script that replayed 57 duplicate lines (`19 Nov 11:00–11:10 IST`).
   - Investigate the `25.7-minute` logging gap on `dns-hq` (`20 Nov 01:59–02:25 IST`) and ship both resolver logs to a central SIEM with `dhcp_leases.csv` correlation.
   - Deploy daily detection rules from `detections.md` (`RULE-H1-BEACON`, `RULE-H2-DGA`, `RULE-H3-TUNNEL`, `RULE-H4-LOOKALIKE`), restrict servers from making arbitrary internet DNS queries (especially outbound `TXT` lookups), and resolve printer ticket `INC-2291` (`wpad.gcl.internal`) to cut `NXDOMAIN` noise by `73%`.
