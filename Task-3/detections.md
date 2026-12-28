# Detection Rules — Ghatpath DNS Threat Hunt

All rules run daily over deduplicated, normalised DNS records enriched with device hostnames (`Leases.host_at()`), evaluated in **IST** calendar days (`YYYY-MM-DD`). Alert counts below were measured directly against the 16–22 November 2026 clean dataset (`120,605` queries across `87` devices) using [run_dns_hunt.py](run_dns_hunt.py).

---

## Summary of Alert Counts (16–22 Nov 2026)

| Rule | Hypothesis | Alerts (No Allow-List) | Alerts (With Allow-List) | Devices Alerted | False Alarms (With Allow-List) |
| --- | --- | --- | --- | --- | --- |
| `RULE-H1-BEACON` | H1 (Beaconing) | 64 | **8** | `BGM-CTR-02` (6), `HQ-LT-ACC07` (2) | **0** |
| `RULE-H2-DGA` | H2 (Domain Generation) | 65 | **65** | `HQ-LT-ACC07` (65 bursts across 3 days) | **0** |
| `RULE-H3-TUNNEL` | H3 (DNS Tunnelling) | 103 | **1** | `HQ-SRV-RPT01` (1) | **0** |
| `RULE-H4-LOOKALIKE` | H4 (Look-Alike Domains) | 1 | **1** | `BGM-CTR-02` (1) | **0** |

---

## Rule 1 (`RULE-H1-BEACON`): Periodic C2 Beaconing

### Plain-Word Logic
Flag any `(hostname, registered_domain)` pair on a given IST day when a device makes repeated successful (`NOERROR`) lookups spread across multiple hours at nearly uniform time intervals.

### Thresholds
- `rcode == "NOERROR"` count `>= 20` for `(hostname, registered_domain, day_ist)`
- Active across `>= 4` distinct hours of the day
- Median inter-query gap between `30 s` and `3,600 s`
- Gap regularity: `>= 75%` of consecutive gaps fall within `±25%` of the median gap

### Allow-List & Anti-Abuse Guard
Exclude approved periodic services from `network/known_services.csv` **only when** they match expected device/qname/schedule constraints:
- `ghatpath.example`: allow only `api.ghatpath.example` from `*-KSK-01` kiosks during `05:00–23:30 IST`
- `camvault.example`: allow only `cloud.camvault.example` and `time.camvault.example` from `*-NVR-01` recorders
- `vaultbox.example`: allow only `upload.vaultbox.example` from `HQ-SRV-FILE01`
- `osvendor.example`, `timesource.example`, `certauthority.example`, `printvendor.example`: allow only documented client groups

### Python Logic
```python
def detect_h1_beaconing(records, allow_domains):
    by_hdd = defaultdict(list)
    for r in records:
        if r["rcode"] == "NOERROR":
            by_hdd[(r["host"], r["reg_domain"], r["ts_ist"].strftime("%Y-%m-%d"))].append(r)

    alerts = []
    for (host, dom, day), recs in sorted(by_hdd.items()):
        if dom in allow_domains or len(recs) < 20:
            continue
        gaps = [(recs[i + 1]["ts"] - recs[i]["ts"]).total_seconds() for i in range(len(recs) - 1)]
        med = statistics.median(gaps)
        if not (30 <= med <= 3600):
            continue
        within_25 = sum(1 for g in gaps if abs(g - med) <= 0.25 * med) / len(gaps)
        if len({r["ts_ist"].hour for r in recs}) >= 4 and within_25 >= 0.75:
            alerts.append((day, host, dom, len(recs), round(med, 1), round(within_25, 3)))
    return alerts
```

### Evaluation on This Week's Data
- **Without allow-list:** **64 alerts** (`56` false alarms: `28` from `*-KSK-01` -> `ghatpath.example`, `28` from `*-NVR-01` -> `camvault.example`).
- **With allow-list:** **8 alerts**, **0 false alarms**:
  - `BGM-CTR-02` -> `cdn-mirror-sync.example`: **6 daily alerts** (17–22 Nov, median gap `295.5–298.1 s`, `99.7%–100%` within `±25%`, active `24 h/day` from 18–22 Nov).
  - `HQ-LT-ACC07` -> `bzd4oepvbncride.example` (19 Nov, `25` queries, median `1200.2 s`) and `vxecauqwrzert.example` (20 Nov, `27` queries, median `1197.5 s`): **2 alerts** (resolved DGA C2 domains that also beaconed every 20 min; Day 3's `ijskfrgluefp.example` had `13` queries before laptop shutdown and is caught by Rule 2).

---

## Rule 2 (`RULE-H2-DGA`): DGA NXDOMAIN Burst Detection

### Plain-Word Logic
Flag any device that queries many **different** non-existent (`NXDOMAIN`) registered domains within a short 10-minute window, separating random DGA trials from printer misconfigurations (one repeated name) and occasional human typos.

### Thresholds
- Group `NXDOMAIN` queries by `(hostname, 10_minute_bucket_ist)`
- Alert when `distinct_nx_domains >= 10` in a single 10-minute bucket

### Allow-List
- `gcl.internal` (specifically `wpad.gcl.internal` from printers `*-PRN-*` per `INC-2291`; note that because `wpad.gcl.internal` uses only 1 distinct name, it does not reach `>= 10` distinct domains anyway, though excluding `gcl.internal` prevents internal misconfigurations from masking bursts).

### Python Logic
```python
def detect_h2_dga(records, allow_domains):
    buckets = defaultdict(list)
    for r in records:
        if r["rcode"] == "NXDOMAIN" and r["reg_domain"] not in allow_domains:
            b = r["ts_ist"].replace(minute=(r["ts_ist"].minute // 10) * 10, second=0, microsecond=0)
            buckets[(r["host"], b)].append(r)

    alerts = []
    for (host, bucket), recs in sorted(buckets.items()):
        distinct_doms = {r["reg_domain"] for r in recs}
        if len(distinct_doms) >= 10:
            alerts.append((bucket.strftime("%Y-%m-%d %H:%M"), host, len(distinct_doms), len(recs)))
    return alerts
```

### Evaluation on This Week's Data
- **Alerts fired:** **65 burst alerts** across **3 host-days**, **0 false alarms** (identical with or without allow-list):
  - `HQ-LT-ACC07` on `2026-11-19`: **25 bursts** (`23` distinct NXDOMAINs per burst)
  - `HQ-LT-ACC07` on `2026-11-20`: **27 bursts** (`31–32` distinct NXDOMAINs per burst; one burst included 1 random typo)
  - `HQ-LT-ACC07` on `2026-11-21`: **13 bursts** (`17` distinct NXDOMAINs per burst)
- All benign browsing typos peaked at `<= 4` distinct NXDOMAINs per host-day (never reaching `>= 4` in 10 minutes).

---

## Rule 3 (`RULE-H3-TUNNEL`): DNS Tunnelling & Data Exfiltration

### Plain-Word Logic
Flag any `(hostname, registered_domain, day)` generating many unique, long subdomain strings typical of encoded file/data chunks carried in DNS queries.

### Thresholds
- `unique_subdomains >= 30` for `(hostname, registered_domain, day_ist)`
- `max_label_length >= 30` characters
- `avg_subdomain_length >= 30` characters

### Allow-List & Anti-Abuse Guard
- `avshield.example` uses `<32-char hex>.rep.avshield.example` (`TXT`) for AV file-reputation checks (`known_services.csv`).
- **Crucial guard:** Only suppress `avshield.example` when **every** query matches `update.avshield.example` or `^[0-9a-f]{32}\.rep\.avshield\.example$` (and comes from a Windows workstation/counter PC, not servers). Any non-hex, multi-label, or oversized payload under `avshield.example` still alerts.

### Python Logic
```python
def detect_h3_tunnelling(records, allow_domains):
    by_hdd = defaultdict(list)
    for r in records:
        by_hdd[(r["host"], r["reg_domain"], r["ts_ist"].strftime("%Y-%m-%d"))].append(r)

    alerts = []
    for (host, dom, day), recs in sorted(by_hdd.items()):
        subs = [r["qname_norm"][:-len(dom) - 1] for r in recs if r["qname_norm"].endswith("." + dom)]
        uniq_subs = {s for s in subs if s}
        if len(uniq_subs) < 30:
            continue
        max_lbl = max(max(len(lbl) for lbl in s.split(".")) for s in uniq_subs)
        avg_sub = statistics.mean(len(s) for s in subs if s)
        if max_lbl >= 30 and avg_sub >= 30:
            if dom == "avshield.example" and all(
                r["qname_norm"] == "update.avshield.example"
                or re.fullmatch(r"[0-9a-f]{32}\.rep\.avshield\.example", r["qname_norm"])
                for r in recs
            ):
                continue
            if dom != "avshield.example" and dom in allow_domains:
                continue
            alerts.append((day, host, dom, len(recs), len(uniq_subs), max_lbl, round(avg_sub, 1)))
    return alerts
```

### Evaluation on This Week's Data
- **Without strict allow-list:** **103 alerts** (`102` false alarms on `avshield.example` across `30` distinct PCs/laptops, plus `1` true positive).
- **With strict allow-list:** **1 alert**, **0 false alarms**:
  - `2026-11-21` on `HQ-SRV-RPT01` -> `cloudsync-backup.example`: `1,063` queries (`1,040` unique subdomains, max label `56` chars, average subdomain length `125.8` chars).

---

## Rule 4 (`RULE-H4-LOOKALIKE`, Bonus): Typosquatting & Rare Pre-Incident Triggers

### Plain-Word Logic
Flag unknown resolving (`NOERROR`) domains whose name closely resembles a known company or vendor domain in `known_services.csv` (Levenshtein edit distance `<= 2` on the registered label or hyphenated token), and correlate single-host rare domains occurring within 15 minutes before any H1/H2/H3 alert.

### Allow-List
- `known_services.csv` and documented change-log domains (`sahyapay.example` via `CHG-2026-118`).

### Evaluation on This Week's Data
- **Look-alike check (`edit_distance <= 2`, `NOERROR`):** **1 alert**, **0 false alarms** -> `ghatpaht-refunds.example` on `BGM-CTR-02` (`2026-11-17 14:18:52 IST`).
- **Pre-incident single-host `NOERROR` correlation:** Flags **3** initial-access domains (`ghatpaht-refunds.example` and `quickfile-share.example` on `BGM-CTR-02`, plus `invoice-viewer-pro.example` on `HQ-LT-ACC07`), suppressing the remaining `92` benign one-off browsing domains (`0` false alarms).
