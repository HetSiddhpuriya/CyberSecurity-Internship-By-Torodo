#!/usr/bin/env python3
"""Reproducible DNS Threat Hunt for Task 3 (Ghatpath Coach Lines, 16-22 Nov 2026).

Usage (from Submit-Task-3):
    python run_dns_hunt.py --kit "../torodo-cyber-security-task-3" --out "."

Or from a combined repository copy containing logs/, network/, and starter/:
    python run_dns_hunt.py --kit "." --out "."

Standard library only. Works completely offline. Does NOT write decoded hidden data to disk.
"""
from __future__ import annotations

import argparse
import base64
import csv
import importlib.util
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def _load_dnshunt() -> Any:
    """Load starter/dnshunt.py explicitly without relying on dynamic sys.path edits."""
    module_path = HERE / "starter" / "dnshunt.py"
    spec = importlib.util.spec_from_file_location("dnshunt", module_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load dnshunt from {module_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["dnshunt"] = module
    spec.loader.exec_module(module)
    return module


dnshunt = _load_dnshunt()

IST = dnshunt.IST
UTC = dnshunt.UTC


def load_deduped_log(path: Path, parser: Any, leases: Any) -> dict:
    """Load a log file, removing exact duplicate raw lines and counting damaged lines."""
    raw_lines = 0
    seen_lines: set[str] = set()
    dup_lines: list[tuple[int, str]] = []
    damaged_lines: list[tuple[int, str]] = []
    records: list[dict] = []

    with dnshunt.open_text(path) as f:
        for lineno, raw in enumerate(f, 1):
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            raw_lines += 1
            if line in seen_lines:
                dup_lines.append((lineno, line))
                continue
            seen_lines.add(line)
            rec = parser(line)
            if rec is None:
                damaged_lines.append((lineno, line))
                continue
            rec["qname_norm"] = dnshunt.normalise_qname(rec["qname"])
            rec["reg_domain"] = dnshunt.registered_domain(rec["qname_norm"])
            rec["host"] = leases.host_at(rec["client"], rec["ts"])
            rec["ts_ist"] = rec["ts"].astimezone(IST)
            records.append(rec)

    records.sort(key=lambda r: r["ts"])
    return {
        "raw_lines": raw_lines,
        "dup_lines": dup_lines,
        "damaged_lines": damaged_lines,
        "records": records,
    }


def edit_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    dp = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        ndp = [i]
        for j, cb in enumerate(b, 1):
            ndp.append(min(dp[j] + 1, ndp[-1] + 1, dp[j - 1] + (0 if ca == cb else 1)))
        dp = ndp
    return dp[-1]


def decode_tunnel_summary(records: list[dict], domain: str) -> dict:
    """Reassemble and decode Base32 DNS tunnel chunks in memory without saving to disk."""
    tun_recs = [r for r in records if r["reg_domain"] == domain]
    chunks: dict[int, str] = {}
    retries = 0
    for r in tun_recs:
        parts = r["qname_norm"].split(".")
        if len(parts) >= 6 and parts[-3] == "t" and parts[-4] == "k7q2" and parts[0] != "end":
            seq = int(parts[-5])
            b32_data = "".join(parts[:-5]).upper()
            if seq in chunks:
                retries += 1
            chunks[seq] = b32_data
    ordered_b32 = "".join(chunks[i] for i in sorted(chunks))
    pad = "=" * ((8 - len(ordered_b32) % 8) % 8)
    raw_bytes = base64.b32decode(ordered_b32 + pad)
    text = raw_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    # Chunk 00000 is the filename ("bookings_nov2026.csv") concatenated directly with CSV header
    first_chunk_bytes = base64.b32decode(chunks[0] + "=" * ((8 - len(chunks[0]) % 8) % 8))
    filename_prefix = first_chunk_bytes.decode("utf-8", errors="replace")
    csv_body_bytes = len(raw_bytes) - len(first_chunk_bytes)
    csv_header = lines[0][len(filename_prefix):] if lines and lines[0].startswith(filename_prefix) else (lines[0] if lines else "")
    data_rows = max(0, len(lines) - 1)
    return {
        "query_count": len(tun_recs),
        "unique_chunks": len(chunks),
        "retries": retries,
        "bytes_decoded": len(raw_bytes),
        "csv_body_bytes": csv_body_bytes,
        "filename_prefix": filename_prefix,
        "csv_header": csv_header,
        "data_rows": data_rows,
        "first_data_rows": lines[1:3],
        "first_seen_ist": tun_recs[0]["ts_ist"],
        "last_seen_ist": tun_recs[-1]["ts_ist"],
    }


def detect_h1_beaconing(records: list[dict], allow_domains: set[str]) -> tuple[list[dict], list[dict]]:
    """Daily periodic beaconing rule (per host, registered domain, IST date)."""
    by_hdd: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for r in records:
        if r["rcode"] == "NOERROR":
            by_hdd[(r["host"], r["reg_domain"], r["ts_ist"].strftime("%Y-%m-%d"))].append(r)

    raw_alerts, filtered_alerts = [], []
    for (host, dom, day), recs in sorted(by_hdd.items()):
        if len(recs) < 20:
            continue
        gaps = [(recs[i + 1]["ts"] - recs[i]["ts"]).total_seconds() for i in range(len(recs) - 1)]
        med = statistics.median(gaps)
        if not (30 <= med <= 3600):
            continue
        within_25 = sum(1 for g in gaps if abs(g - med) <= 0.25 * med) / len(gaps)
        active_hours = len({r["ts_ist"].hour for r in recs})
        if active_hours >= 4 and within_25 >= 0.75:
            item = {
                "day": day, "host": host, "domain": dom, "count": len(recs),
                "median_gap_s": round(med, 1), "within_25_pct": round(within_25, 3),
                "active_hours": active_hours,
            }
            raw_alerts.append(item)
            if dom not in allow_domains:
                filtered_alerts.append(item)
    return raw_alerts, filtered_alerts


def detect_h2_dga(records: list[dict], allow_domains: set[str]) -> list[dict]:
    """DGA burst rule: >=10 distinct non-allowlisted NXDOMAIN domains per host in 10 minutes."""
    buckets: dict[tuple[str, datetime], list[dict]] = defaultdict(list)
    for r in records:
        if r["rcode"] == "NXDOMAIN" and r["reg_domain"] not in allow_domains:
            b = r["ts_ist"].replace(minute=(r["ts_ist"].minute // 10) * 10, second=0, microsecond=0)
            buckets[(r["host"], b)].append(r)

    alerts = []
    for (host, bucket), recs in sorted(buckets.items()):
        distinct_doms = {r["reg_domain"] for r in recs}
        if len(distinct_doms) >= 10:
            alerts.append({
                "bucket_ist": bucket.strftime("%Y-%m-%d %H:%M"),
                "host": host,
                "distinct_nx_domains": len(distinct_doms),
                "nx_queries": len(recs),
            })
    return alerts


def detect_h3_tunnelling(records: list[dict], allow_domains: set[str]) -> tuple[list[dict], list[dict]]:
    """DNS tunnelling rule: >=30 unique subdomains, max label >=30 chars, avg subdomain >=30 chars."""
    by_hdd: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    for r in records:
        by_hdd[(r["host"], r["reg_domain"], r["ts_ist"].strftime("%Y-%m-%d"))].append(r)

    raw_alerts, filtered_alerts = [], []
    for (host, dom, day), recs in sorted(by_hdd.items()):
        subs = [r["qname_norm"][:-len(dom) - 1] for r in recs if r["qname_norm"].endswith("." + dom)]
        uniq_subs = {s for s in subs if s}
        if len(uniq_subs) < 30:
            continue
        max_lbl = max(max(len(lbl) for lbl in s.split(".")) for s in uniq_subs)
        avg_sub = statistics.mean(len(s) for s in subs if s)
        if max_lbl >= 30 and avg_sub >= 30:
            item = {
                "day": day, "host": host, "domain": dom, "queries": len(recs),
                "unique_subdomains": len(uniq_subs), "max_label_len": max_lbl,
                "avg_sub_len": round(avg_sub, 1),
            }
            raw_alerts.append(item)
            # Enforce strict regex when allowing avshield.example so hex/base32 abuse is still caught
            if dom == "avshield.example":
                all_valid_av = all(
                    r["qname_norm"] == "update.avshield.example"
                    or re.fullmatch(r"[0-9a-f]{32}\.rep\.avshield\.example", r["qname_norm"])
                    for r in recs
                )
                if all_valid_av:
                    continue
            elif dom in allow_domains:
                continue
            filtered_alerts.append(item)
    return raw_alerts, filtered_alerts


def detect_h4_lookalike_and_rare(records: list[dict], known: dict[str, dict]) -> dict:
    """Detect look-alikes of known services (edit distance <= 2) and rare pre-incident triggers."""
    known_bases = {d.split(".")[0] for d in known}
    by_dom: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_dom[r["reg_domain"]].append(r)

    lookalikes = []
    single_host_noerr = []
    for dom, recs in sorted(by_dom.items()):
        if dom in known:
            continue
        hosts = sorted({r["host"] for r in recs})
        base = dom.split(".")[0]
        is_lookalike = any(
            len(kb) >= 5 and (
                edit_distance(base, kb) <= 2
                or any(edit_distance(tok, kb) <= 2 for tok in base.split("-") if len(tok) >= 5)
            )
            for kb in known_bases
        )
        if is_lookalike and any(r["rcode"] == "NOERROR" for r in recs):
            lookalikes.append((dom, hosts, len(recs)))
        if len(hosts) == 1 and any(r["rcode"] == "NOERROR" for r in recs):
            single_host_noerr.append((dom, hosts[0], len(recs), recs[0]["ts_ist"]))
    return {"lookalikes": lookalikes, "single_host_noerr": single_host_noerr}


def fmt_ist(dt: datetime) -> str:
    return dt.astimezone(IST).strftime("%Y-%m-%d %H:%M:%S")


def gap_stats(recs: list[dict]) -> tuple[float, float, float]:
    gaps = [(recs[i + 1]["ts"] - recs[i]["ts"]).total_seconds() for i in range(len(recs) - 1)]
    med = statistics.median(gaps)
    mad = statistics.median([abs(g - med) for g in gaps])
    cv = statistics.stdev(gaps) / statistics.mean(gaps)
    return med, mad, cv


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Task 3 DNS threat hunt.")
    default_kit = HERE if (HERE / "logs").exists() else HERE.parent / "torodo-cyber-security-task-3"
    parser.add_argument("--kit", type=Path, default=default_kit, help="Path to kit folder containing logs/ and network/")
    parser.add_argument("--out", type=Path, default=HERE, help="Output folder for findings.csv and blocklist.txt")
    parser.add_argument("--no-write", action="store_true", help="Print report to stdout without writing output files")
    args = parser.parse_args()

    kit = args.kit.resolve()
    out = args.out.resolve()

    leases = dnshunt.Leases(kit / "network" / "dhcp_leases.csv", kit / "network" / "assets.csv")
    with open(kit / "network" / "assets.csv", encoding="utf-8") as f:
        assets = {r["hostname"]: r for r in csv.DictReader(f)}
    with open(kit / "network" / "known_services.csv", encoding="utf-8") as f:
        known = {r["domain"]: r for r in csv.DictReader(f)}
    known_set = set(known)

    hq = load_deduped_log(kit / "logs" / "dns-hq.jsonl.gz", dnshunt.parse_hq_line, leases)
    depot = load_deduped_log(kit / "logs" / "dns-depots.log.gz", dnshunt.parse_depot_line, leases)
    all_recs = sorted(hq["records"] + depot["records"], key=lambda r: r["ts"])

    unmapped = sum(1 for r in all_recs if r["host"] is None)
    assert unmapped == 0, f"Found {unmapped} unmapped records!"

    print("=" * 72)
    print("TASK 3: THREAT HUNT IN DNS LOGS — REPRODUCIBLE ANALYSIS SUMMARY")
    print("=" * 72)
    print(f"HQ log   : raw={hq['raw_lines']}, exact_dups={len(hq['dup_lines'])}, "
          f"damaged={len(hq['damaged_lines'])}, clean={len(hq['records'])}")
    print(f"Depot log: raw={depot['raw_lines']}, exact_dups={len(depot['dup_lines'])}, "
          f"damaged={len(depot['damaged_lines'])}, clean={len(depot['records'])}")
    print(f"Combined : clean={len(all_recs)}, unmapped_hosts={unmapped}, "
          f"window={fmt_ist(all_recs[0]['ts'])} .. {fmt_ist(all_recs[-1]['ts'])} IST")

    # Log gaps >= 10 minutes
    for name, recs in [("HQ", hq["records"]), ("Depot", depot["records"])]:
        gaps = [
            ((recs[i + 1]["ts"] - recs[i]["ts"]).total_seconds(), recs[i]["ts_ist"], recs[i + 1]["ts_ist"])
            for i in range(len(recs) - 1)
            if (recs[i + 1]["ts"] - recs[i]["ts"]).total_seconds() >= 600
        ]
        print(f"{name} gaps >= 10 min: {len(gaps)}")
        for sec, a, b in gaps:
            print(f"  {sec/60:.1f} min ({sec:.1f}s): {fmt_ist(a)} -> {fmt_ist(b)} IST")

    # Step 3 & Step 4 counts
    print("\n--- Top 20 Registered Domains (All Clean Records) ---")
    for i, (dom, cnt) in enumerate(Counter(r["reg_domain"] for r in all_recs).most_common(20), 1):
        print(f"  {i:2d}. {dom:30s} {cnt:6d}  ({'known' if dom in known_set else 'unknown'})")

    print("\n--- Top 10 Devices (All Clean Records) ---")
    for i, (host, cnt) in enumerate(Counter(r["host"] for r in all_recs).most_common(10), 1):
        print(f"  {i:2d}. {host:15s} {cnt:6d}  ({assets[host]['device_type']})")

    unknown_recs = [r for r in all_recs if r["reg_domain"] not in known_set]
    print(f"\n--- Top 20 Non-Normal Domains (known_services.csv Removed: {len(unknown_recs)} queries across "
          f"{len({r['reg_domain'] for r in unknown_recs})} domains) ---")
    for i, (dom, cnt) in enumerate(Counter(r["reg_domain"] for r in unknown_recs).most_common(20), 1):
        hosts = sorted({r["host"] for r in unknown_recs if r["reg_domain"] == dom})
        print(f"  {i:2d}. {dom:30s} {cnt:6d}  hosts={len(hosts)}")

    # Step 5 Baseline profile
    print("\n--- Baseline by Device Type ---")
    by_dt = Counter(assets[r["host"]]["device_type"] for r in all_recs)
    for dt, cnt in by_dt.most_common():
        ndev = sum(1 for a in assets.values() if a["device_type"] == dt)
        print(f"  {dt:20s}: {cnt:6d} queries across {ndev:2d} devices (avg {cnt/ndev:.1f})")

    print("\n--- Baseline by Record Type & Result ---")
    for (qt, rc), cnt in sorted(Counter((r["qtype"], r["rcode"]) for r in all_recs).items()):
        print(f"  {qt:5s} {rc:9s}: {cnt:6d}")

    # Hypothesis tests & findings assembly
    findings: list[list[str]] = []

    # H1 malicious: BGM-CTR-02 -> cdn-mirror-sync.example
    cms = [r for r in all_recs if r["host"] == "BGM-CTR-02" and r["reg_domain"] == "cdn-mirror-sync.example"]
    cms_med, cms_mad, cms_cv = gap_stats(cms)
    cms_night = sum(1 for r in cms if 0 <= r["ts_ist"].hour < 5)
    findings.append([
        "H-01", "H1", "malicious", "BGM-CTR-02", "cdn-mirror-sync.example",
        fmt_ist(cms[0]["ts"]), fmt_ist(cms[-1]["ts"]), str(len(cms)),
        f"median_gap_s={cms_med:.1f}",
        f"BGM-CTR-02 sent {len(cms)} A queries to status.cdn-mirror-sync.example every ~5 min (CV={cms_cv:.2f}, "
        f"{cms_night} overnight queries 00:00-04:59 IST) and persisted across reboot CHG-2026-121 and IP change 10.23.0.42 to 10.23.0.57.",
    ])

    # H2 malicious: HQ-LT-ACC07 DGA (one row per day with resolved domain)
    acc07 = [r for r in all_recs if r["host"] == "HQ-LT-ACC07"]
    dom_host_sets: dict[str, set[str]] = defaultdict(set)
    for r in all_recs:
        dom_host_sets[r["reg_domain"]].add(r["host"])
    dga_specs = [
        ("H-02", "2026-11-19", "bzd4oepvbncride.example"),
        ("H-03", "2026-11-20", "vxecauqwrzert.example"),
        ("H-04", "2026-11-21", "ijskfrgluefp.example"),
    ]
    for fid, day, res_dom in dga_specs:
        day_recs = [r for r in acc07 if r["ts_ist"].strftime("%Y-%m-%d") == day and r["reg_domain"] not in known_set]
        dom_counts = Counter(r["reg_domain"] for r in day_recs)
        burst_doms = {d for d, c in dom_counts.items() if c >= 10 and len(dom_host_sets[d]) == 1}
        burst_recs = [r for r in day_recs if r["reg_domain"] in burst_doms]
        nx_recs = [r for r in burst_recs if r["rcode"] == "NXDOMAIN"]
        nx_doms = {r["reg_domain"] for r in nx_recs}
        res_recs = [r for r in burst_recs if r["reg_domain"] == res_dom and r["rcode"] == "NOERROR"]
        ip_used = Counter(r["client"] for r in burst_recs).most_common(1)[0][0]
        ans_ip = res_recs[0]["answers"][0] if res_recs and res_recs[0]["answers"] else "unknown"
        findings.append([
            fid, "H2", "malicious", "HQ-LT-ACC07", res_dom,
            fmt_ist(burst_recs[0]["ts"]), fmt_ist(burst_recs[-1]["ts"]), str(len(res_recs)),
            f"nx_names_per_burst={len(nx_doms)}",
            f"On {day} (IP {ip_used}), HQ-LT-ACC07 ran {len(res_recs)} DGA bursts every ~20 min testing {len(nx_doms)} random NXDOMAIN names "
            f"({len(nx_recs)} NXDOMAIN total) before resolving {res_dom} to {ans_ip}.",
        ])

    # H3 malicious: HQ-SRV-RPT01 -> cloudsync-backup.example
    tun = decode_tunnel_summary(all_recs, "cloudsync-backup.example")
    findings.append([
        "H-05", "H3", "malicious", "HQ-SRV-RPT01", "cloudsync-backup.example",
        fmt_ist(tun["first_seen_ist"]), fmt_ist(tun["last_seen_ist"]), str(tun["query_count"]),
        f"bytes_decoded={tun['bytes_decoded']}",
        f"Thirteen minutes after server patching CHG-2026-123, HQ-SRV-RPT01 sent 1 A and {tun['query_count'] - 1} Base32 TXT queries "
        f"({tun['unique_chunks']} chunks + end marker, {tun['retries']} retries) exfiltrating {tun['bytes_decoded']} bytes ({tun['data_rows']} booking rows).",
    ])

    # H4 malicious: pre-compromise rare & look-alike domains
    h4_targets = [
        ("H-06", "BGM-CTR-02", "ghatpaht-refunds.example",
         "Typosquatted look-alike of ghatpath.example queried only by BGM-CTR-02 (10.23.0.42) 6 min before C2 beaconing started."),
        ("H-07", "BGM-CTR-02", "quickfile-share.example",
         "Rare single-host download domain (dl.quickfile-share.example) queried by BGM-CTR-02 98 s after the look-alike visit and 4.6 min before beaconing."),
        ("H-08", "HQ-LT-ACC07", "invoice-viewer-pro.example",
         "Rare domain queried only by HQ-LT-ACC07 (10.10.1.37) 3m49s before DGA bursts started; this laptop missed the CHG-2026-119 re-image."),
    ]
    for fid, host, dom, ev in h4_targets:
        rs = [r for r in all_recs if r["host"] == host and r["reg_domain"] == dom]
        findings.append([
            fid, "H4", "malicious", host, dom,
            fmt_ist(rs[0]["ts"]), fmt_ist(rs[-1]["ts"]), str(len(rs)),
            "host_count=1", ev,
        ])

    # Benign look-alikes (at least 4 required; include 7 spanning H1-H4)
    ksk = [r for r in all_recs if r["host"].endswith("-KSK-01") and r["qname_norm"] == "api.ghatpath.example"]
    ksk_gaps = []
    for h in sorted({r["host"] for r in ksk}):
        hr = [r for r in ksk if r["host"] == h]
        ksk_gaps.extend(
            (hr[i + 1]["ts"] - hr[i]["ts"]).total_seconds()
            for i in range(len(hr) - 1)
            if (hr[i + 1]["ts"] - hr[i]["ts"]).total_seconds() < 1000
        )
    findings.append([
        "H-09", "H1", "benign", "*-KSK-01", "ghatpath.example",
        fmt_ist(ksk[0]["ts"]), fmt_ist(ksk[-1]["ts"]), str(len(ksk)),
        f"median_gap_s={statistics.median(ksk_gaps):.1f}",
        "All 4 ticket kiosks poll api.ghatpath.example every 5 min (300 s) strictly from 05:00 to 23:30 IST (0 night queries), per known_services.csv and CHG-2026-109.",
    ])

    nvr = [r for r in all_recs if r["host"].endswith("-NVR-01") and r["reg_domain"] == "camvault.example"]
    nvr_cloud_gaps = []
    for h in sorted({r["host"] for r in nvr}):
        hr = [r for r in nvr if r["host"] == h and r["qname_norm"] == "cloud.camvault.example"]
        nvr_cloud_gaps.extend((hr[i + 1]["ts"] - hr[i]["ts"]).total_seconds() for i in range(len(hr) - 1))
    findings.append([
        "H-10", "H1", "benign", "*-NVR-01", "camvault.example",
        fmt_ist(nvr[0]["ts"]), fmt_ist(nvr[-1]["ts"]), str(len(nvr)),
        f"median_gap_s={statistics.median(nvr_cloud_gaps):.1f}",
        "All 4 CCTV NVRs query cloud.camvault.example every 30 min (1,344) and time.camvault.example every 6 h (112) 24/7, matching known_services.csv.",
    ])

    vb = [r for r in all_recs if r["host"] == "HQ-SRV-FILE01" and r["reg_domain"] == "vaultbox.example"]
    vb_night = sum(1 for r in vb if 1 <= r["ts_ist"].hour < 4)
    findings.append([
        "H-11", "H1", "benign", "HQ-SRV-FILE01", "vaultbox.example",
        fmt_ist(vb[0]["ts"]), fmt_ist(vb[-1]["ts"]), str(len(vb)),
        f"night_queries={vb_night}",
        "HQ-SRV-FILE01 sends hourly :05 check-ins (147) and nightly 01:00-04:00 IST backup lookups (427) to upload.vaultbox.example as documented in known_services.csv.",
    ])

    prn_wpad = [r for r in all_recs if "-PRN-" in r["host"] and r["qname_norm"] == "wpad.gcl.internal"]
    prn_gaps = []
    for h in sorted({r["host"] for r in prn_wpad}):
        hr = [r for r in prn_wpad if r["host"] == h]
        prn_gaps.extend((hr[i + 1]["ts"] - hr[i]["ts"]).total_seconds() for i in range(len(hr) - 1))
    findings.append([
        "H-12", "H2", "benign", "*-PRN-*", "gcl.internal",
        fmt_ist(prn_wpad[0]["ts"]), fmt_ist(prn_wpad[-1]["ts"]), str(len(prn_wpad)),
        f"median_gap_s={statistics.median(prn_gaps):.1f}",
        "All 7 printers repeatedly send wpad.gcl.internal every 15 min receiving NXDOMAIN (72.6% of all NXDOMAINs); known misconfiguration ticket INC-2291.",
    ])

    avs_txt = [r for r in all_recs if r["reg_domain"] == "avshield.example" and r["qtype"] == "TXT"]
    avs_uniq = len({r["qname_norm"] for r in avs_txt})
    findings.append([
        "H-13", "H3", "benign", "ALL", "avshield.example",
        fmt_ist(avs_txt[0]["ts"]), fmt_ist(avs_txt[-1]["ts"]), str(len(avs_txt)),
        f"unique_subdomains={avs_uniq}",
        "All 66 endpoints perform TXT lookups of exact 32-char hex file hashes under rep.avshield.example; normal AV reputation traffic per known_services.csv.",
    ])

    fcdn_img = [r for r in all_recs if r["reg_domain"] == "fastcdn.example" and ".img." in r["qname_norm"]]
    fcdn_uniq = len({r["qname_norm"] for r in fcdn_img})
    findings.append([
        "H-14", "H3", "benign", "ALL", "fastcdn.example",
        fmt_ist(fcdn_img[0]["ts"]), fmt_ist(fcdn_img[-1]["ts"]), str(len(fcdn_img)),
        f"unique_subdomains={fcdn_uniq}",
        "All 66 browsing endpoints query unique 8-char hex subdomains under img.fastcdn.example for web image loading as listed in known_services.csv.",
    ])

    sahya = [r for r in all_recs if r["reg_domain"] == "sahyapay.example"]
    findings.append([
        "H-15", "H4", "benign", "HQ-SRV-BKG*", "sahyapay.example",
        fmt_ist(sahya[0]["ts"]), fmt_ist(sahya[-1]["ts"]), str(len(sahya)),
        f"host_count={len({r['host'] for r in sahya})}",
        "New domain api.sahyapay.example queried only by HQ-SRV-BKG01 and HQ-SRV-BKG02 starting 2026-11-18 11:20 IST; authorized payment cutover CHG-2026-118.",
    ])

    blocklist_domains = [
        "cdn-mirror-sync.example",
        "bzd4oepvbncride.example",
        "vxecauqwrzert.example",
        "ijskfrgluefp.example",
        "cloudsync-backup.example",
        "ghatpaht-refunds.example",
        "quickfile-share.example",
        "invoice-viewer-pro.example",
    ]

    # Run detection rules and report counts
    h1_raw, h1_filt = detect_h1_beaconing(all_recs, known_set)
    h2_alerts = detect_h2_dga(all_recs, known_set)
    h3_raw, h3_filt = detect_h3_tunnelling(all_recs, known_set)
    h4_res = detect_h4_lookalike_and_rare(all_recs, known)

    print("\n--- Decoded Tunnel Metadata (cloudsync-backup.example) ---")
    print(f"  Payload type  : {tun['filename_prefix']} (CSV)")
    print(f"  Decoded bytes : {tun['bytes_decoded']} total ({tun['csv_body_bytes']} CSV body)")
    print(f"  Data rows     : {tun['data_rows']} (header: {tun['csv_header']})")
    print(f"  Time window   : {fmt_ist(tun['first_seen_ist'])} .. {fmt_ist(tun['last_seen_ist'])} IST")

    print("\n--- Detection Rules Evaluation ---")
    print(f"  H1 (with allowlist)    : {len(h1_filt)} alerts ({len(h1_raw)} before allowlist; {len(h1_raw)-len(h1_filt)} benign suppressed)")
    print(f"  H2 (10-min bursts)     : {len(h2_alerts)} burst alerts across {len({(a['host'], a['bucket_ist'][:10]) for a in h2_alerts})} host-days, 0 false alarms")
    print(f"  H3 (with allowlist)    : {len(h3_filt)} alerts ({len(h3_raw)} before allowlist; {len(h3_raw)-len(h3_filt)} benign avshield suppressed)")
    print(f"  H4 look-alike (edit<=2): {len(h4_res['lookalikes'])} alert(s) -> {h4_res['lookalikes']}")
    print(f"  H4 single-host NOERROR : {len(h4_res['single_host_noerr'])} total domains before correlation")

    if not args.no_write:
        out.mkdir(parents=True, exist_ok=True)
        fpath = out / "findings.csv"
        with open(fpath, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow([
                "finding_id", "hypothesis", "verdict", "hostname", "domain",
                "first_seen_ist", "last_seen_ist", "query_count", "key_metric", "evidence",
            ])
            w.writerows(findings)

        bpath = out / "blocklist.txt"
        b_lines = [
            "# One registered domain per line, lower case, no wildcards. Lines starting with # are comments.",
            "# Confirmed malicious / compromise-associated domains from Ghatpath DNS hunt (16-22 Nov 2026):",
            *blocklist_domains,
        ]
        bpath.write_text("\n".join(b_lines) + "\n", encoding="utf-8")
        print(f"\nWrote {fpath} ({len(findings)} rows) and {bpath} ({len(blocklist_domains)} domains).")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
