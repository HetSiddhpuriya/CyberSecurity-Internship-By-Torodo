"""Helpers for the Ghatpath DNS hunt (Torodo Cyber Security, Task 3).

Python 3.9+ standard library only. Some functions are complete; the ones
marked TODO are yours to write. Run the tests from your repository folder:

    python starter/test_dnshunt.py -v

Every record produced by the parsers has the same shape:

    {"ts": <timezone-aware datetime>, "client": "10.10.1.189",
     "qname": "static.fastcdn.example", "qtype": "A", "rcode": "NOERROR",
     "answers": [...], "resp_len": 78, "source": "hq" or "depot"}
"""
from __future__ import annotations

import csv
import gzip
import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator, Optional

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))


def open_text(path):
    """Open a .gz or plain text file for reading as UTF-8 text."""
    path = str(path)
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, encoding="utf-8")


def parse_hq_line(line: str) -> Optional[dict]:
    """Parse one line of logs/dns-hq.jsonl.gz. Returns None for a damaged line."""
    try:
        r = json.loads(line)
        ts = datetime.strptime(r["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
        return {"ts": ts, "client": r["client"], "qname": r["qname"], "qtype": r["qtype"],
                "rcode": r["rcode"], "answers": list(r.get("answers", [])), "resp_len": int(r["resp_len"]),
                "source": "hq"}
    except (ValueError, KeyError, TypeError):
        return None


def parse_depot_line(line: str) -> Optional[dict]:
    """Parse one line of logs/dns-depots.log.gz. Returns None for a damaged line."""
    parts = line.strip().split()
    if len(parts) < 8:
        return None
    ts_str = f"{parts[0]} {parts[1]}"
    try:
        try:
            ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST)
        except ValueError:
            ts = datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S").replace(tzinfo=IST)
        fields: dict[str, str] = {}
        for token in parts[2:]:
            k, sep, v = token.partition("=")
            if not sep or not k or not v:
                return None
            fields[k] = v
        required = ("client", "qtype", "qname", "rcode", "ancount", "resp_len")
        if any(k not in fields for k in required):
            return None
        return {
            "ts": ts,
            "client": fields["client"],
            "qname": fields["qname"],
            "qtype": fields["qtype"],
            "rcode": fields["rcode"],
            "answers": [],
            "ancount": int(fields["ancount"]),
            "resp_len": int(fields["resp_len"]),
            "source": "depot",
        }
    except (ValueError, KeyError, TypeError):
        return None


def read_log(path, parser: Callable[[str], Optional[dict]]) -> tuple[list[dict], int]:
    """Read a whole log with the given parser. Returns (records, number_of_damaged_lines)."""
    records, damaged = [], 0
    with open_text(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            rec = parser(line)
            if rec is None:
                damaged += 1
            else:
                records.append(rec)
    return records, damaged


def normalise_qname(qname: str) -> str:
    """Return the DNS name lowercased and without any trailing dot."""
    return qname.strip().rstrip(".").lower()


def registered_domain(qname: str) -> str:
    """Last two labels of a (normalised) name: 'img.fastcdn.example' -> 'fastcdn.example'.

    This shortcut is only correct for this sanitised data set (every public name ends
    in .example and internal names in .gcl.internal). Real data needs a public-suffix list.
    """
    parts = qname.rstrip(".").lower().split(".")
    return ".".join(parts[-2:])


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character. Random-looking strings score high."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


class Leases:
    """Answers the question: which device had this IP address at this moment?"""

    def __init__(self, leases_csv, assets_csv):
        self.static: dict[str, str] = {}
        self.leases: dict[str, list[tuple[datetime, datetime, str]]] = {}
        with open(assets_csv, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["ip_assignment"] == "static" and r["static_ip"]:
                    self.static[r["static_ip"]] = r["hostname"]
        with open(leases_csv, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                s = datetime.strptime(r["lease_start_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                e = datetime.strptime(r["lease_end_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                self.leases.setdefault(r["ip"], []).append((s, e, r["hostname"]))

    def host_at(self, ip: str, ts: datetime) -> Optional[str]:
        """Return the hostname that held `ip` at time `ts`, or None."""
        if ip in self.static:
            return self.static[ip]
        if ts.tzinfo is None:
            raise ValueError("ts must be timezone-aware")
        for start, end, hostname in self.leases.get(ip, ()):
            if start <= ts < end:
                return hostname
        return None
