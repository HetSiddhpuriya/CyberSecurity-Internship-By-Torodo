"""Load the two advisory feeds into one shape.

Every advisory becomes a dict:
    {"id", "source": "OPA"|"SEC", "ecosystem", "package", "aliases": [..],
     "withdrawn": bool, "vector": str|None,
     "ranges": [{"introduced", "fixed", "last_affected"}, ...],   # fixed / last_affected may be None
     "versions": [..]}
"""
from __future__ import annotations

import csv
import json
from pathlib import Path


def load_opa(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for rec in doc["advisories"]:
        for aff in rec["affected"]:
            ranges = []
            for rg in aff.get("ranges", []):
                cur = None
                for event in rg["events"]:
                    if "introduced" in event:
                        if cur is not None:
                            ranges.append(cur)
                        cur = {"introduced": event["introduced"], "fixed": None, "last_affected": None}
                    else:
                        if cur is None:
                            cur = {"introduced": "0", "fixed": None, "last_affected": None}
                        cur.update(event)
                        if "fixed" in event or "last_affected" in event:
                            ranges.append(cur)
                            cur = None
                if cur is not None:
                    ranges.append(cur)
            vector = None
            for sev in rec.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    vector = sev["score"]
            out.append({
                "id": rec["id"],
                "source": "OPA",
                "ecosystem": aff["package"]["ecosystem"],
                "package": aff["package"]["name"],
                "aliases": list(rec.get("aliases", [])),
                "withdrawn": bool(rec.get("withdrawn")),
                "vector": vector,
                "ranges": ranges,
                "versions": list(aff.get("versions", [])),
            })
    return out


def load_sec(path: Path) -> list[dict]:
    """sec-bulletins.csv: one row per range; a bulletin can have several rows."""
    by_id: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            bid = row["bulletin_id"].strip()
            aliases = [a.strip() for a in row.get("aliases", "").split(";") if a.strip()]
            withdrawn = row.get("status", "").strip().lower() == "withdrawn"
            vector = row.get("cvss_vector", "").strip() or None
            rng = {
                "introduced": row.get("introduced", "").strip() or "0",
                "fixed": row.get("fixed", "").strip() or None,
                "last_affected": row.get("last_affected", "").strip() or None,
            }
            if bid not in by_id:
                by_id[bid] = {
                    "id": bid,
                    "source": "SEC",
                    "ecosystem": row["ecosystem"].strip(),
                    "package": row["package"].strip(),
                    "aliases": list(dict.fromkeys(aliases)),
                    "withdrawn": withdrawn,
                    "vector": vector,
                    "ranges": [rng],
                    "versions": [],
                }
            else:
                rec = by_id[bid]
                rec["ranges"].append(rng)
                rec["withdrawn"] = rec["withdrawn"] or withdrawn
                if rec["vector"] is None and vector is not None:
                    rec["vector"] = vector
                for al in aliases:
                    if al not in rec["aliases"]:
                        rec["aliases"].append(al)
    return list(by_id.values())


def _primary_id(group_ids: list[str]) -> str:
    opa = sorted(x for x in group_ids if x.startswith("OPA-"))
    if opa:
        return opa[0]
    sec = sorted(x for x in group_ids if x.startswith("SEC-"))
    if sec:
        return sec[0]
    return sorted(group_ids)[0]


def alias_groups(advisories: list[dict]) -> dict[str, list[str]]:
    """Return {primary_id: [every id in the group]} (VULN-POLICY.md section 3).

    Remember: groups can be chains, and can contain IDs that have no record.
    """
    adj: dict[str, set[str]] = {}
    for adv in advisories:
        aid = adv["id"]
        adj.setdefault(aid, set())
        for al in adv.get("aliases", []):
            adj[aid].add(al)
            adj.setdefault(al, set()).add(aid)

    groups: dict[str, list[str]] = {}
    visited: set[str] = set()
    for start in adj:
        if start in visited:
            continue
        comp: list[str] = []
        stack = [start]
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            comp.append(cur)
            stack.extend(adj[cur] - visited)
        comp.sort()
        groups[_primary_id(comp)] = comp
    return groups
