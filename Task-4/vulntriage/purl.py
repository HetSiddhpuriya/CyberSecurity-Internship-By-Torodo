"""Package URLs (purl): pkg:<ecosystem>/<namespace>/<name>@<version>?<qualifiers>#<subpath>

The namespace is optional. See VULN-POLICY.md section 2 for how the namespace
is used in each ecosystem.
"""
from __future__ import annotations

from urllib.parse import unquote

from .versions import normalise_name


def parse_purl(purl: str) -> dict:
    """Split a purl into its parts.

    Returns {"ecosystem", "namespace", "name", "version"}; namespace and version
    can be None.
    """
    if not purl.startswith("pkg:"):
        raise ValueError(f"not a purl: {purl!r}")
    rest = purl[4:].split("#", 1)[0].split("?", 1)[0]
    last_slash = rest.rfind("/")
    at_idx = rest.rfind("@")
    if at_idx != -1 and at_idx > last_slash:
        path = rest[:at_idx]
        version = unquote(rest[at_idx + 1 :])
    else:
        path, version = rest, None
    ecosystem, _, path = path.partition("/")
    parts = path.split("/")
    name = unquote(parts[-1])
    namespace = unquote("/".join(parts[:-1])) or None
    return {"ecosystem": ecosystem, "namespace": namespace, "name": name, "version": version}


def package_name(p: dict) -> str:
    """The name used to match advisories (VULN-POLICY.md section 2)."""
    eco = p["ecosystem"]
    if eco == "jsreg" and p["namespace"]:
        return normalise_name(eco, f"{p['namespace']}/{p['name']}")
    return normalise_name(eco, p["name"])
