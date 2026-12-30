"""Read CycloneDX 1.5 JSON SBOMs."""
from __future__ import annotations

import json
from pathlib import Path


def app_name(doc: dict) -> str:
    return doc["metadata"]["component"]["name"]


def _walk_components(items: list[dict], out: list[dict]) -> None:
    for c in items:
        out.append({
            "bom_ref": c.get("bom-ref"),
            "name": c.get("name"),
            "version": c.get("version"),
            "purl": c.get("purl"),
        })
        nested = c.get("components")
        if nested:
            _walk_components(nested, out)


def load_components(path: Path) -> tuple[str, list[dict]]:
    """Return (app name, list of components) for one SBOM file.

    Recursively reads nested CycloneDX components at any depth.
    Each component is {"bom_ref", "name", "version", "purl"}; version is None
    when the SBOM does not give one.
    """
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out: list[dict] = []
    _walk_components(doc.get("components", []), out)
    return app_name(doc), out
