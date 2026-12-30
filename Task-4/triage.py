#!/usr/bin/env python3
"""Run the triage pipeline.

    python triage.py                      # finds the kit data next to (or above) this file, writes out/
    python triage.py --kit path/to/kit --out out
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from vulntriage import pipeline  # noqa: E402


def find_kit(start: Path) -> Path:
    for d in [start, *start.parents]:
        if (d / "sboms").is_dir() and (d / "advisories").is_dir():
            return d
    for d in [start, *start.parents]:
        candidate = d / "torodo-cyber-security-task-4"
        if (candidate / "sboms").is_dir() and (candidate / "advisories").is_dir():
            return candidate
    raise SystemExit("Could not find the kit data (sboms/ and advisories/). Use --kit.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kit", type=Path, default=None, help="folder that holds sboms/, advisories/, vex/ ...")
    ap.add_argument("--out", type=Path, default=Path("out"), help="output folder (default: out)")
    args = ap.parse_args()
    kit = args.kit or find_kit(HERE)
    args.out.mkdir(parents=True, exist_ok=True)
    summary = pipeline.run(kit, args.out)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
