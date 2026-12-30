"""Shared paths for the tests. Works when starter/ is inside the kit, after
you move its contents to the root of your repository, or when Submit-Task-4 sits
alongside torodo-cyber-security-task-4."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DATA = Path(__file__).resolve().parent / "data"
KIT = next((d for d in [ROOT, *ROOT.parents] if (d / "sboms").is_dir() and (d / "advisories").is_dir()), None)
if KIT is None:
    KIT = next(
        (
            d / "torodo-cyber-security-task-4"
            for d in [ROOT, *ROOT.parents]
            if (d / "torodo-cyber-security-task-4" / "sboms").is_dir()
            and (d / "torodo-cyber-security-task-4" / "advisories").is_dir()
        ),
        None,
    )
