"""Kill switch, way 1 of 3: a `KILL` file in the working directory.

The runner checks for the file before the run starts and before every
email is processed, so a run stops mid-flight, safely. Way 2 is the CLI
(`python main.py kill`); way 3 is the dashboard button (day 2).
"""
from __future__ import annotations

from pathlib import Path


def kill_requested(workdir: str | Path) -> bool:
    return (Path(workdir) / "KILL").exists()


def arm_kill(workdir: str | Path) -> Path:
    """Create the KILL file. Any running or future run stops ASAP."""
    path = Path(workdir) / "KILL"
    path.write_text(
        "SIFT kill switch armed. Delete this file to allow runs again.\n",
        encoding="utf-8",
    )
    return path


def disarm_kill(workdir: str | Path) -> bool:
    path = Path(workdir) / "KILL"
    if path.exists():
        path.unlink()
        return True
    return False
