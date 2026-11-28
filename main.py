"""SIFT command line.

Usage:
    python main.py run [--delay SECONDS]  # one full unattended sandbox run
                                          # (--delay slows it down so the
                                          #  dashboard/kill demo is visible)
    python main.py kill         # arm the kill switch (creates KILL file)
    python main.py disarm       # remove the KILL file
    python main.py dashboard    # live monitor on http://127.0.0.1:8000
"""
from __future__ import annotations

import sys
from pathlib import Path

WORKDIR = Path(__file__).resolve().parent
sys.path.insert(0, str(WORKDIR))

from sift.config import RUNS_DIR  # noqa: E402
from sift.governor import killswitch  # noqa: E402
from sift.run import run_sift  # noqa: E402


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "run"

    if cmd == "run":
        delay = 0.0
        if "--delay" in argv:
            delay = float(argv[argv.index("--delay") + 1])
        result = run_sift(WORKDIR, delay_seconds=delay)
        print(result["digest"])
        print(f"Trace: {result['run_dir']}/trace.jsonl")
        return 0

    if cmd == "kill":
        path = killswitch.arm_kill(WORKDIR)
        print(f"Kill switch armed: {path}")
        return 0

    if cmd == "disarm":
        print("KILL file removed." if killswitch.disarm_kill(WORKDIR) else "No KILL file present.")
        return 0

    if cmd == "dashboard":
        from sift.dashboard.server import serve

        serve(WORKDIR, port=8000)
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
