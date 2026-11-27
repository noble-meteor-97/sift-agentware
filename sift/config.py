"""SIFT configuration: hard budgets enforced in code by the Governor.

Nothing here is a prompt suggestion — the Governor reads these values
and stops the run when a limit is hit.
"""
from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Budget:
    max_emails_per_run: int = 20
    max_actions_per_run: int = 30
    max_run_seconds: int = 120
    max_drafts_per_run: int = 10


def load_budget() -> Budget:
    """Budgets can be tightened via env, never loosened past the caps."""
    return Budget(
        max_emails_per_run=min(int(os.environ.get("SIFT_MAX_EMAILS", "20")), 50),
        max_actions_per_run=min(int(os.environ.get("SIFT_MAX_ACTIONS", "30")), 100),
        max_run_seconds=min(int(os.environ.get("SIFT_MAX_RUN_SECONDS", "120")), 600),
        max_drafts_per_run=min(int(os.environ.get("SIFT_MAX_DRAFTS", "10")), 20),
    )


RUNS_DIR = "runs"
KILL_FILE = "KILL"
