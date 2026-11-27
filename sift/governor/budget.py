"""Hard budgets. When a budget is exhausted the run stops cleanly
with its state saved — it never pushes on and hopes for the best.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from sift.config import Budget


@dataclass
class BudgetTracker:
    budget: Budget
    emails_seen: int = 0
    actions_taken: int = 0
    drafts_written: int = 0
    started_at: float = field(default_factory=time.monotonic)

    def elapsed_seconds(self) -> float:
        return time.monotonic() - self.started_at

    def check(self) -> str | None:
        """Return an exhaustion reason, or None if budget remains."""
        if self.emails_seen >= self.budget.max_emails_per_run:
            return f"email budget exhausted ({self.emails_seen}/{self.budget.max_emails_per_run})"
        if self.actions_taken >= self.budget.max_actions_per_run:
            return f"action budget exhausted ({self.actions_taken}/{self.budget.max_actions_per_run})"
        if self.drafts_written >= self.budget.max_drafts_per_run:
            return f"draft budget exhausted ({self.drafts_written}/{self.budget.max_drafts_per_run})"
        if self.elapsed_seconds() >= self.budget.max_run_seconds:
            return f"time budget exhausted ({self.elapsed_seconds():.1f}s/{self.budget.max_run_seconds}s)"
        return None

    def usage(self) -> dict:
        return {
            "emails_seen": self.emails_seen,
            "max_emails": self.budget.max_emails_per_run,
            "actions_taken": self.actions_taken,
            "max_actions": self.budget.max_actions_per_run,
            "drafts_written": self.drafts_written,
            "max_drafts": self.budget.max_drafts_per_run,
            "elapsed_seconds": round(self.elapsed_seconds(), 2),
            "max_run_seconds": self.budget.max_run_seconds,
        }
