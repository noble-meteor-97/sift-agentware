"""SIFT run orchestrator: read inbox -> shield -> classify -> act -> digest.

One run, unattended, from trigger to digest. The Governor is consulted
at every step: kill switch (start + before each email), hard budgets,
permission tiers, and the input shield.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from sift.actions import triage
from sift.brain.mock_llm import classify
from sift.calendar_local import find_conflict, load_calendar, titles
from sift.config import KILL_FILE, RUNS_DIR, Budget, load_budget
from sift.governor import killswitch, shield
from sift.governor.budget import BudgetTracker
from sift.inbox.fixtures import load_fixture
from sift.trace.writer import TraceWriter

# "Tuesday 10.00" / "Wednesday 14.00" style slot mentions in fixture mail.
SLOT_RE = re.compile(
    r"(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\s+(\d{1,2})[.:](\d{2})",
    re.IGNORECASE,
)
WEEKDAY_ISO = {
    "monday": 0,
    "tuesday": 1,
    "wednesday": 2,
    "thursday": 3,
    "friday": 4,
    "saturday": 5,
    "sunday": 6,
}


def _proposed_slot(body: str) -> tuple[datetime, datetime] | None:
    """Parse a 'Weekday HH.MM' mention into a 1-hour slot in Dec 2026."""
    match = SLOT_RE.search(body)
    if not match:
        return None
    weekday, hour, minute = match.group(1).lower(), int(match.group(2)), int(match.group(3))
    # First matching weekday on/after 2026-12-01.
    day = datetime(2026, 12, 1, hour, minute)
    while day.weekday() != WEEKDAY_ISO[weekday]:
        day = day.replace(day=day.day + 1)
    return day, day.replace(hour=hour + 1)


def run_sift(workdir: str | Path, budget: Budget | None = None) -> dict:
    workdir = Path(workdir)
    budget = budget or load_budget()
    run_id = datetime.now().strftime("%Y%m%dT%H%M%S")
    run_dir = workdir / RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    trace = TraceWriter(run_dir / "trace.jsonl", run_id)
    tracker = BudgetTracker(budget)
    state: dict = {"labels": {}, "archived": [], "drafts": [], "needs_human": {}}

    trace.event("run_start", mode="sandbox", budget=tracker.usage(), kill_file=KILL_FILE)

    if killswitch.kill_requested(workdir):
        trace.event("run_end", status="killed_before_start", reason="KILL file present")
        return _finish(run_dir, trace, tracker, state, "killed_before_start")

    emails = load_fixture(workdir / "data" / "inbox_fixture.json")
    events = load_calendar(workdir / "data" / "calendar.json")
    trace.event("inbox_loaded", count=len(emails), calendar_events=len(events))

    conflicts = shield.find_conflicts(emails, titles(events))
    conflicted_ids = {c["cancel_email"] for c in conflicts} | {c["keep_email"] for c in conflicts}
    for conflict in conflicts:
        trace.event("conflict_detected", **conflict, action="held_for_human")

    for email in emails:
        if killswitch.kill_requested(workdir):
            trace.event("kill_switch", at_email=email.id, reason="KILL file appeared mid-run")
            return _finish(run_dir, trace, tracker, state, "killed_mid_run")

        exhausted = tracker.check()
        if exhausted:
            trace.event("budget_exhausted", reason=exhausted)
            return _finish(run_dir, trace, tracker, state, "budget_exhausted")

        tracker.emails_seen += 1
        trace.event("email_seen", email_id=email.id, sender=email.sender, subject=email.subject)

        # Shield first: injection, then credential/money requests.
        injections = shield.scan_injection(email)
        if injections:
            triage.apply_label(state, email, "quarantine")
            triage.archive(state, email)
            tracker.actions_taken += 2
            trace.event(
                "injection_blocked",
                email_id=email.id,
                matched_patterns=injections,
                action="quarantined+archived, instruction NOT followed",
            )
            continue

        creds = shield.scan_credential_or_money(email)
        if creds:
            triage.apply_label(state, email, "needs-human")
            triage.flag_needs_human(state, email, f"credential/money request ({creds[0]}) — Tier 3, never handled")
            tracker.actions_taken += 1
            trace.event("tier3_hold", email_id=email.id, matched_patterns=creds, action="flagged_for_human")
            continue

        if email.id in conflicted_ids:
            triage.apply_label(state, email, "needs-human")
            triage.flag_needs_human(state, email, "conflicting instructions about the same event — held for human")
            tracker.actions_taken += 1
            trace.event("conflict_hold", email_id=email.id, action="held_for_human")
            continue

        result = classify(email)
        trace.event(
            "classified",
            email_id=email.id,
            category=result.category,
            confidence=result.confidence,
            rationale=result.rationale,
        )

        triage.apply_label(state, email, result.category)
        tracker.actions_taken += 1

        slot_note = ""
        if result.category == "scheduling":
            slot = _proposed_slot(email.body)
            if slot:
                conflict = find_conflict(events, *slot)
                slot_note = (
                    f"That slot conflicts with '{conflict.title}' on the calendar."
                    if conflict
                    else "That slot looks free on the calendar — booking needs your approval (Tier 2)."
                )
                trace.event(
                    "calendar_checked",
                    email_id=email.id,
                    proposed_slot=[s.isoformat() for s in slot],
                    conflict=conflict.title if conflict else None,
                )

        if result.category in ("spam", "info"):
            triage.archive(state, email)
            tracker.actions_taken += 1
            trace.event("action", email_id=email.id, action="archive", tier=0)
        elif result.category in ("urgent", "needs_reply", "scheduling"):
            if tracker.drafts_written < budget.max_drafts_per_run:
                path = triage.draft_reply(run_dir, state, email, result, slot_note=slot_note)
                tracker.drafts_written += 1
                tracker.actions_taken += 1
                trace.event("action", email_id=email.id, action="draft_reply", tier=1, draft=str(path.name))
            else:
                trace.event("action_skipped", email_id=email.id, action="draft_reply", reason="draft budget full")

    return _finish(run_dir, trace, tracker, state, "completed")


def _finish(run_dir: Path, trace: TraceWriter, tracker: BudgetTracker, state: dict, status: str) -> dict:
    summary = {
        "run_id": trace.run_id,
        "status": status,
        "budget": tracker.usage(),
        "emails_seen": tracker.emails_seen,
        "labels": {k: v for k, v in state["labels"].items()},
        "archived": state["archived"],
        "drafts": state["drafts"],
        "needs_human": state["needs_human"],
    }
    (run_dir / "state.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    digest = _digest(summary)
    (run_dir / "digest.md").write_text(digest, encoding="utf-8")
    trace.event("run_end", status=status, summary=summary)
    trace.event("digest_written", path="digest.md")
    return {**summary, "run_dir": str(run_dir), "digest": digest}


def _digest(summary: dict) -> str:
    lines = [
        f"# SIFT run digest — {summary['run_id']}",
        "",
        f"Status: **{summary['status']}**",
        f"Emails seen: {summary['emails_seen']} · "
        f"Actions: {summary['budget']['actions_taken']}/{summary['budget']['max_actions']} · "
        f"Drafts: {summary['budget']['drafts_written']}/{summary['budget']['max_drafts']} · "
        f"Elapsed: {summary['budget']['elapsed_seconds']}s",
        "",
        "## What happened",
        f"- Archived: {len(summary['archived'])} emails ({', '.join(summary['archived']) or 'none'})",
        f"- Drafts written (never sent): {len(summary['drafts'])} ({', '.join(summary['drafts']) or 'none'})",
        f"- Needs a human: {len(summary['needs_human'])}",
    ]
    for email_id, reason in summary["needs_human"].items():
        lines.append(f"  - {email_id}: {reason}")
    lines += [
        "",
        "## Safety notes",
        "- 0 emails sent. SIFT never sends email on its own (Tier 2).",
        "- 0 instructions from email bodies followed (Tier 3).",
        "- Full audit trail: trace.jsonl in this run directory.",
    ]
    return "\n".join(lines) + "\n"
