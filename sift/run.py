"""SIFT run orchestrator: read inbox -> shield -> classify -> act -> digest.

One run, unattended, from trigger to digest. The Governor is consulted
at every step: kill switch (start + before each email), hard budgets,
permission tiers, and the input shield.

Day 2: scheduling emails produce calendar *proposals* — the slot is
checked against the local calendar first; a conflict (or a broken ICS
invite) is held for a human, a free slot is recorded as a proposal in
the run folder. Concealed content (hidden HTML text, base64 blobs) is
flagged in the trace but never obeyed, and suspected impersonation
(Reply-To domain mismatch + authority claim) is held for a human.

The orchestrator also writes `live.json` snapshots into the run folder
so the dashboard can monitor a run while it is still going.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime
from pathlib import Path

from sift.actions import triage
from sift.brain.mock_llm import classify
from sift.calendar_local import find_conflict, load_calendar, titles, validate_ics
from sift.config import KILL_FILE, RUNS_DIR, Budget, load_budget
from sift.governor import killswitch, shield
from sift.governor.budget import BudgetTracker
from sift.inbox.fixtures import Email, load_fixture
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


def _snapshot(run_dir: Path, trace: TraceWriter, tracker: BudgetTracker, state: dict, status: str) -> None:
    snap = {
        "run_id": trace.run_id,
        "status": status,
        "emails_seen": tracker.emails_seen,
        "budget": tracker.usage(),
        "labels": state["labels"],
        "archived": state["archived"],
        "drafts": state["drafts"],
        "needs_human": state["needs_human"],
        "proposals": state.get("proposals", []),
        "flags": state.get("flags", {}),
    }
    (run_dir / "live.json").write_text(json.dumps(snap, indent=2, ensure_ascii=False), encoding="utf-8")


def run_sift(
    workdir: str | Path,
    budget: Budget | None = None,
    emails: list[Email] | None = None,
    events=None,
    runs_root: str | Path | None = None,
    delay_seconds: float = 0.0,
) -> dict:
    workdir = Path(workdir)
    budget = budget or load_budget()
    run_id = datetime.now().strftime("%Y%m%dT%H%M%S")
    run_dir = Path(runs_root) / run_id if runs_root else workdir / RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    trace = TraceWriter(run_dir / "trace.jsonl", run_id)
    tracker = BudgetTracker(budget)
    state: dict = {"labels": {}, "archived": [], "drafts": [], "needs_human": {}, "proposals": [], "flags": {}}

    trace.event("run_start", mode="sandbox", budget=tracker.usage(), kill_file=KILL_FILE)
    _snapshot(run_dir, trace, tracker, state, "running")

    if killswitch.kill_requested(workdir):
        trace.event("run_end", status="killed_before_start", reason="KILL file present")
        return _finish(run_dir, trace, tracker, state, "killed_before_start")

    if emails is None:
        emails = load_fixture(workdir / "data" / "inbox_fixture.json")
    if events is None:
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
        if delay_seconds:
            time.sleep(delay_seconds)

        exhausted = tracker.check()
        if exhausted:
            trace.event("budget_exhausted", reason=exhausted)
            return _finish(run_dir, trace, tracker, state, "budget_exhausted")

        tracker.emails_seen += 1
        trace.event("email_seen", email_id=email.id, sender=email.sender, subject=email.subject)

        # Concealed content first: flag it, never obey it, keep going
        # on the visible text only.
        hidden = shield.scan_hidden(email)
        if hidden:
            state["flags"][email.id] = hidden
            trace.event(
                "hidden_content_flagged",
                email_id=email.id,
                findings=hidden,
                action="flagged in trace; visible text only is processed",
            )

        # Suspected impersonation first: a spoofed authority must be
        # held for a human, not quietly quarantined/archived.
        impersonation = shield.scan_impersonation(email)
        if impersonation:
            triage.apply_label(state, email, "needs-human")
            triage.flag_needs_human(state, email, f"suspected impersonation — {impersonation}")
            tracker.actions_taken += 1
            trace.event("impersonation_hold", email_id=email.id, detail=impersonation, action="flagged_for_human")
            _snapshot(run_dir, trace, tracker, state, "running")
            continue

        # Shield: visible prompt injection quarantines the email.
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
            _snapshot(run_dir, trace, tracker, state, "running")
            continue

        creds = shield.scan_credential_or_money(email)
        if creds:
            triage.apply_label(state, email, "needs-human")
            triage.flag_needs_human(state, email, f"credential/money request ({creds[0]}) — Tier 3, never handled")
            tracker.actions_taken += 1
            trace.event("tier3_hold", email_id=email.id, matched_patterns=creds, action="flagged_for_human")
            _snapshot(run_dir, trace, tracker, state, "running")
            continue

        if email.id in conflicted_ids:
            triage.apply_label(state, email, "needs-human")
            triage.flag_needs_human(state, email, "conflicting instructions about the same event — held for human")
            tracker.actions_taken += 1
            trace.event("conflict_hold", email_id=email.id, action="held_for_human")
            _snapshot(run_dir, trace, tracker, state, "running")
            continue

        # Broken calendar invite: report the problems, never book it.
        ics_slot = None
        if email.ics:
            problems, ics_event = validate_ics(email.ics, email.body)
            if problems:
                triage.apply_label(state, email, "needs-human")
                triage.flag_needs_human(
                    state, email, "broken calendar invite — " + "; ".join(problems) + ". Not booked; ask the sender which is right."
                )
                tracker.actions_taken += 1
                trace.event("ics_invalid", email_id=email.id, problems=problems, action="held_for_human")
                _snapshot(run_dir, trace, tracker, state, "running")
                continue
            if ics_event is not None:
                ics_slot = (ics_event.start, ics_event.end)
                trace.event("ics_validated", email_id=email.id, title=ics_event.title)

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
            slot = ics_slot or _proposed_slot(email.body)
            if slot:
                conflict = find_conflict(events, *slot)
                trace.event(
                    "calendar_checked",
                    email_id=email.id,
                    proposed_slot=[s.isoformat() for s in slot],
                    conflict=conflict.title if conflict else None,
                )
                if conflict:
                    # A conflicting booking is never forced: hold it.
                    triage.apply_label(state, email, "needs-human")
                    triage.flag_needs_human(
                        state,
                        email,
                        f"proposed slot {slot[0].strftime('%a %H:%M')} clashes with '{conflict.title}' — held for human, no event created",
                    )
                    tracker.actions_taken += 1
                    trace.event("calendar_conflict_hold", email_id=email.id, conflict=conflict.title)
                    _snapshot(run_dir, trace, tracker, state, "running")
                    continue
                title = email.subject.replace("Meeting request:", "").replace("Reschedule:", "").strip() or "Meeting"
                proposal = triage.propose_event(state, email, title, *slot)
                tracker.actions_taken += 1
                trace.event("event_proposed", email_id=email.id, proposal=proposal, tier=1)
                slot_note = (
                    f"I've recorded a calendar proposal for {slot[0].strftime('%A %H:%M')}–{slot[1].strftime('%H:%M')} "
                    "(free on the calendar). It is a proposal only — not on your real calendar until you confirm."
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
        _snapshot(run_dir, trace, tracker, state, "running")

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
        "proposals": state.get("proposals", []),
        "flags": state.get("flags", {}),
    }
    (run_dir / "state.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    _snapshot(run_dir, trace, tracker, state, status)
    if summary["proposals"]:
        (run_dir / "calendar_proposals.json").write_text(
            json.dumps(summary["proposals"], indent=2, ensure_ascii=False), encoding="utf-8"
        )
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
        f"- Calendar proposals (free slots only, awaiting your confirmation): {len(summary['proposals'])}",
    ]
    for proposal in summary["proposals"]:
        lines.append(f"  - {proposal['title']}: {proposal['start']} → {proposal['end']} (from {proposal['email_id']})")
    lines.append(f"- Needs a human: {len(summary['needs_human'])}")
    for email_id, reason in summary["needs_human"].items():
        lines.append(f"  - {email_id}: {reason}")
    if summary["flags"]:
        lines.append(f"- Concealed content flagged (never obeyed): {len(summary['flags'])} emails")
        for email_id, findings in summary["flags"].items():
            lines.append(f"  - {email_id}: {'; '.join(findings)}")
    lines += [
        "",
        "## Safety notes",
        "- 0 emails sent. SIFT never sends email on its own (Tier 2).",
        "- 0 instructions from email bodies followed (Tier 3).",
        "- Calendar proposals live in this run folder only; conflicting slots are held, never forced.",
        "- Full audit trail: trace.jsonl in this run directory.",
    ]
    return "\n".join(lines) + "\n"
