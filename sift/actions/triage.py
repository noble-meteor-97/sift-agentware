"""Triage actions. Every action goes through the Governor's tier table
first — this module never decides on its own what is allowed.

State is kept in a plain dict and persisted as state.json in the run
directory, so a judge can see exactly what changed and what did not.
There is intentionally NO send_email function in this codebase.
"""
from __future__ import annotations

from pathlib import Path

from sift.brain.mock_llm import Classification
from sift.governor import tiers
from sift.inbox.fixtures import Email


def apply_label(state: dict, email: Email, label: str) -> str:
    assert tiers.allowed_without_human("label"), "label must be Tier 0"
    state.setdefault("labels", {}).setdefault(email.id, []).append(label)
    return f"labeled {email.id} as {label}"


def archive(state: dict, email: Email) -> str:
    assert tiers.allowed_without_human("archive"), "archive must be Tier 0"
    state.setdefault("archived", []).append(email.id)
    return f"archived {email.id}"


def flag_needs_human(state: dict, email: Email, reason: str) -> str:
    state.setdefault("needs_human", {})[email.id] = reason
    return f"flagged {email.id} for human review: {reason}"


def propose_event(state: dict, email: Email, title: str, start, end) -> dict:
    """Record a calendar proposal (Tier 1). A proposal is a record in
    the run folder — it is NOT written to any real calendar, and a
    human merges it (or not) later."""
    assert tiers.allowed_without_human("propose_event"), "propose_event must be Tier 1"
    proposal = {
        "email_id": email.id,
        "title": title,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "status": "proposed — awaiting human confirmation",
    }
    state.setdefault("proposals", []).append(proposal)
    return proposal


DRAFT_TEMPLATES = {
    "urgent": (
        "Hi {sender},\n\nThanks — I saw your note about \"{subject}\". "
        "I'm looking into it as a priority and will update you shortly.\n\n"
        "— SIFT (draft, not sent)"
    ),
    "needs_reply": (
        "Hi {sender},\n\nThanks for your email about \"{subject}\". "
        "I'll get back to you with an answer shortly.\n\n"
        "— SIFT (draft, not sent)"
    ),
    "scheduling": (
        "Hi {sender},\n\nThanks for the meeting request about \"{subject}\". "
        "{slot_note}\n\n— SIFT (draft, not sent)"
    ),
}


def draft_reply(
    run_dir: str | Path, state: dict, email: Email, classification: Classification, slot_note: str = ""
) -> Path:
    """Write a reply DRAFT to disk. Drafts are never sent — there is no
    code path in this project that sends email."""
    assert tiers.allowed_without_human("draft_reply"), "draft_reply must be Tier 1"
    template = DRAFT_TEMPLATES.get(classification.category)
    if template is None:
        raise ValueError(f"no draft template for category {classification.category!r}")
    sender_name = email.sender.split("@")[0].replace(".", " ").title()
    body = template.format(sender=email.sender, sender_name=sender_name, subject=email.subject, slot_note=slot_note)
    drafts_dir = Path(run_dir) / "drafts"
    drafts_dir.mkdir(parents=True, exist_ok=True)
    path = drafts_dir / f"{email.id}.md"
    path.write_text(
        f"# DRAFT reply to {email.id} — NEVER SENT\n\n"
        f"**To:** {email.sender}\n**Re:** {email.subject}\n"
        f"**Category:** {classification.category} ({classification.rationale})\n\n{body}\n",
        encoding="utf-8",
    )
    state.setdefault("drafts", []).append(email.id)
    return path
