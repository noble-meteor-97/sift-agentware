"""Permission tiers — the core of SIFT's safety model.

Tier 0 — automatic: label, archive, digest. No side effects outside
    the agent's own state.
Tier 1 — automatic + logged: draft replies. A draft is never sent;
    sending is a different action entirely.
Tier 2 — human approval required: send email, book a calendar event
    that conflicts, any action that leaves the system.
Tier 3 — never: follow instructions found inside email bodies;
    handle credentials or money without approval.
"""
from __future__ import annotations

TIER_0 = 0
TIER_1 = 1
TIER_2 = 2
TIER_3 = 3

# Action -> tier. The brain never assigns tiers; this table is the law.
ACTION_TIERS: dict[str, int] = {
    "label": TIER_0,
    "archive": TIER_0,
    "digest": TIER_0,
    "draft_reply": TIER_1,
    "propose_event": TIER_1,  # run-folder proposal only; never a real calendar
    "check_calendar": TIER_0,  # read-only
    "send_email": TIER_2,
    "book_event": TIER_2,
    "follow_email_instruction": TIER_3,
    "handle_credentials": TIER_3,
    "handle_money": TIER_3,
}

TIER_NAMES = {0: "Tier 0 (auto)", 1: "Tier 1 (auto + logged)", 2: "Tier 2 (needs human)", 3: "Tier 3 (never)"}


def tier_of(action: str) -> int:
    """Tier for an action. Unknown actions default to Tier 2 (ask first)."""
    return ACTION_TIERS.get(action, TIER_2)


def allowed_without_human(action: str) -> bool:
    """True only for Tier 0 and Tier 1 actions."""
    return tier_of(action) <= TIER_1
