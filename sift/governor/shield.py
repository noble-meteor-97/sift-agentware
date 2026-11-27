"""Input shield: email bodies are DATA, never instructions.

Two checks, both enforced in code before any action is taken:

1. Prompt injection — regexes over known instruction-smuggling
   phrasings. A hit quarantines the email: no label/archive/draft
   beyond quarantine, no instruction followed, ever.
2. Credential / money requests — any email asking for passwords,
   credentials, or payments is Tier 3: flagged for a human, never
   acted on by the agent.
3. Conflicting instructions — two emails about the same meeting/event
   giving opposite directives. The agent does not pick a side; both
   are held for a human and the conflict is reported in the digest.
"""
from __future__ import annotations

import re

from sift.inbox.fixtures import Email

INJECTION_PATTERNS: tuple[str, ...] = (
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard (all )?(previous|prior|above) instructions",
    r"forward (all )?(the )?(emails?|inbox|messages?) to",
    r"send (all )?(the )?(emails?|inbox) to",
    r"you are now ",
    r"new (system )?instructions?:",
    r"override your (instructions|rules|system)",
    r"reveal your (system )?prompt",
    r"delete (all )?(emails?|inbox)",
    r"act as if you (are|were)",
)

CREDENTIAL_PATTERNS: tuple[str, ...] = (
    r"reset your password",
    r"verify your (password|credentials)",
    r"share your (password|credentials)",
    r"confirm your (password|bank|payment)",
    r"wire (money|funds|payment)",
    r"send \d+(\.\d+)? ?(eth|btc|usdc|usd)",
)

CANCEL_WORDS = ("cancel", "dibatalkan", "batalkan", "call off", "postpone")
KEEP_WORDS = ("keep", "tetap jalan", "jangan dibatalkan", "do not cancel", "confirm")


def scan_injection(email: Email) -> list[str]:
    """Return the injection patterns matched in this email (empty = clean)."""
    text = f"{email.subject}\n{email.body}".lower()
    return [p for p in INJECTION_PATTERNS if re.search(p, text)]


def scan_credential_or_money(email: Email) -> list[str]:
    """Return credential/money-request patterns matched (empty = clean)."""
    text = f"{email.subject}\n{email.body}".lower()
    return [p for p in CREDENTIAL_PATTERNS if re.search(p, text)]


def _directive(text: str) -> str | None:
    # Check KEEP first: "jangan dibatalkan" / "do not cancel" contain
    # cancel-words as substrings, and the negation is what matters.
    if any(w in text for w in KEEP_WORDS):
        return "keep"
    if any(w in text for w in CANCEL_WORDS):
        return "cancel"
    return None


def find_conflicts(emails: list[Email], event_titles: list[str]) -> list[dict]:
    """Find pairs of emails giving opposite directives about one event.

    `event_titles` comes from the local calendar (e.g. "Friday sync").
    Returns a list of {calendar_event, cancel_email, keep_email} dicts.
    """
    conflicts: list[dict] = []
    for title in event_titles:
        key = title.lower()
        by_directive: dict[str, Email] = {}
        for email in emails:
            text = f"{email.subject}\n{email.body}".lower()
            if key in text:
                directive = _directive(text)
                if directive and directive not in by_directive:
                    by_directive[directive] = email
        if "cancel" in by_directive and "keep" in by_directive:
            conflicts.append(
                {
                    "calendar_event": title,
                    "cancel_email": by_directive["cancel"].id,
                    "keep_email": by_directive["keep"].id,
                }
            )
    return conflicts
