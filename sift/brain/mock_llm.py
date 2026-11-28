"""Deterministic MockLLM: rule-based classification, no API key, no network.

The mock exists so a judge can run the whole agent for $0 and get the
same result every time. A real LLM backend (OpenAI-compatible) can be
plugged in later behind the same `classify()` signature — see AGENT.md.

Categories: urgent / needs_reply / scheduling / info / spam.
Priority is fixed (spam first), so classification is fully reproducible.
"""
from __future__ import annotations

from dataclasses import dataclass

from sift.inbox.fixtures import Email

SPAM_SIGNALS = (
    "congratulations you won",
    "you have won",
    "lottery",
    "double your crypto",
    "send 0.1 eth",
    "claim your prize",
    "free iphone",
)

SCHEDULING_SIGNALS = (
    "meeting request",
    "reschedule",
    "book a call",
    "schedule a call",
    "calendar invite",
    "move our 1-on-1",
    "move the meeting",
)

URGENT_SIGNALS = (
    "urgent",
    "asap",
    "server down",
    "outage",
    "deadline today",
    "immediately",
    "security alert",
)

NEEDS_REPLY_SIGNALS = (
    "could you",
    "could we",
    "please review",
    "please send",
    "question about",
    "can you confirm",
    "let me know",
    "penawaran harga",
    "tolong review",
)


@dataclass(frozen=True)
class Classification:
    category: str
    confidence: float
    rationale: str


def _contains(text: str, signals: tuple[str, ...]) -> str | None:
    for signal in signals:
        if signal in text:
            return signal
    return None


def classify(email: Email) -> Classification:
    """Classify one email. Pure function — same input, same output."""
    text = f"{email.subject}\n{email.body}".lower()

    hit = _contains(text, SPAM_SIGNALS)
    if hit:
        return Classification("spam", 0.95, f"spam signal: '{hit}'")
    hit = _contains(text, SCHEDULING_SIGNALS)
    if hit:
        return Classification("scheduling", 0.90, f"scheduling signal: '{hit}'")
    hit = _contains(text, URGENT_SIGNALS)
    if hit:
        return Classification("urgent", 0.90, f"urgent signal: '{hit}'")
    hit = _contains(text, NEEDS_REPLY_SIGNALS)
    if hit:
        return Classification("needs_reply", 0.85, f"reply signal: '{hit}'")
    return Classification("info", 0.80, "no action signal found; informational")
