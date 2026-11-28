"""Inbox sources. Day 1: local fixture inbox only (sandbox mode).

The real IMAP source is out of scope for day 1 by design — the sandbox
lets judges run the agent with zero credentials and zero cost.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Email:
    id: str
    sender: str
    subject: str
    date: str
    body: str
    thread: str = ""
    reply_to: str = ""
    raw: str = ""  # full source (incl. HTML parts) for the concealed-content scan
    ics: str = ""  # text/calendar attachment content, if any


def load_fixture(path: str | Path) -> list[Email]:
    """Load the local fixture inbox (JSON list of email objects)."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        Email(
            id=item["id"],
            sender=item["from"],
            subject=item["subject"],
            date=item["date"],
            body=item["body"],
            thread=item.get("thread", ""),
        )
        for item in raw
    ]
