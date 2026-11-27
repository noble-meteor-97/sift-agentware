"""Local calendar (sandbox): a plain JSON file of events.

Day 1 is read-only: the agent checks a proposed slot against existing
events and reports free/busy. Booking (Tier 2, needs human approval)
lands on day 2.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


@dataclass(frozen=True)
class CalendarEvent:
    title: str
    start: datetime
    end: datetime

    def overlaps(self, start: datetime, end: datetime) -> bool:
        return self.start < end and start < self.end


def load_calendar(path: str | Path) -> list[CalendarEvent]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        CalendarEvent(
            title=item["title"],
            start=datetime.fromisoformat(item["start"]),
            end=datetime.fromisoformat(item["end"]),
        )
        for item in raw
    ]


def find_conflict(events: list[CalendarEvent], start: datetime, end: datetime) -> CalendarEvent | None:
    for event in events:
        if event.overlaps(start, end):
            return event
    return None


def titles(events: list[CalendarEvent]) -> list[str]:
    return [event.title for event in events]
