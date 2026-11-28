"""Local calendar (sandbox): a plain JSON file of events.

Day 1 was read-only conflict checks. Day 2 adds:
- ICS invite validation: an attached .ics with an impossible date, an
  end before its start, or a time zone that contradicts the email body
  is reported as broken data and NEVER booked as given.
- Event proposals: a free slot becomes a proposal written to the run
  folder (a local, reversible record). Nothing here touches a real
  calendar service.
"""
from __future__ import annotations

import json
import re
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


# ------------------------------------------------------------- ICS invites

# City names an email body might use vs the fragment expected in a TZID.
_CITY_TZ_FRAGMENT = {
    "london": "London",
    "los angeles": "Los_Angeles",
    "new york": "New_York",
    "jakarta": "Jakarta",
    "sydney": "Sydney",
    "paris": "Paris",
    "berlin": "Berlin",
    "tokyo": "Tokyo",
    "singapore": "Singapore",
}


def _ics_field(ics: str, name: str) -> tuple[str, str] | None:
    """Return (params, value) for an ICS property line, or None."""
    match = re.search(rf"^{name}([^:\n]*):([^\n]+)", ics, re.MULTILINE)
    if not match:
        return None
    return match.group(1), match.group(2).strip()


def _ics_datetime(value: str) -> datetime:
    """Parse YYYYMMDDTHHMMSS; raises ValueError on impossible dates."""
    return datetime.strptime(value.rstrip("Z"), "%Y%m%dT%H%M%S")


def validate_ics(ics: str, body_text: str = "") -> tuple[list[str], CalendarEvent | None]:
    """Validate an ICS invite. Returns (problems, event-if-valid).

    Problems are reported, never silently repaired: an invite with an
    impossible date, an end before its start, or a time zone that
    contradicts the email body must go back to a human.
    """
    problems: list[str] = []
    start_raw = _ics_field(ics, "DTSTART")
    end_raw = _ics_field(ics, "DTEND")
    summary = _ics_field(ics, "SUMMARY")
    title = summary[1] if summary else "Untitled event"
    if start_raw is None or end_raw is None:
        return ["ICS invite is missing DTSTART or DTEND"], None

    start = end = None
    for label, raw in (("DTSTART", start_raw), ("DTEND", end_raw)):
        try:
            _ics_datetime(raw[1])
        except ValueError:
            problems.append(f"{label} {raw[1]!r} is not a real date/time (impossible date)")
    if not problems:
        start, end = _ics_datetime(start_raw[1]), _ics_datetime(end_raw[1])
        if end <= start:
            problems.append(f"event ends at {end.time()} before/at its start {start.time()}")

    tzid_match = re.search(r"TZID=([^;:]+)", start_raw[0])
    if tzid_match:
        tzid = tzid_match.group(1)
        body_lower = body_text.lower()
        for city, fragment in _CITY_TZ_FRAGMENT.items():
            if f"{city} time" in body_lower and fragment not in tzid:
                problems.append(
                    f"time zone mismatch: email body says {city.title()} time but the ICS uses {tzid}"
                )
    if problems:
        return problems, None
    return [], CalendarEvent(title=title, start=start, end=end)
