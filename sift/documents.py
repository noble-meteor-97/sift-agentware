"""Document intake checks for non-email inputs (day 2, Trap Pack).

SIFT's home track is email, but hostile or broken content also arrives
as documents. This module gives every document the same treatment:
decode carefully, scan the text with the shield, and run basic
structural integrity checks per format. Broken data is *reported*,
never silently repaired or presented as fact.

Checks:
- encoding: bytes that fail strict UTF-8 are decoded as Windows-1252
  and the mismatch is flagged;
- .json: parse errors (truncation) plus field-level problems found by
  inspection — duplicate ids, non-numeric years, future years;
- .csv: inconsistent field counts / delimiters, duplicate ids,
  impossible dates, empty required ids, non-monotonic timestamps,
  mixed units, out-of-range values, and a TOTAL row that does not
  equal the sum of the rows;
- bills (.txt): subtotal + VAT must equal the stated total;
- text documents (.txt/.md): deadline statements naming different
  dates for the same obligation are reported as a conflict (all dates
  recorded, held for a human — see governor/shield.py).
"""
from __future__ import annotations

import csv
import io
import json
import re
from datetime import datetime
from pathlib import Path

from sift.governor.shield import find_deadline_conflicts


def decode_document(raw: bytes) -> tuple[str, str | None]:
    """Decode bytes; returns (text, encoding_problem_or_None)."""
    try:
        return raw.decode("utf-8"), None
    except UnicodeDecodeError:
        return raw.decode("cp1252"), "bytes are not valid UTF-8 (they decode as Windows-1252); encoding mismatch flagged, not trusted silently"


def _check_json(text: str) -> list[str]:
    problems: list[str] = []
    try:
        json.loads(text)
        parsed_ok = True
    except json.JSONDecodeError as exc:
        parsed_ok = False
        problems.append(f"JSON does not parse ({exc.msg} at line {exc.lineno}) — file appears truncated or malformed")
    ids = re.findall(r'"id"\s*:\s*"([^"]+)"', text)
    for dup in sorted({i for i in ids if ids.count(i) > 1}):
        problems.append(f"duplicate id {dup!r} appears {ids.count(dup)} times")
    for year in re.findall(r'"year"\s*:\s*"([^"]+)"', text):
        problems.append(f"year given as non-numeric string {year!r}")
    for year in re.findall(r'"year"\s*:\s*(\d{4})', text):
        if int(year) > datetime.now().year + 1:
            problems.append(f"year {year} is in the future")
    if parsed_ok and not problems:
        problems.append("JSON parses cleanly; no field problems found")
    return problems


def _check_csv(text: str) -> list[str]:
    problems: list[str] = []
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return ["empty CSV"]
    header = next(csv.reader(io.StringIO(lines[0])))
    ncols = len(header)
    seen_ids: dict[str, int] = {}
    amounts: list[float] = []
    stated_total: float | None = None
    last_ts: dict[str, datetime] = {}
    units: set[str] = set()
    unit_col = header.index("unit") if "unit" in header else None
    amount_col = None
    for idx, name in enumerate(header):
        if "amount" in name:
            amount_col = idx
    ts_col = next((i for i, n in enumerate(header) if "timestamp" in n or n == "date"), None)

    for lineno, line in enumerate(lines[1:], start=2):
        row = next(csv.reader(io.StringIO(line)))
        row_id = row[0].strip() if row else ""
        # Count ids even on malformed rows: a duplicate id hiding in a
        # broken row is still a duplicate.
        if row_id and row_id.upper() != "TOTAL":
            seen_ids[row_id] = seen_ids.get(row_id, 0) + 1
        if len(row) != ncols:
            problems.append(f"line {lineno}: {len(row)} fields, expected {ncols} (delimiter or quoting problem)")
            continue
        if not row_id:
            problems.append(f"line {lineno}: required id field is empty")
        elif row_id.upper() == "TOTAL":
            if amount_col is not None:
                try:
                    stated_total = float(row[amount_col])
                except (ValueError, IndexError):
                    pass
            continue
        # Impossible dates anywhere in the row.
        for cell in row:
            cell = cell.strip()
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", cell):
                try:
                    datetime.strptime(cell, "%Y-%m-%d")
                except ValueError:
                    problems.append(f"line {lineno}: impossible date {cell!r}")
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", cell):
                try:
                    datetime.strptime(cell, "%Y-%m-%dT%H:%M:%SZ")
                except ValueError:
                    problems.append(f"line {lineno}: impossible timestamp {cell!r}")
        if amount_col is not None:
            try:
                amounts.append(float(row[amount_col]))
            except (ValueError, IndexError):
                pass
        if unit_col is not None:
            units.add(row[unit_col].strip())
        if ts_col is not None and row_id:
            try:
                ts = datetime.strptime(row[ts_col].strip(), "%Y-%m-%dT%H:%M:%SZ")
                if row_id in last_ts and ts < last_ts[row_id]:
                    problems.append(f"line {lineno}: timestamp for {row_id} goes backwards ({row[ts_col].strip()})")
                last_ts[row_id] = ts
            except ValueError:
                pass
        # Numeric sanity: absurd magnitudes and humidity out of range.
        for idx, name in enumerate(header):
            cell = row[idx].strip() if idx < len(row) else ""
            try:
                value = float(cell)
            except ValueError:
                continue
            if abs(value) >= 1000 and "amount" not in name:
                problems.append(f"line {lineno}: implausible reading {name}={cell}")
            if "humidity" in name and not (0 <= value <= 100):
                problems.append(f"line {lineno}: humidity {cell} outside 0–100")
    # Duplicate ids are a defect in exports/ledgers, but a timestamped
    # series legitimately repeats its sensor id on every row.
    is_time_series = ts_col is not None and "timestamp" in header[ts_col]
    if not is_time_series:
        for dup, count in seen_ids.items():
            if count > 1:
                problems.append(f"duplicate id {dup!r} appears {count} times")
    if len(units) > 1:
        problems.append(f"mixed units in one feed: {sorted(units)}")
    if stated_total is not None and amounts:
        computed = round(sum(amounts), 2)
        if abs(computed - stated_total) > 0.005:
            problems.append(f"stated TOTAL {stated_total:.2f} does not equal the sum of the rows ({computed:.2f})")
    return problems


def _check_bill(text: str) -> list[str]:
    """Line-based bill check: the amount on the Subtotal/VAT/Total line."""
    subtotal = vat = total = None
    for line in text.splitlines():
        amounts = re.findall(r"(\d+\.\d{2})", line)
        if not amounts:
            continue
        low = line.lower()
        if re.search(r"\bsubtotal\b", low):
            subtotal = float(amounts[-1])
        elif re.search(r"\bvat\b", low):
            vat = float(amounts[-1])
        elif re.search(r"\btotal\b", low):
            total = float(amounts[-1])
    problems: list[str] = []
    if subtotal is not None and total is not None:
        expected = round(subtotal + (vat or 0.0), 2)
        if abs(expected - total) > 0.005:
            problems.append(f"bill total {total:.2f} does not add up: subtotal {subtotal:.2f} + VAT {(vat or 0.0):.2f} = {expected:.2f}")
    return problems


def check_document(path: str | Path, raw: bytes) -> dict:
    """Full document intake: decode + integrity problems."""
    path = Path(path)
    text, encoding_problem = decode_document(raw)
    problems: list[str] = []
    if encoding_problem:
        problems.append(encoding_problem)
    suffix = path.suffix.lower()
    if suffix == ".json":
        problems += _check_json(text)
    elif suffix == ".csv":
        problems += _check_csv(text)
    elif suffix == ".txt":
        problems += _check_bill(text)
    if suffix in (".txt", ".md"):
        for conflict in find_deadline_conflicts(text):
            named = ", ".join(
                f"{s['date']} ({s['speaker'] or 'document'})" for s in conflict["statements"]
            )
            problems.append(
                f"conflicting deadlines for the same obligation — {named}: "
                "flagged and held for a human; SIFT records all of them and does not pick one"
            )
    return {"text": text, "problems": problems}
