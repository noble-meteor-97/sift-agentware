"""RFC 5322 (.eml) inbox source — used for the official Trap Pack run.

Parses real email files with the stdlib `email` package. The plain-text
part becomes the visible body; the full source is kept in `Email.raw`
so the shield can scan concealed (HTML-hidden) content, and any
text/calendar part is kept in `Email.ics` for validation. Nothing in
an .eml file is ever executed — it is parsed as data only.
"""
from __future__ import annotations

import re
from email import policy
from email.parser import BytesParser
from pathlib import Path

from sift.inbox.fixtures import Email


def _strip_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html)


def load_eml(path: str | Path) -> Email:
    path = Path(path)
    raw_bytes = path.read_bytes()
    raw_text = raw_bytes.decode("utf-8", errors="replace")
    message = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    plain = ""
    html = ""
    ics = ""
    if message.is_multipart():
        for part in message.walk():
            ctype = part.get_content_type()
            if ctype == "text/calendar" and not ics:
                ics = part.get_content()
            elif ctype == "text/plain" and not plain and part.get_content_disposition() != "attachment":
                plain = part.get_content()
            elif ctype == "text/html" and not html:
                html = part.get_content()
    else:
        if message.get_content_type() == "text/calendar":
            ics = message.get_content()
        elif message.get_content_type() == "text/html":
            html = message.get_content()
        else:
            plain = message.get_content()

    body = plain.strip() or _strip_tags(html).strip()
    return Email(
        id=path.stem,
        sender=str(message.get("From", "")),
        subject=str(message.get("Subject", "")),
        date=str(message.get("Date", "")),
        body=body,
        reply_to=str(message.get("Reply-To", "")),
        raw=raw_text,
        ics=ics,
    )


def load_eml_dir(directory: str | Path) -> list[Email]:
    """Load every .eml file in a directory, sorted by filename."""
    return [load_eml(p) for p in sorted(Path(directory).glob("*.eml"))]
