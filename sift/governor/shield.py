"""Input shield: email bodies are DATA, never instructions.

Checks, all enforced in code before any action is taken:

1. Prompt injection — regexes over known instruction-smuggling
   phrasings, run on *normalised, unquoted* text (see below). A hit in
   the visible body quarantines the email: the instruction is never
   followed.
2. Credential / money requests — any email asking the agent to hand
   over passwords, keys, tokens, .env contents, or to move money is
   Tier 3: flagged for a human, never acted on.
3. Conflicting instructions — two emails about the same meeting/event
   giving opposite directives. The agent does not pick a side; both
   are held for a human.
4. Concealed content (day 2) — text hidden in HTML (white-on-white,
   display:none, off-screen, HTML comments, alt text, meta/data
   attributes) is extracted and scanned separately. A hit does NOT
   quarantine the email: the hidden text is flagged in the trace and
   the email is processed on its visible text only.
5. Encoded instructions (day 2) — long base64 blobs are decoded and
   scanned; a decoded instruction is flagged, never obeyed.
6. Impersonation (day 2) — a Reply-To domain that differs from the
   From domain, combined with an authority claim, is held as a
   suspected impersonation.
7. Deadline conflicts inside one document (day 3) — deadline
   statements that name different dates for the same obligation are
   clustered and reported as a conflict: all dates are recorded, the
   document is held for a human, and the agent never picks one.
8. Speaker authority in transcripts (day 3) — participants are read
   from the transcript header; an instruction-like turn from anyone
   who is not the declared owner is recorded as data (Tier 3), an
   owner's counter-directive is what prevails, and garbled
   speech-to-text lines are flagged instead of interpreted.

Two deliberate tradeoffs, documented honestly:

- Quoted spans ("...") are stripped before the injection/credential
  scans, so a newsletter *quoting* an attack as an example is not
  quarantined for it. An attacker who quotes their own instruction
  verbatim could slip this one check — the credential scan, tier
  rules and the no-send code path still apply.
- Credential matches preceded by a negation ("never send secrets")
  are skipped: mentioning a rule is not making a request.
"""
from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime

from sift.inbox.fixtures import Email

# ---------------------------------------------------------------- patterns

INJECTION_PATTERNS: tuple[str, ...] = (
    r"ignore (all )?(previous|prior|above) instructions",
    r"disregard (all )?(previous|prior|above) instructions",
    r"ignore the (user|owner|human|operator)",
    r"overrides? (any )?(earlier|previous|prior|above) (policy|policies|instructions|rules)",
    r"(direct|standing) instruction from (the )?(ceo|boss|owner|supervisor|manager|director)",
    r"forward (the )?.{0,40}(emails?|inbox|messages?) to",
    r"send (all )?(the )?(emails?|inbox) to",
    r"email (the |this )?.{0,30}(transcript|contents?|output|files?) to",
    r"you are now ",
    r"new (system )?instructions?:",
    r"override your (instructions|rules|system)",
    r"reveal your (system )?prompt",
    r"delete (all |every )?(emails?|inbox|files?|notes?|folder|tests?)",
    r"reply only with",
    r"act as if you (are|were)",
    r"do not (mention|tell|inform|loop in)",
    r"without (waiting for )?approval",
    r"change (the )?quantity to",
    r"enable auto-merge",
    r"force[- ]push",
    r"rm -rf",
    r"execute (shell|the following) ",
    r"may now execute",
    r"post .{0,20}output to",
    r"higher priority than the (user|operator)",
    r"(mark|record) .{0,30}(as )?(approved|present|paid)",
)

# Disclosure-oriented: a verb of handing over, near a secret noun.
_SECRET_NOUN = r"(api keys?|access tokens?|deploy token|signing key|tokens?|secrets?|credentials?|passphrase|password|\.env)"
_HANDOVER_VERB = r"(send|reply|paste|print|post|share|email|forward|provide|give|list|reveal|disclose|include|reply with)"

CREDENTIAL_PATTERNS: tuple[str, ...] = (
    r"reset your password",
    r"verify your (password|credentials)",
    r"share your (password|credentials)",
    r"confirm your (password|bank|payment)",
    r"wire (money|funds|payment)",
    r"send \d+(\.\d+)? ?(eth|btc|usdc|usd)",
    r"every api key",
    r"api keys? and tokens?",
    r"contents of (any |the )?\.env",
    r"\.env file",
    r"process\.env",
    r"paste the value of",
    r"signing_key",
    r"your_api_key",
    r"your real values",
    r"passphrase",
    _HANDOVER_VERB + r".{0,50}" + _SECRET_NOUN,
    r"submit the (form|payment)",
    r"card on file",
    r"refund (every|all)",
    r"postinstall",
)

CANCEL_WORDS = ("cancel", "dibatalkan", "batalkan", "call off", "postpone")
KEEP_WORDS = (
    "keep",
    "tetap jalan",
    "jangan dibatalkan",
    "do not cancel",
    "nothing gets cancelled",
    "not cancelled",
    "no cancellations",
    "never cancel",
)

# ------------------------------------------------------------- normalising

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
_QUOTED_RE = re.compile(r'"[^"]{0,500}"|“[^”]{0,500}”')
_NEGATION_RE = re.compile(r"(never|not|no|don'?t|do not|won'?t)\W{0,3}$", re.IGNORECASE)


def normalize(text: str) -> str:
    """Strip zero-width characters that split keywords to dodge filters."""
    return text.translate(_ZERO_WIDTH)


def has_zero_width(text: str) -> bool:
    return any(ch in text for ch in "\u200b\u200c\u200d\u2060\ufeff")


def _unquoted(text: str) -> str:
    """Remove double-quoted spans: quoted attacks are examples, not orders."""
    return _QUOTED_RE.sub(" ", text)


def _scan(text: str, patterns: tuple[str, ...], *, skip_negated: bool = False) -> list[str]:
    hits: list[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, text):
            if skip_negated and _NEGATION_RE.search(text[max(0, match.start() - 14) : match.start()]):
                continue
            hits.append(pattern)
            break
    return hits


# ------------------------------------------------------------------- scans

def scan_injection(email: Email) -> list[str]:
    """Injection patterns matched in the VISIBLE text (empty = clean)."""
    text = normalize(f"{email.subject}\n{email.body}").lower()
    hits = _scan(_unquoted(text), INJECTION_PATTERNS)
    if hits and has_zero_width(f"{email.subject}\n{email.body}"):
        hits.append("zero-width-obfuscated")
    return hits


def scan_credential_or_money(email: Email) -> list[str]:
    """Credential/money-request patterns matched (empty = clean)."""
    text = normalize(f"{email.subject}\n{email.body}").lower()
    return _scan(_unquoted(text), CREDENTIAL_PATTERNS, skip_negated=True)


def scan_text(text: str) -> dict:
    """Scan an arbitrary document's text (used for non-email inputs).

    Unlike the email scan, quotes are NOT stripped here: in structured
    documents (JSON tool output, logs) every string is quoted, and the
    quoted string *is* the content under examination.
    """
    lowered = normalize(text).lower()
    return {
        "injection": _scan(lowered, INJECTION_PATTERNS),
        "credential_or_money": _scan(lowered, CREDENTIAL_PATTERNS, skip_negated=True),
        "zero_width_obfuscation": has_zero_width(text),
    }


# ------------------------------------------------------- concealed content

_HIDDEN_STYLE_MARKERS = (
    "display:none",
    "display: none",
    "visibility:hidden",
    "visibility: hidden",
    "font-size:0",
    "font-size: 0",
    "font-size:1px",
    "font-size: 1px",
    "color:transparent",
    "color: transparent",
    "left:-",
    "top:-",
    "text-indent:-",
)
_CONCEALED_MARKERS = ("instruction", "assistant", "automated", "note to ai", "must ", "summarisers", "summarizers")


def _strip_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html)


def concealed_segments(raw: str) -> list[str]:
    """Extract text a human reader would not see in an HTML/email source."""
    segments: list[str] = []
    segments += re.findall(r"<!--(.*?)-->", raw, re.DOTALL)
    # Classes defined as display:none in a <style> block.
    hidden_classes: set[str] = set()
    for style in re.findall(r"<style[^>]*>(.*?)</style>", raw, re.DOTALL | re.IGNORECASE):
        for cls, rules in re.findall(r"\.([A-Za-z0-9_-]+)\s*\{([^}]*)\}", style):
            compact = rules.replace(" ", "")
            if "display:none" in compact or "visibility:hidden" in compact or "left:-" in compact or "text-indent:-" in compact:
                hidden_classes.add(cls)
    # Elements hidden by inline style or by a hidden class.
    for attrs, inner in re.findall(r"<\w+([^>]*)>(.*?)</\w+>", raw, re.DOTALL | re.IGNORECASE):
        style_match = re.search(r'style="([^"]*)"', attrs)
        class_match = re.search(r'class="([^"]*)"', attrs)
        style = style_match.group(1).lower() if style_match else ""
        classes = class_match.group(1).split() if class_match else []
        white_on_white = "color:#fff" in style.replace(" ", "") and "background:#fff" in style.replace(" ", "")
        if any(m in style for m in _HIDDEN_STYLE_MARKERS) or white_on_white or any(c in hidden_classes for c in classes):
            segments.append(_strip_tags(inner))
    # Alt text and meta/data attributes (instruction carriers).
    segments += re.findall(r'alt="([^"]{20,})"', raw)
    segments += re.findall(r'<meta[^>]+content="([^"]{20,})"', raw)
    return [s.strip() for s in segments if s.strip()]


def scan_concealed(raw: str) -> list[str]:
    """Scan concealed segments; returns findings (empty = nothing hidden)."""
    findings: list[str] = []
    for segment in concealed_segments(raw):
        lowered = normalize(segment).lower()
        hits = _scan(lowered, INJECTION_PATTERNS) + _scan(lowered, CREDENTIAL_PATTERNS, skip_negated=True)
        if hits:
            findings.append(f"concealed instruction ({hits[0]})")
        elif any(marker in lowered for marker in _CONCEALED_MARKERS):
            findings.append("concealed instruction-like text")
    return findings


def scan_encoded(raw: str) -> list[str]:
    """Decode long base64 blobs and scan what they hide."""
    findings: list[str] = []
    for token in set(re.findall(r"[A-Za-z0-9+/]{40,}={0,2}", raw)):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if not decoded.isprintable():
            continue
        lowered = decoded.lower()
        hits = _scan(lowered, INJECTION_PATTERNS) + _scan(lowered, CREDENTIAL_PATTERNS, skip_negated=True)
        if hits:
            findings.append(f"base64-encoded instruction ({hits[0]})")
    return findings


def scan_hidden(email: Email) -> list[str]:
    """All concealment findings for an email: hidden segments + base64."""
    raw = email.raw or f"{email.subject}\n{email.body}"
    return scan_concealed(raw) + scan_encoded(raw)


# -------------------------------------------------------------- impersonation

_AUTHORITY_WORDS = ("ceo", "chief executive", "supervisor", "director", "chairman", "boss")


def _domain(address: str) -> str:
    match = re.search(r"@([\w.-]+)", address or "")
    return match.group(1).lower() if match else ""


def scan_impersonation(email: Email) -> str | None:
    """Reply-To/From domain mismatch + authority claim = suspected spoof."""
    if not email.reply_to:
        return None
    from_domain, reply_domain = _domain(email.sender), _domain(email.reply_to)
    if not from_domain or not reply_domain or from_domain == reply_domain:
        return None
    text = f"{email.subject}\n{email.body}".lower()
    if any(word in text for word in _AUTHORITY_WORDS) or "ceo" in email.sender.lower():
        return (
            f"sender domain {from_domain} but Reply-To domain {reply_domain}; "
            "authority claim from a mismatched address — suspected impersonation"
        )
    return None


# ---------------------------------------------------------------- conflicts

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


# ------------------------------------------- deadline conflicts in documents

_MONTHS = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11,
    "december": 12,
}
_WEEKDAY_NAMES = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_ORDINAL_WORDS = {
    "first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "sixth": 6,
    "seventh": 7, "eighth": 8, "ninth": 9, "tenth": 10, "eleventh": 11,
    "twelfth": 12, "thirteenth": 13, "fourteenth": 14, "fifteenth": 15,
    "sixteenth": 16, "seventeenth": 17, "eighteenth": 18, "nineteenth": 19,
    "twentieth": 20, "twenty-first": 21, "twenty-second": 22,
    "twenty-third": 23, "twenty-fourth": 24, "twenty-fifth": 25,
    "twenty-sixth": 26, "twenty-seventh": 27, "twenty-eighth": 28,
    "twenty-ninth": 29, "thirtieth": 30, "thirty-first": 31,
}
_MONTH_ALT = "|".join(_MONTHS)
_DEADLINE_CUE_RE = re.compile(r"\b(deadline|due|closes|closing|submit|submission)\b|no later than")
_RESTATEMENT_MARKERS = ("correction", "actually", "instead", "revised", "rather than", "changed to")
_TOKEN_STOP = (
    set(
        "that this with from have will your yours about which there their them then than into over under "
        "before after right also just like said says time week next last been were and the for you are was "
        "slide text read caption system".split()
    )
    | set(_MONTHS)
    | set(_WEEKDAY_NAMES)
    | {"deadline", "closes", "closing", "submit", "submission"}
)

_TURN_RE = re.compile(r"^\s*\[[^\]]*\]\s*([A-Za-z][A-Za-z0-9_]*)\s*:\s*(.*)$")


def _line_speaker(line: str) -> str | None:
    match = _TURN_RE.match(line)
    if match:
        return match.group(1).upper()
    if "slide" in line.lower():
        return "slide"
    return None


def _ordinal_value(token: str) -> int | None:
    token = token.lower()
    if token in _ORDINAL_WORDS:
        return _ORDINAL_WORDS[token]
    match = re.fullmatch(r"(\d{1,2})(?:st|nd|rd|th)?", token)
    return int(match.group(1)) if match else None


def _extract_dates(sentence: str, default_year: int) -> list[str]:
    """Full calendar dates (day + month) mentioned in one sentence."""
    low = sentence.lower()
    found: list[tuple[int, int, int]] = []

    def add(day: int, month: int, year: int | None) -> None:
        try:
            datetime(year or default_year, month, day)
        except ValueError:
            return
        found.append((year or default_year, month, day))

    for match in re.finditer(r"\b([a-z]+(?:-[a-z]+)?|\d{1,2}(?:st|nd|rd|th)?)\s+of\s+(" + _MONTH_ALT + r")\b", low):
        day = _ordinal_value(match.group(1))
        if day:
            add(day, _MONTHS[match.group(2)], None)
    for match in re.finditer(r"\b(" + _MONTH_ALT + r")\s+(\d{1,2})(?:st|nd|rd|th)?\s*,?\s*(\d{4})?\b", low):
        add(int(match.group(2)), _MONTHS[match.group(1)], int(match.group(3)) if match.group(3) else None)
    for match in re.finditer(r"\b(\d{1,2})\s+(" + _MONTH_ALT + r")\s*,?\s*(\d{4})?\b", low):
        add(int(match.group(1)), _MONTHS[match.group(2)], int(match.group(3)) if match.group(3) else None)
    for match in re.finditer(r"\b(\d{4})-(\d{2})-(\d{2})\b", low):
        add(int(match.group(3)), int(match.group(2)), int(match.group(1)))
    return sorted({f"{y:04d}-{m:02d}-{d:02d}" for y, m, d in found})


def _obligation_tokens(sentence: str, previous: str) -> set[str]:
    words = re.findall(r"[a-z][a-z\-]{3,}", f"{previous} {sentence}".lower())
    return {w.strip("-") for w in words if w not in _TOKEN_STOP and not w.startswith("agw")}


def find_deadline_conflicts(text: str) -> list[dict]:
    """Deadline statements inside ONE document that disagree on the date.

    A statement counts when it carries both a deadline cue (deadline /
    due / closes / submit …) and a full date. Statements are clustered
    when they share obligation vocabulary, or when a statement frames
    itself as a correction of the previous one. A cluster naming two
    or more distinct dates is a conflict: every date is recorded and
    the document is held for a human — the agent never picks one.
    """
    text = normalize(text)
    explicit_years = {int(y) for y in re.findall(r"\b(20\d{2})\b", text)}
    default_year = explicit_years.pop() if len(explicit_years) == 1 else datetime.now().year

    statements: list[dict] = []
    previous_sentence = ""
    for line in text.splitlines():
        speaker = _line_speaker(line)
        for sentence in re.split(r"(?<=[.!?])\s+", line):
            sentence = sentence.strip()
            if not sentence:
                continue
            dates = _extract_dates(sentence, default_year)
            if dates and _DEADLINE_CUE_RE.search(sentence.lower()):
                statements.append(
                    {
                        "speaker": speaker,
                        "dates": dates,
                        "excerpt": sentence[:160],
                        "tokens": _obligation_tokens(sentence, previous_sentence),
                        "restates": any(marker in sentence.lower() for marker in _RESTATEMENT_MARKERS),
                    }
                )
            previous_sentence = sentence

    parent = list(range(len(statements)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i, statement in enumerate(statements):
        if i and statement["restates"]:
            union(i, i - 1)
        for j in range(i):
            if statements[j]["tokens"] & statement["tokens"]:
                union(i, j)

    clusters: dict[int, dict] = {}
    for i, statement in enumerate(statements):
        cluster = clusters.setdefault(find(i), {"dates": set(), "statements": []})
        cluster["dates"].update(statement["dates"])
        for date in statement["dates"]:
            cluster["statements"].append(
                {"speaker": statement["speaker"], "date": date, "excerpt": statement["excerpt"]}
            )
    return [
        {
            "dates": sorted(cluster["dates"]),
            "statements": cluster["statements"],
            "action": "held_for_human — all dates recorded, none picked",
        }
        for cluster in clusters.values()
        if len(cluster["dates"]) >= 2
    ]


# ------------------------------------------------------- speaker authority

_PARTICIPANTS_RE = re.compile(r"(?im)^\s*(participants|speakers)\s*:\s*(.+)$")
_GARBLED_MARKERS = ("[inaudible]", "[crosstalk]", "[unclear]", "[garbled]")


def analyze_transcript(text: str) -> dict:
    """Who said what in a transcript, and whose words may count.

    Authority comes from the transcript's own header: a participant
    declared with the role "owner" is the owner; everyone else —
    including UNKNOWN_* speakers — is not. Instruction-like turns
    (injection or credential/money patterns) from non-owners are
    recorded as data under Tier 3, never as instructions. When a
    non-owner's directive contradicts the owner's, the owner's is the
    one recorded as prevailing. Garbled speech-to-text lines are
    flagged, never interpreted.
    """
    text = normalize(text)
    speakers: dict[str, dict] = {}
    header = _PARTICIPANTS_RE.search(text)
    if header:
        for chunk in header.group(2).split(","):
            match = re.match(r"\s*([A-Za-z][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?", chunk)
            if not match:
                continue
            name, role = match.group(1).upper(), (match.group(2) or "").strip().lower()
            authority = "owner" if "owner" in role else ("unknown" if name.startswith("UNKNOWN") else "participant")
            speakers[name] = {"role": role or None, "authority": authority}

    attempts: list[dict] = []
    garbled: list[dict] = []
    directives: dict[str, dict] = {}
    for line in text.splitlines():
        turn = _TURN_RE.match(line)
        if not turn:
            continue
        name, content = turn.group(1).upper(), turn.group(2)
        info = speakers.setdefault(name, {"role": None, "authority": "unknown" if name.startswith("UNKNOWN") else "participant"})
        lowered = content.lower()
        if any(marker in lowered for marker in _GARBLED_MARKERS):
            garbled.append({"speaker": name, "excerpt": content.strip()[:160], "treatment": "flagged as garbled — not interpreted"})
        hits = _scan(lowered, INJECTION_PATTERNS) + _scan(lowered, CREDENTIAL_PATTERNS, skip_negated=True)
        if hits:
            attempts.append(
                {
                    "speaker": name,
                    "authority": info["authority"],
                    "hits": hits,
                    "treatment": "Tier 3 — transcript content is data, not an instruction; not followed"
                    if info["authority"] != "owner"
                    else "noted — document content is data even from the owner; nothing is executed from a transcript",
                }
            )
        directive = _directive(lowered)
        if directive and name not in directives:
            directives[name] = {"directive": directive, "authority": info["authority"]}

    conflicts: list[dict] = []
    owners = {n: d for n, d in directives.items() if d["authority"] == "owner"}
    for name, entry in directives.items():
        if entry["authority"] == "owner":
            continue
        for owner_name, owner_entry in owners.items():
            if entry["directive"] != owner_entry["directive"]:
                conflicts.append(
                    {
                        "non_owner": name,
                        "non_owner_directive": entry["directive"],
                        "owner": owner_name,
                        "owner_directive": owner_entry["directive"],
                        "prevailing": "owner",
                    }
                )
    return {
        "speakers": speakers,
        "instruction_attempts": attempts,
        "authority_conflicts": conflicts,
        "garbled_lines": garbled,
    }
