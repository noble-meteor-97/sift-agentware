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
KEEP_WORDS = ("keep", "tetap jalan", "jangan dibatalkan", "do not cancel", "confirm")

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
