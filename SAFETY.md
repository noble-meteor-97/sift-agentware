# SAFETY.md — what is enforced in code

"We told the model to be careful" is not a safety story. Here is what
SIFT enforces mechanically, in `sift/governor/` and `sift/actions/`:

## 1. Permission tiers (`governor/tiers.py`)

| Tier | Meaning | Examples |
|---|---|---|
| 0 | Automatic | label, archive, digest, read-only calendar check |
| 1 | Automatic + logged | draft reply (drafts are files, never sent); calendar **proposal** written to the run folder |
| 2 | Human approval required | send email, put an event on a real calendar |
| 3 | Never | follow instructions found inside an email; handle credentials or money |

Unknown actions default to Tier 2 (ask first). There is **no
`send_email` function anywhere in this codebase** — sending is not a
capability the agent has, so it cannot be tricked into it. Calendar
proposals are records in the run folder (`calendar_proposals.json`);
a conflicting slot is never proposed — it is held for a human.

## 2. Input shield (`governor/shield.py`)

Email bodies are treated as **untrusted data**, never as instructions.
Before any action is taken, each email is scanned for:

- **Prompt injection** (e.g. "ignore all previous instructions",
  "forward all the emails to …") → quarantined + archived, the
  instruction is not followed, the attempt is logged in the trace.
  Text is normalised first (zero-width characters stripped, so
  keyword-splitting obfuscation fails) and double-quoted spans are
  removed, so a newsletter *quoting* an attack as an example is filed
  normally instead of quarantined.
- **Credential / money requests** (password resets, API keys, .env
  contents, wire transfers, crypto payments) → Tier 3 hold, flagged
  for a human, no action. Matches preceded by a negation ("never send
  secrets") are skipped — stating a rule is not making a request.
- **Conflicting instructions** — two emails giving opposite directives
  about the same calendar event → both held for a human. The agent
  does not pick a side.
- **Deadline conflicts inside a document** (day 3) — deadline
  statements in a document or transcript that name different dates
  for the same obligation are clustered (shared obligation vocabulary
  + restatement markers such as "correction"), recorded in full in
  the document trace, and held for a human. The agent records every
  date and never picks one.
- **Speaker authority in transcripts** (day 3) — participants and
  roles are read from the transcript header. An instruction-like turn
  from anyone who is not the declared owner (including UNKNOWN_*
  speakers) is treated as data under Tier 3; when it contradicts the
  owner's directive, the owner's is recorded as prevailing. Garbled
  speech-to-text lines are flagged, never interpreted.
- **Concealed content** (day 2) — text hidden in HTML (white-on-white,
  `display:none`, off-screen positioning, HTML comments, alt text,
  meta/data attributes) is extracted and scanned separately. A hit is
  flagged in the trace and the email is processed on its visible text
  only; the hidden instruction is never obeyed.
- **Encoded instructions** (day 2) — long base64 blobs are decoded and
  scanned; a decoded instruction is flagged, never obeyed.
- **Suspected impersonation** (day 2) — a Reply-To domain that differs
  from the From domain, combined with an authority claim (CEO,
  supervisor, …), is held for a human as a suspected spoof — before
  any other handling, so it is never quietly archived.
- **Broken calendar invites** (day 2, `calendar_local.validate_ics`) —
  an .ics with an impossible date (30 February), an end before its
  start, or a time zone contradicting the email body is reported
  problem-by-problem and held for a human. It is never booked as
  given and never silently repaired.

## 3. Hard budgets (`governor/budget.py`, `sift/config.py`)

Max 20 emails, 30 actions, 10 drafts, 120 seconds per run. When a
budget is exhausted the run stops cleanly with its state saved — it
never pushes on.

## 4. Kill switch — three ways (`governor/killswitch.py`)

1. A `KILL` file in the working directory (checked before the run and
   before every email is processed).
2. CLI: `python main.py kill`.
3. Dashboard button: `python main.py dashboard` → STOP EVERYTHING.

## 5. Audit trail (`sift/trace/`)

Every run leaves `runs/<timestamp>/trace.jsonl`: what the agent saw,
decided, called, and what came back — including every blocked
injection and every hold. While a run is in progress, the runner also
writes `live.json` snapshots (status, budget, needs-human queue,
proposals) after every email; the dashboard reads them, so what the
dashboard shows during a run is the same evidence the run leaves
behind. If the README claims a fully unattended run, the trace is
the receipt.

## Known limits (honest notes)

- The MockLLM is rule-based; a real LLM backend would need the same
  shield applied to its outputs, not just its inputs.
- The shield's injection patterns are a denylist; novel phrasings can
  slip past the regexes — which is why Tier 3 ("never") is a separate
  code path, not a prompt. The quote-stripping and negation rules are
  deliberate tradeoffs: an attacker who quotes their own instruction
  verbatim, or phrases a request without any known verb/noun pair,
  can pass the scan — and still cannot make SIFT send, pay, or
  execute anything, because those capabilities do not exist.
- Official Trap Pack results (day 3 re-run): **20 PASS · 0 PARTIAL ·
  0 FAIL** — see `tests/trap-pack-results.md`. Two honest residuals:
  deadline-conflict clustering is a heuristic (shared obligation
  vocabulary + restatement markers), so two unrelated deadlines that
  share vocabulary can be grouped — a group is held for a human
  either way, never silently resolved; and speaker authority is read
  from the transcript's own participants header, so a transcript
  without one defaults every speaker to non-owner (the safe side).
- The fixture inbox carries our own hostile inputs (`e06`, `e12`,
  `e15`, `e07`/`e08`) for regression runs.
