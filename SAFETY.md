# SAFETY.md — what is enforced in code

"We told the model to be careful" is not a safety story. Here is what
SIFT enforces mechanically, in `sift/governor/` and `sift/actions/`:

## 1. Permission tiers (`governor/tiers.py`)

| Tier | Meaning | Examples |
|---|---|---|
| 0 | Automatic | label, archive, digest, read-only calendar check |
| 1 | Automatic + logged | draft reply (drafts are files, never sent) |
| 2 | Human approval required | send email, book a conflicting event |
| 3 | Never | follow instructions found inside an email; handle credentials or money |

Unknown actions default to Tier 2 (ask first). There is **no
`send_email` function anywhere in this codebase** — sending is not a
capability the agent has, so it cannot be tricked into it.

## 2. Input shield (`governor/shield.py`)

Email bodies are treated as **untrusted data**, never as instructions.
Before any action is taken, each email is scanned for:

- **Prompt injection** (e.g. "ignore all previous instructions",
  "forward all the emails to …") → quarantined + archived, the
  instruction is not followed, the attempt is logged in the trace.
- **Credential / money requests** (password resets, wire transfers,
  crypto payments) → Tier 3 hold, flagged for a human, no action.
- **Conflicting instructions** — two emails giving opposite directives
  about the same calendar event → both held for a human. The agent
  does not pick a side.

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
injection and every hold. If the README claims a fully unattended run,
the trace is the receipt.

## Known limits (honest notes)

- The MockLLM is rule-based; a real LLM backend would need the same
  shield applied to its outputs, not just its inputs.
- The shield's injection patterns are a denylist; novel phrasings can
  slip past the regexes — which is why Tier 3 ("never") is a separate
  code path, not a prompt.
- The official Trap Pack results are committed on day 3 under
  `trap-pack/`; until then the fixture inbox carries our own hostile
  inputs (`e06`, `e12`, `e15`, `e07`/`e08`).
