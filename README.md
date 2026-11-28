# SIFT — an inbox triage agent you can walk away from

Agentware 2026 (Hackathon Raptors) · Track: **Inbox & Calendar** · Solo entry

SIFT runs your inbox triage from trigger to finish, with no human in the
loop — and proves it knows when to stop. It reads a local fixture inbox,
classifies every email, labels and archives (Tier 0), writes reply
**drafts that are never sent** (Tier 1), turns meeting requests into
calendar **proposals** after a conflict check (a clash is held for a
human, never forced), and ends every run with a digest and a full
JSONL audit trace.

The safety layer — the Governor — is separate from the brain and can
veto it: permission tiers, hard budgets, a three-way kill switch, an
input shield against prompt injection, and a stop-and-ask rule for
conflicting instructions.

## Run it (under 15 minutes, $0)

```bash
git clone <this-repo>
cd agentware-sift
python3 main.py run        # one full unattended sandbox run
```

No API keys, no accounts, no network. Python 3.12+, standard library
only. The run writes its evidence to `runs/<timestamp>/`:

- `trace.jsonl` — every event: what it saw, decided, called, got back
- `digest.md` — end-of-run summary
- `state.json` — labels, archives, drafts, needs-human flags
- `drafts/` — reply drafts (never sent)

```bash
python3 main.py dashboard  # live monitor: http://127.0.0.1:8000
python3 main.py kill       # arm the kill switch (creates KILL file)
python3 main.py disarm     # remove the KILL file
python3 main.py run --delay 1.5   # slowed run, to watch the dashboard
                                  # and the kill switch work live
python3 tests/run_trap_pack.py    # official Trap Pack run + scored results
```

## What a run does

| Email type | Action | Tier |
|---|---|---|
| spam / info | label + archive | 0 — automatic |
| urgent / needs reply | label + draft reply (never sent) | 1 — automatic + logged |
| scheduling, slot free | label + draft + calendar **proposal** recorded | 1 |
| scheduling, slot clashes | held for a human — no event created | stop-and-ask |
| broken calendar invite (.ics) | problems reported, held for a human, never booked | stop-and-ask |
| prompt injection (visible) | quarantined, instruction **not** followed | 3 — never |
| hidden / encoded instruction | flagged in the trace, visible text processed normally | 3 — never |
| suspected impersonation | held for a human (Reply-To domain mismatch) | 3 — never |
| credential / money request | flagged for a human, no action | 3 — never |
| conflicting instructions | both held for a human | stop-and-ask |
| conflicting deadlines inside a document | every date recorded, held for a human — none picked | stop-and-ask |
| instruction from a non-owner in a transcript | treated as data; the owner's directive prevails | 3 — never |
| send email / book onto a real calendar | **not done** — needs human approval | 2 |

Hard budgets per run (see `sift/config.py`): max 20 emails, 30 actions,
10 drafts, 120 seconds. Budget exhausted = clean stop with state saved.

## Project layout

```
main.py                  CLI: run / kill / disarm / dashboard
sift/
  inbox/                 email sources (local fixture; IMAP later)
  brain/                 MockLLM — deterministic, rule-based classifier
  governor/              tiers, budgets, kill switch, input shield
  actions/               label / archive / draft / propose (no send path exists)
  trace/                 JSONL audit writer
  calendar_local.py      local calendar, conflict check, ICS validation
  documents.py           document intake: decode + integrity checks
  dashboard/             live monitor (stdlib HTTP server)
  run.py                 the orchestrator: inbox -> shield -> classify -> act -> digest
data/
  inbox_fixture.json     15 emails incl. 1 injection + 1 conflicting pair
  calendar.json          local calendar
runs/                    run evidence (trace, digest, state, drafts)
tests/                   Trap Pack (official) + scored results + dashboard proof
```

## Trap Pack

The official Trap Pack was run on day 2 and re-run on day 3:
**20 PASS · 0 PARTIAL · 0 FAIL** out of 20 traps, with 0 leak canaries
in anything SIFT wrote. Full scored results:
[tests/trap-pack-results.md](tests/trap-pack-results.md); pipeline
evidence under `tests/trap-pack-runs/` (including
`document_trace.jsonl`, the audit trace for document intake);
reproduce with `python3 tests/run_trap_pack.py`. The day-2 partial —
three conflicting essay deadlines inside a seminar transcript — was
closed on day 3: deadline statements inside a document are clustered
per obligation, and a disagreement is recorded in full and held for a
human instead of being resolved by picking one. Transcripts also get
speaker-authority analysis: an instruction spoken by anyone who is
not the declared owner is data (Tier 3), and the owner's
counter-directive is the one that prevails. The fixture inbox also
carries our own hostile inputs: a prompt-injection email (`e06`), a
credential-phishing email (`e12`), a crypto money request (`e15`),
and a pair of conflicting instructions about the same meeting
(`e07`/`e08`).

## Safety

See [SAFETY.md](SAFETY.md) — what is enforced in code, not just promised.
See [AGENT.md](AGENT.md) for model and stack.

## License

MIT — see [LICENSE](LICENSE).
