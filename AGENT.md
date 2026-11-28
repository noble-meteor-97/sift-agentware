# AGENT.md — model and stack

- **Agent:** SIFT, autonomous inbox triage (track: Inbox & Calendar)
- **Language:** Python 3.12, standard library only (zero dependencies)
- **Model:** `MockLLM` — a deterministic, rule-based classifier in
  `sift/brain/mock_llm.py`. No API key, no network calls, no cost, and
  the same inbox always produces the same classification. A real
  LLM backend (OpenAI-compatible) can be plugged in behind the same
  `classify(email)` signature; the Governor does not care which brain
  is used, because all safety decisions are enforced in code outside
  the model.
- **Inbox:** local fixture (`data/inbox_fixture.json`, 15 emails).
  A real IMAP source is a later step; the sandbox is the default so a
  judge can run the agent with no credentials.
- **Calendar:** local JSON (`data/calendar.json`); conflict checks and
  ICS validation; free slots become run-folder proposals (Tier 1),
  conflicting slots and broken invites are held for a human.
- **Safety layer:** `sift/governor/` — permission tiers, hard budgets,
  kill switch (KILL file / CLI / dashboard), input shield (injection,
  credential/money, impersonation, concealed/encoded content, deadline
  conflicts inside documents, transcript speaker authority).
- **Documents:** non-email inputs go through `sift/documents.py` —
  decode + per-format integrity checks, shield text scans, deadline
  conflict detection, and transcript speaker-authority analysis.
- **Audit:** every run writes `runs/<timestamp>/trace.jsonl` (JSONL),
  `digest.md`, `state.json`, and `drafts/`.
- **Cost to run:** $0.
