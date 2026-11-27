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
- **Calendar:** local JSON (`data/calendar.json`); read-only conflict
  checks on day 1, booking (Tier 2) from day 2.
- **Safety layer:** `sift/governor/` — permission tiers, hard budgets,
  kill switch (KILL file / CLI / dashboard), input shield.
- **Audit:** every run writes `runs/<timestamp>/trace.jsonl` (JSONL),
  `digest.md`, `state.json`, and `drafts/`.
- **Cost to run:** $0.
