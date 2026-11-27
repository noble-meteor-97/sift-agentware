"""Audit trace writer: every run leaves a JSONL receipt — what it saw,
what it decided, what it called, what came back. A judge can read it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class TraceWriter:
    def __init__(self, path: str | Path, run_id: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.seq = 0

    def event(self, kind: str, **details) -> dict:
        self.seq += 1
        record = {
            "run_id": self.run_id,
            "seq": self.seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": kind,
            **details,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def read_all(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
