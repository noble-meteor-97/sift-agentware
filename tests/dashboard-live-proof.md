# Dashboard live proof — day 2 (28 Nov 2026)

Setup: dashboard server on :8123 + a slowed run (`python main.py run --delay 1.5`,
15 emails ≈ 22 s) so the live state could be observed mid-flight.

Observed via `GET /api/status` while the run was still going:

```
MID-RUN: run_status=running emails_seen=3 needs_human=0 kill_armed=False
```

Then `POST /api/kill` (the dashboard STOP EVERYTHING button) was pressed:

```
AFTER KILL: run_status=killed_mid_run kill_armed=True
RUN OUTPUT: Status: **killed_mid_run**
```

So the dashboard (a) streams the running run's state from its `live.json`
snapshots — status, emails seen, budget, needs-human queue, proposals —
and (b) its kill button arms the same KILL file the runner checks before
every email, stopping a live run mid-flight. Run evidence: the killed
run's folder under `runs/` (status `killed_mid_run` in its digest.md).
