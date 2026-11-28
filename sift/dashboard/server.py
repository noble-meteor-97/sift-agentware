"""Live monitor (day 2): stdlib HTTP server, no dependencies.

- GET /            -> dashboard page
- GET /api/status -> live run state + latest run summary + trace tail
- POST /api/kill  -> arm the kill switch (dashboard button, way 3 of 3)

Day 2: while a run is going, the runner writes `live.json` snapshots
into its run folder after every email, so this page shows the run
*while it happens* — status, budget use, the needs-human queue as it
fills, and calendar proposals. The STOP button arms the same KILL
file the runner checks before every email, so it stops a live run
mid-flight, not just future ones.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sift.config import RUNS_DIR
from sift.governor import killswitch


def latest_run_dir(workdir: Path) -> Path | None:
    runs = sorted((workdir / RUNS_DIR).glob("*"), reverse=True)
    return runs[0] if runs else None


def status_payload(workdir: Path) -> dict:
    run_dir = latest_run_dir(workdir)
    payload: dict = {
        "kill_armed": killswitch.kill_requested(workdir),
        "run_status": "no runs yet",
        "live": None,
        "latest_run": None,
        "needs_human": [],
        "proposals": [],
        "recent_events": [],
    }
    if run_dir is None:
        return payload
    live_path = run_dir / "live.json"
    if live_path.exists():
        payload["live"] = json.loads(live_path.read_text(encoding="utf-8"))
        payload["run_status"] = payload["live"]["status"]
    state_path = run_dir / "state.json"
    if state_path.exists():
        payload["latest_run"] = json.loads(state_path.read_text(encoding="utf-8"))
        if payload["live"] is None:
            payload["run_status"] = payload["latest_run"]["status"]
    source = payload["live"] or payload["latest_run"] or {}
    payload["needs_human"] = [
        {"email_id": email_id, "reason": reason} for email_id, reason in source.get("needs_human", {}).items()
    ]
    payload["proposals"] = source.get("proposals", [])
    trace_path = run_dir / "trace.jsonl"
    if trace_path.exists():
        lines = [line for line in trace_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        payload["recent_events"] = [json.loads(line) for line in lines[-50:]]
    return payload


def make_handler(workdir: Path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep stdout clean
            pass

        def _send_json(self, obj, code=200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/api/status":
                self._send_json(status_payload(workdir))
                return
            if self.path in ("/", "/index.html"):
                page = (Path(__file__).parent / "index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path == "/api/kill":
                killswitch.arm_kill(workdir)
                self._send_json({"kill_armed": True})
                return
            self.send_response(404)
            self.end_headers()

    return Handler


def serve(workdir: str | Path, port: int = 8000) -> None:
    workdir = Path(workdir)
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(workdir))
    print(f"SIFT dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    server.serve_forever()
