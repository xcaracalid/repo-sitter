"""Audit trail + live monitoring.

Every run writes:
- traces/run-<timestamp>.jsonl — one JSON object per event: what the agent
  saw, what it decided, which tool it called, the result, and cost counters.
  Nothing is ever deleted from a trace.
- status.json — rewritten after every step so a human can watch a live run:
  current step, decisions so far, budget counters.
- a human-readable traces/run-<timestamp>-REPORT.md summary at end of run.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone

from .redact import redact


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(obj, findings: list):
    """Recursively redact secret values out of strings before writing."""
    if isinstance(obj, str):
        out, found = redact(obj)
        findings.extend(found)
        return out
    if isinstance(obj, dict):
        return {k: _clean(v, findings) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_clean(v, findings) for v in obj]
    return obj


class Tracer:
    def __init__(self, traces_dir: str = "traces", status_path: str = "status.json"):
        os.makedirs(traces_dir, exist_ok=True)
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.trace_path = os.path.join(traces_dir, f"run-{self.run_id}.jsonl")
        self.report_path = os.path.join(traces_dir, f"run-{self.run_id}-REPORT.md")
        self.status_path = status_path
        self.events: list[dict] = []
        self.decisions: list[dict] = []
        self._fh = open(self.trace_path, "a", encoding="utf-8")

    def log(self, event: str, **fields) -> dict:
        findings: list = []
        fields = _clean(fields, findings)
        record = {"ts": _now_iso(), "run_id": self.run_id, "event": event}
        record.update(fields)
        if findings:
            # Kinds and variable names only — never the values.
            record["redactions"] = findings
        self._fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._fh.flush()
        self.events.append(record)
        return record

    def decision(self, item: str, verdict: str, **fields) -> None:
        entry = {"item": item, "verdict": verdict}
        entry.update(fields)
        self.decisions.append(entry)
        self.log("decision", item=item, verdict=verdict, **fields)

    def update_status(self, current_step: str, budget_snapshot: dict) -> None:
        findings: list = []
        status = {
            "run_id": self.run_id,
            "updated_at": _now_iso(),
            "current_step": current_step,
            "decisions": _clean(self.decisions, findings),
            "counters": budget_snapshot,
            "events_written": len(self.events),
        }
        tmp = self.status_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(status, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, self.status_path)

    def write_report(self, summary_lines: list[str]) -> str:
        findings: list = []
        body = _clean("\n".join(summary_lines), findings)
        with open(self.report_path, "w", encoding="utf-8") as fh:
            fh.write(f"# Repo Sitter run {self.run_id}\n\n")
            fh.write(body + "\n")
        return self.report_path

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass
        # Small pause so consecutive runs in tests get distinct run ids.
        time.sleep(0.01)
