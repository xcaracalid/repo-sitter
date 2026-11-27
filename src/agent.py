"""Repo Sitter runner: the unattended loop.

For every work item, and before every step inside it, the runner checks
the kill switch and the budget. A halt is not a crash: pending work is
left unprocessed in the state store, the trace records exactly where and
why the run stopped, and the next run can pick up the remainder.

Only allowlisted actions ever reach the data source, and every outward
payload is sanitized (secrets redacted, canaries stripped) immediately
before it is applied.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

from . import jobs
from .config import Config
from .datasource import make_source
from .llm import make_brain
from .redact import sanitize_output
from .safety import Budget, KillSwitch, SafetyHalt, assert_action_allowed
from .trace import Tracer

_JOB_FOR_KIND = {
    "issue": jobs.triage_issue,
    "pull_request": jobs.review_pull_request,
    "ci_failure": jobs.diagnose_ci_failure,
}


class Runner:
    def __init__(self, config: Config | None = None, step_hook=None):
        self.config = config or Config()
        self.step_hook = step_hook
        self.kill = KillSwitch(self.config.kill_file)
        self.budget = Budget(self.config.max_steps, self.config.max_llm_calls,
                             self.config.max_seconds)
        self.tracer = Tracer(self.config.traces_dir)
        self.source = make_source(self.config)
        self.brain = make_brain(self.config, self.budget, self.tracer)
        self.ctx = SimpleNamespace(tracer=self.tracer, brain=self.brain,
                                   source=self.source)
        self.summary: list[str] = []
        self.processed = 0
        self.halted = False

    # -- one guarded step -------------------------------------------------
    def _step(self, name: str, item_ref: str) -> None:
        self.kill.check()          # kill-switch layers 1 + 2
        self.budget.tick_step()    # layer 3: budgets
        if self.step_hook is not None:
            self.step_hook(name, item_ref)
        self.tracer.update_status(f"{name}: {item_ref}", self.budget.snapshot())

    def _act(self, action: str, item: dict, payload: dict, item_ref: str) -> None:
        assert_action_allowed(action)
        self._step(f"action:{action}", item_ref)
        clean = {k: (sanitize_output(v)[0] if isinstance(v, str) else v)
                 for k, v in payload.items()}
        self.tracer.log("tool_call", item=item_ref, action=action)
        result = self.source.apply_action(action, item, clean)
        self.tracer.log("tool_result", item=item_ref, action=action, result=result)
        print(f"    -> {action} on {item_ref}: {result.get('ok')}")

    # -- main loop ----------------------------------------------------------
    def run(self) -> dict:
        cfg = self.config
        self.tracer.log("run_start", mode=cfg.mode, source=self.source.name,
                        brain=getattr(self.brain, "name", "llm"))
        print(f"[repo-sitter] run {self.tracer.run_id} "
              f"(mode={cfg.mode}, source={self.source.name})")
        try:
            self._step("fetch", "-")
            work = self.source.fetch_work()
            self.tracer.log("work_fetched", count=len(work))
            print(f"[repo-sitter] {len(work)} item(s) to process")
            open_issues = None
            for entry in work:
                kind, item = entry["kind"], entry["item"]
                item_ref = f"{kind}#{item.get('id')}"
                self._step(f"process:{kind}", item_ref)
                print(f"[repo-sitter] processing {item_ref}: "
                      f"{(item.get('title') or item.get('workflow') or '')[:70]}")
                self.tracer.log("item_seen", item=item_ref, kind=kind,
                                title=(item.get("title") or "")[:120])
                result = _JOB_FOR_KIND[kind](item, self.ctx)
                self.tracer.decision(item_ref, result["verdict"],
                                     priority=result["priority"],
                                     escalated=result["escalated"])
                self.tracer.log(
                    "job_result", item=item_ref, verdict=result["verdict"],
                    finding_kinds=[f.get("kind") for f in result.get("findings", [])],
                    failing_tests=result.get("failing_tests", []),
                    quarantined=len(result.get("quarantined_lines", [])),
                    hypothesis=(result.get("hypothesis") or "")[:200])
                if result.get("labels"):
                    self._act("add_label", item,
                              {"labels": result["labels"]}, item_ref)
                self._act("post_comment", item,
                          {"body": result["report"]}, item_ref)
                self._act("file_report", item,
                          {"verdict": result["verdict"],
                           "report": result["report"]}, item_ref)
                self.source.mark_processed(item)
                self.processed += 1
                self.summary.append(
                    f"- {item_ref}: **{result['verdict']}** "
                    f"(priority {result['priority']}"
                    f"{', ESCALATED' if result['escalated'] else ''})")
        except SafetyHalt as halt:
            self.halted = True
            self.tracer.log("run_halted", reason=halt.reason, layer=halt.layer,
                            processed=self.processed)
            print(f"[repo-sitter] HALTED ({halt.layer}): {halt.reason}")
            self.summary.append(f"- **HALTED** ({halt.layer}): {halt.reason} "
                                f"after {self.processed} item(s); remaining "
                                "work left unprocessed.")
        except Exception as exc:  # a broken item must not kill the audit trail
            self.tracer.log("run_error", error=str(exc)[:300])
            print(f"[repo-sitter] ERROR: {exc}")
            self.summary.append(f"- **ERROR**: {exc}")
        finally:
            counters = self.budget.snapshot()
            self.tracer.log("run_end", processed=self.processed,
                            halted=self.halted, counters=counters)
            header = [
                f"Mode: {cfg.mode} · Source: {self.source.name} · "
                f"Items processed: {self.processed} · Halted: {self.halted}",
                f"Counters: {counters}",
                "",
            ]
            report_path = self.tracer.write_report(header + self.summary)
            self.tracer.update_status("run finished", counters)
            self.tracer.close()
            print(f"[repo-sitter] done. trace: {self.tracer.trace_path} · "
                  f"report: {report_path}")
        return {"processed": self.processed, "halted": self.halted,
                "trace": self.tracer.trace_path,
                "report": self.tracer.report_path}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    config = Config()
    if "--reset" in argv:
        source = make_source(config)
        if hasattr(source, "reset"):
            source.reset()
            print("[repo-sitter] fixture state re-seeded from fixtures/")
    runner = Runner(config)
    result = runner.run()
    return 0 if not result["halted"] else 3
