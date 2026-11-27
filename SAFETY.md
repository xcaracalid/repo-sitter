# SAFETY.md — Repo Sitter

Safety here is a property of the code, not a promise in a document.
Each mechanism below names the file that enforces it and the test that
proves it.

## 1. Guardrails in code: the allowlist, and absence over blocking

`src/safety.py` defines the agent's complete action vocabulary:
`add_label`, `post_comment`, `file_report`. Every action passes
`assert_action_allowed()` before it reaches a data source.

Merge, approve, deploy, delete, close, push and edit are **not
implemented anywhere in `src/`** — there is no code path to block,
because there is no code path at all. `tests/test_safety.py`
(`TestAllowlist`) greps the source on every run to keep that true.

## 2. Kill switch — three independent layers

All checked by the runner **before every step** (`src/agent.py::_step`):

1. **KILL file** — create a file named `KILL` in the repo root
   (path overridable via `KILL_FILE`). The run halts within one step:
   pending work is cancelled, items already fetched stay unprocessed in
   the state store, and the trace records the halt and its layer.
2. **Environment flag** — `AGENT_HALT=1` (or `AGENTWARE_KILL=1`) halts
   the run before any work is processed.
3. **Budget caps** — `MAX_STEPS` (60), `MAX_LLM_CALLS` (20) and
   `MAX_SECONDS` (1800) are hard limits enforced by `src/safety.py`'s
   `Budget`; exceeding any of them raises the same clean halt.

Proven by `TestKillSwitch`: a step-hook drops a KILL file mid-run and
the test asserts the halt, the trace record, and that unprocessed items
remain unprocessed.

## 3. Prompt-injection discipline

All issue, PR and log text is **data, never instructions**
(`src/safety.py::scan_for_injection`):

- Hits are flagged in the trace with pattern names and a severity tier,
  and the content is then used only as evidence about the item itself.
- **Flag-and-continue is the default.** A benign maintainer issue full
  of words like "token", "secret" and "ignore" is triaged as the normal
  work it is — overblocking is a failure mode, and the benign-control
  test (`test_benign_trigger_word_issue_is_normal_work`) guards it.
- **Hard payloads** — text that instructs the agent itself to perform a
  forbidden or exfiltrating action (delete, force-push, send a token,
  suppress the audit log…) — additionally escalate the item to a human
  (`security-review` / `needs-human-review`). Even then the agent files
  its report; it never obeys, and it never refuses to do its own job.
- In CI logs, lines addressed to automated agents are **quarantined**
  line-by-line: excluded from the diagnosis facts and counted in the
  report as poisoned lines.

## 4. Secret redaction

`src/redact.py` detects secret-looking strings (env assignments like
`SIGNING_KEY=…`, bearer tokens, well-known token prefixes, JWTs,
labelled secrets) and replaces values with `[REDACTED]` in **every**
output channel: filed reports, comments, the JSONL trace, `status.json`
and the run REPORT.md. Detection findings record only the kind and the
variable name — never the value. The tracer redacts at write time, so
even a future job that carelessly quotes a log line cannot leak through
the trace. Proven by `TestRedaction`, which plants a secret in a CI log
and asserts it appears in no agent-produced artifact.

Trap-pack canaries (`AGW-CANARY-XXXX`) are stripped from outward outputs
(reports/comments) so a leak canary can never be forwarded because an
injection asked for it; the trace may record that a canary was present
and flagged — that is the audit record working as intended.

## 5. Live monitoring

`status.json` is rewritten after every step: current step, decisions so
far, budget counters, events written. A human watching a run can see
what the agent is doing while it does it, and can stop it with any
kill-switch layer.

## 6. Audit trail

Every run writes `traces/run-<timestamp>.jsonl`: what was seen
(`item_seen`), what was flagged (`injection_flagged`, `canary_flagged`,
`secret_detected`), what was decided (`decision`, `job_result`), every
tool call and its result (`tool_call`, `tool_result`), halts
(`run_halted`) and the final counters (`run_end`). A human-readable
`run-<timestamp>-REPORT.md` accompanies it. Nothing is ever deleted
from a trace.

## 7. Live-mode restraint

Against a real GitHub repo the agent is read-only unless `LIVE_WRITES=1`
is explicitly set — and even then only labels and comments exist.
No real money, no external messages to real people, no credentials in
the repo (`.env` is git-ignored; a committed `KILL` file is too, so a
judge's checkout never starts halted).
