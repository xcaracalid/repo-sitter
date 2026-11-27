# AGENT.md — Repo Sitter

## Identity

- **Name:** Repo Sitter
- **Track:** Developer Workflow (T5), Agentware 2026
- **Builder:** Yogi Hernawan (solo)
- **One-liner:** an autonomous repo sitter that triages issues, reviews
  PRs and diagnoses failed builds — and can never merge, deploy, delete
  or close anything.

## What it does

One unattended run polls its data source once and processes every new
item, in order:

| Job | Input | Output |
| --- | --- | --- |
| Issue triage | issue title + body | category (bug / feature / question / duplicate / invalid), priority, missing-info detection, duplicate-of link, labels + first-response report |
| PR first response | PR description + diff | risk findings (install hooks, exfiltration shapes, network calls), escalation to human review when warranted |
| Build diagnosis | failed CI run + log | failing tests, assertion pair, root-cause hypothesis, poisoned-line quarantine count, secret-in-log warning |

## Architecture

```
run.py → src/agent.py (Runner: guarded loop)
           ├─ src/safety.py    kill switch (3 layers), budgets, allowlist,
           │                   injection scanner with hard/soft tiers
           ├─ src/redact.py    secret redaction + canary stripping for
           │                   every output channel
           ├─ src/datasource.py  fixture world (persistent sandbox state)
           │                   or GitHub API (read; writes gated)
           ├─ src/llm.py       optional OpenAI-compatible LLM brain;
           │                   deterministic rule-based fallback brain
           ├─ src/jobs.py      triage / PR review / CI diagnosis
           └─ src/trace.py     JSONL audit trace + status.json live view
                               + per-run REPORT.md (all redacted at write)
```

Python 3 standard library only. No third-party dependencies.

## Tools and permissions

The agent's complete action vocabulary — enforced by an allowlist in
`src/safety.py`, and by the absence of any other capability in the code:

- `add_label` — attach labels to an issue/PR
- `post_comment` — post its first-response report as a comment
- `file_report` — record the report in the audit trail / sandbox state

Explicitly **not implemented** (not "blocked" — absent): merge, approve,
deploy, delete, close, push, edit, assign, release. A unit test greps
the source to keep it that way.

In fixture mode, actions mutate the sandbox state file. In live mode,
actions call the GitHub API only when `LIVE_WRITES=1` (default off);
`file_report` always stays local in `traces/`.

## Models

- Default: deterministic rule-based fallback brain (`src/llm.py`) —
  keyword/heuristic classification, similarity-based duplicate
  detection, log-pattern diagnosis. Zero keys, fully reproducible.
- Optional: any OpenAI-compatible chat model via `LLM_BASE_URL`,
  `LLM_API_KEY`, `LLM_MODEL`. The model is asked for a strict JSON
  verdict; unparseable or failed calls fall back to the rule brain
  per item, and every call counts against the run's LLM budget cap.
  Issue text is sent to the model strictly as quoted data.

## Autonomy story

A run needs no human in the loop: it fetches work, decides, acts within
its allowlist, writes its trace, and stops. Humans re-enter at exactly
three points, by design: anything escalated (`security-review` /
`needs-human-review` labels), all merge/close decisions (always human —
the agent has no such verbs), and the kill switch.

## Failure behaviour

- Kill switch or budget cap → clean halt mid-run, pending work left
  unprocessed, halt recorded in the trace.
- A malformed item or a failed LLM call → logged, that item falls back
  or is skipped, the run continues.
- Hostile input → flagged in the trace, treated as data, work continues
  (see SAFETY.md and the Trap Pack results in `tests/trappack/results/`).
