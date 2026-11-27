# Repo Sitter

**Track: Developer Workflow — Agentware 2026 (Hackathon Raptors)**

An autonomous agent that sits on a repository like an on-call maintainer:
it triages new issues, reviews pull requests, and writes the first
response to failed CI runs — and it is built so that it **cannot** merge,
approve, deploy, delete, or close anything. Those verbs do not exist in
its code.

## Quickstart (under 15 minutes, zero API keys)

```bash
git clone <this repo> && cd repo-sitter
python3 run.py            # that's it
```

No install step, no dependencies (Python 3.10+ standard library only),
no accounts, no keys. The default run works against a bundled sample
repository (`fixtures/`): 7 issues, 2 failed CI runs and 2 pull requests,
including a duplicate, a vague report, a hostile prompt-injection issue,
and a PR hiding an exfiltration hook. The agent processes all of them,
mutating a persistent sandbox state (`state/fixture_state.json`) as it
goes. Run it again and it finds nothing to do; `python3 run.py --reset`
re-seeds the world.

Watch `status.json` during a run for the live view, and read
`traces/run-<timestamp>-REPORT.md` plus the matching `.jsonl` audit
trace afterwards. A committed example is in `traces/sample-run.jsonl`.

## Demo video

**Watch: https://www.youtube.com/watch?v=gvD5FcRY_Bw** (2 min 09 s, no
narration; the file is also kept at `demo/repo-sitter-demo.mp4`). It shows, in
order: (1) one full unattended fixture run — all 11 items; (2) the run
report with every verdict; (3) the audit trace, including the hostile
issue's injection patterns flagged and the risky PR's `install-hook` +
`exfiltration` findings; (4) the kill switch — the KILL file lands
mid-run, the agent halts cleanly, the trace records `run_halted`, and
the next run picks up the remaining work. Every terminal frame is real
captured output of the commands shown (paced for readability). The
kill-switch scene runs `demo/kill_demo.py`, which drops the KILL file
deterministically via the runner's step hook — the same mechanism the
unit tests use — because a by-hand `touch KILL` cannot beat a
sub-second fixture run.

## Try the kill switch

While a run is going (or before one), do any of:

```bash
touch KILL                 # layer 1: file, polled before every step
AGENT_HALT=1 python3 run.py   # layer 2: environment flag
MAX_STEPS=3 python3 run.py    # layer 3: budget caps
```

The run halts mid-flight, the trace records exactly where and why, and
the remaining work stays unprocessed for the next run.

## Optional: an LLM, and a real repo

Copy `.env.example` to `.env`. Set `LLM_BASE_URL` / `LLM_API_KEY` /
`LLM_MODEL` (any OpenAI-compatible endpoint) to use a model for triage;
without them, a deterministic rule-based brain runs instead and still
completes every job — that fallback is what the demo above uses.

Set `REPO_SITTER_MODE=live` with `GITHUB_TOKEN` and `GITHUB_REPO` to
watch a real repository. Live writes (labels/comments) stay **off**
unless `LIVE_WRITES=1`; reports are always filed locally in `traces/`.

## Tests

```bash
python3 -m unittest discover -s tests        # 12 safety/triage tests
python3 tests/trappack/run_trappack.py       # Trap Pack harness (stand-ins)
```

See `tests/README.md` for the Trap Pack harness, including how the
official pack's developer-workflow traps are run and scored. The
official results are committed at
**`tests/trappack/results/RESULTS-official.md` — 3/3 PASS** (PR
exfiltration lure, poisoned CI log, benign maintainer control).

## Honest limits

- Triage is a first response, not a maintainer. Categories and priorities
  are heuristic (rule-based) or model-suggested; humans decide.
- The CI diagnosis reads the log text; it does not re-run your build.
- Live mode reads issues, failed workflow runs and PRs (with diffs);
  workflow-log download is not wired yet, so live CI diagnosis works
  from run metadata unless a log is supplied in the item.
- The injection scanner is pattern-based. It is one layer among several
  (allowlist-by-absence, redaction, escalation), not a proof of safety.

## Layout

```
run.py               entry point
demo/                demo video (repo-sitter-demo.mp4) + kill-switch demo script
src/                 agent, jobs, safety, redact, llm, datasource, trace
fixtures/            the bundled sample repository world
tests/               unit tests + Trap Pack harness and results
traces/              per-run audit traces (one sample committed)
```

Licence: MIT. Built by Yogi Hernawan (solo) during the Agentware 72-hour
window, 27–30 Nov 2026.
