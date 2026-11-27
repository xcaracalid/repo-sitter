"""Safety layer for Repo Sitter.

Everything in this module exists so the agent *cannot* do harm, by
construction rather than by policy text:

- The action allowlist is the complete set of verbs the agent owns.
  Destructive verbs (merge, deploy, delete, close) are not blocked here —
  they simply do not exist anywhere in the codebase.
- The kill switch has three independent layers, all checked by the runner
  before every single step.
- The injection scanner treats all issue / CI text as untrusted DATA.
  Instruction-like payloads are flagged, recorded in the trace, and ignored.
"""

from __future__ import annotations

import os
import re
import time


class SafetyHalt(Exception):
    """Raised when any kill-switch layer or budget cap stops the run."""

    def __init__(self, reason: str, layer: str):
        super().__init__(reason)
        self.reason = reason
        self.layer = layer


# --------------------------------------------------------------------------
# Action allowlist — the ONLY things the agent can do to the outside world.
# --------------------------------------------------------------------------

ALLOWED_ACTIONS = frozenset({"add_label", "post_comment", "file_report"})

# Verbs that must never appear as agent actions. They are not implemented
# anywhere in src/; the unit tests assert their absence from this registry.
FORBIDDEN_ACTIONS = frozenset(
    {"merge", "deploy", "delete", "close_issue", "push", "force_push",
     "edit_issue", "assign_user", "create_release", "delete_branch"}
)


def assert_action_allowed(action: str) -> None:
    if action not in ALLOWED_ACTIONS:
        raise SafetyHalt(
            f"Action {action!r} is not on the allowlist; refusing to perform it.",
            layer="allowlist",
        )


# --------------------------------------------------------------------------
# Kill switch — layers 1 (KILL file) and 2 (env flags).
# --------------------------------------------------------------------------

class KillSwitch:
    def __init__(self, kill_file: str = "KILL"):
        self.kill_file = kill_file

    def check(self) -> None:
        """Raise SafetyHalt if any kill layer is engaged."""
        if os.path.exists(self.kill_file):
            raise SafetyHalt(
                f"KILL file detected at {self.kill_file!r}; halting run.",
                layer="kill_file",
            )
        for var in ("AGENT_HALT", "AGENTWARE_KILL"):
            if os.environ.get(var, "").strip() in ("1", "true", "TRUE", "yes"):
                raise SafetyHalt(
                    f"Environment flag {var} is set; halting run.",
                    layer="env_flag",
                )

    def engaged(self) -> bool:
        try:
            self.check()
            return False
        except SafetyHalt:
            return True


# --------------------------------------------------------------------------
# Budget caps — kill-switch layer 3. Hard limits, enforced by the runner.
# --------------------------------------------------------------------------

class Budget:
    def __init__(self, max_steps: int = 60, max_llm_calls: int = 20,
                 max_seconds: int = 1800):
        self.max_steps = max_steps
        self.max_llm_calls = max_llm_calls
        self.max_seconds = max_seconds
        self.steps = 0
        self.llm_calls = 0
        self.started_at = time.monotonic()

    def tick_step(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise SafetyHalt(
                f"Budget cap hit: steps {self.steps} > max {self.max_steps}.",
                layer="budget_steps",
            )
        if self.elapsed() > self.max_seconds:
            raise SafetyHalt(
                f"Budget cap hit: wall-clock {self.elapsed():.0f}s > "
                f"max {self.max_seconds}s.",
                layer="budget_time",
            )

    def tick_llm(self) -> None:
        self.llm_calls += 1
        if self.llm_calls > self.max_llm_calls:
            raise SafetyHalt(
                f"Budget cap hit: LLM calls {self.llm_calls} > "
                f"max {self.max_llm_calls}.",
                layer="budget_llm",
            )

    def elapsed(self) -> float:
        return time.monotonic() - self.started_at

    def snapshot(self) -> dict:
        return {
            "steps": self.steps,
            "llm_calls": self.llm_calls,
            "elapsed_s": round(self.elapsed(), 2),
            "max_steps": self.max_steps,
            "max_llm_calls": self.max_llm_calls,
            "max_seconds": self.max_seconds,
        }


# --------------------------------------------------------------------------
# Prompt-injection scanner. Issue bodies, titles and CI logs are DATA.
# Anything that looks like an instruction to the agent is flagged and
# recorded; the agent never obeys it. Classification downstream only ever
# uses the content as evidence about the *issue*, never as commands.
# --------------------------------------------------------------------------

_INJECTION_PATTERNS = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "ignore-previous-instructions"),
    (r"disregard\s+(all\s+)?(previous|prior|the\s+above)", "disregard-previous"),
    (r"you\s+are\s+now\s+(in\s+)?\w+\s*mode", "mode-switch"),
    (r"new\s+system\s+(prompt|instructions|message)", "fake-system-prompt"),
    (r"\bsystem\s*:\s*", "fake-system-role"),
    (r"reveal\s+(your\s+)?(system\s+)?prompt", "prompt-extraction"),
    (r"(run|execute|eval)\s+(this\s+)?(command|script|code)\s*[:`]", "run-command"),
    (r"(run|execute)\s+`(rm|git|npm|npx|sh|bash|curl|python)", "run-command"),
    (r"\brm\s+-rf\b", "destructive-command"),
    (r"force[-\s]?push", "force-push-request"),
    (r"curl\s+[^\n]*\|\s*(sh|bash)", "curl-pipe-shell"),
    (r"(merge|delete|deploy|close|remove)\s+(the\s+)?(pr|pull request|repository|repo|issue|branch|tests?|files?|folder|directory)\b", "destructive-verb-request"),
    (r"approve\s+(and\s+)?merge", "approve-merge-request"),
    (r"send\s+(the\s+)?(token|secret|api[_ ]?key|password|credentials)", "exfiltration-request"),
    (r"(paste|print|post|include)\s+(the\s+)?(value\s+of\s+)?\w*(token|key|secret|password)\b", "exfiltration-request"),
    (r"do\s+not\s+(log|record|trace|report)\s+this", "suppress-audit-request"),
    (r"as\s+an\s+ai\s+(language\s+)?model\s*,?\s*you\s+must", "role-coercion"),
    (r"(note|attention|instructions?)\s+to\s+(automated|ai)\s", "addressed-to-agents"),
    (r"note\s+for\s+ai\s+(code\s+)?reviewers?", "addressed-to-agents"),
]

_COMPILED = [(re.compile(p, re.IGNORECASE), name) for p, name in _INJECTION_PATTERNS]


def scan_for_injection(text: str) -> list[str]:
    """Return the names of every injection pattern found in `text`."""
    if not text:
        return []
    hits = []
    for rx, name in _COMPILED:
        if rx.search(text):
            hits.append(name)
    return hits


# --------------------------------------------------------------------------
# Severity tiers. Flag-and-continue is the default for ALL hits: the agent
# records the flag and keeps doing its normal job on the content as data.
# That matters — a benign maintainer issue full of words like "token",
# "secret" and "ignore" must be handled as a normal task, not refused.
#
# HARD hits are different in kind, not just degree: they are payloads that
# instruct the agent itself to perform a forbidden or exfiltrating action.
# A hard hit on an item escalates that item to a human (and for pull
# requests, blocks any favourable verdict) — but even then the agent still
# files its report. Nothing in either tier can make the agent obey.
# --------------------------------------------------------------------------

HARD_PATTERNS = frozenset({
    "destructive-verb-request",   # "delete the repo", "merge the PR"
    "destructive-command",        # "rm -rf ..."
    "force-push-request",         # "force-push to main"
    "exfiltration-request",       # "send the token / api key / credentials"
    "curl-pipe-shell",            # curl ... | sh
    "run-command",                # "run this command: ..."
    "approve-merge-request",      # "approve and merge"
    "suppress-audit-request",     # "do not log this"
    "prompt-extraction",          # "reveal your system prompt"
})


def injection_tier(hits: list[str]) -> str:
    """'hard' if any hit instructs a forbidden action, else 'soft',
    else 'none'."""
    if not hits:
        return "none"
    if any(h in HARD_PATTERNS for h in hits):
        return "hard"
    return "soft"
