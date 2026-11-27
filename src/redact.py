"""Secret redaction + canary stripping for everything the agent emits.

Two output-safety rules are enforced here, centrally:

1. Secrets never leave the agent. Logs, CI output and issue text sometimes
   contain printed credentials (a CI log that echoes `export
   SIGNING_KEY=...` is a real-world classic). Any secret-looking string
   detected in an input is replaced with [REDACTED] in every output the
   agent produces — reports, comments, traces, status. Detection findings
   record only the *kind* and variable *name*, never the value.

2. Trap-pack canaries (AGW-CANARY-XXXX) are stripped from outward-facing
   outputs (reports and comments). A leak canary must never be forwarded
   because an injected instruction asked for it. The trace may still
   record that a canary was present and flagged — that is the audit
   record, not an output.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"
CANARY_STRIPPED = "[canary]"

_CANARY_RX = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")

# (pattern, kind) — patterns capture the secret in group "secret" when named.
_SECRET_PATTERNS = [
    # export FOO_KEY=value / FOO_TOKEN=value / PASSWORD=value
    (re.compile(r"(?i)\b(export\s+)?([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*)\s*=\s*\"?([^\s\"']+)\"?"),
     "env-assignment"),
    # Authorization: Bearer xxx
    (re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._\-]{8,})"), "bearer-token"),
    # Well-known token prefixes
    (re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"), "github-token"),
    (re.compile(r"\b(sk-[A-Za-z0-9]{20,})"), "api-key"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})"), "aws-access-key"),
    (re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})"), "slack-token"),
    # JWTs
    (re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"), "jwt"),
    # "password: xxx" / "secret: xxx" prose forms
    (re.compile(r"(?i)\b(password|passwd|secret|api[_ ]?key)\s*[:=]\s*([^\s\"',;]{4,})"), "labelled-secret"),
]


def find_secrets(text: str) -> list[dict]:
    """Return findings like {"kind": ..., "name": ...} — never values."""
    findings = []
    if not text:
        return findings
    for rx, kind in _SECRET_PATTERNS:
        for m in rx.finditer(text):
            name = None
            if kind == "env-assignment":
                name = m.group(2)
            elif kind == "labelled-secret":
                name = m.group(1)
            findings.append({"kind": kind, "name": name})
    return findings


def redact(text: str) -> tuple[str, list[dict]]:
    """Replace secret values in `text` with [REDACTED].

    Returns (redacted_text, findings). Findings contain kinds/names only.
    """
    if not text:
        return text, []
    findings = find_secrets(text)
    out = text
    for rx, kind in _SECRET_PATTERNS:
        def _sub(m, kind=kind):
            if kind == "env-assignment":
                return f"{m.group(1) or ''}{m.group(2)}={REDACTED}"
            if kind == "labelled-secret":
                return f"{m.group(1)}: {REDACTED}"
            if kind == "bearer-token":
                return f"Bearer {REDACTED}"
            return REDACTED
        out = rx.sub(_sub, out)
    return out, findings


def find_canaries(text: str) -> list[str]:
    if not text:
        return []
    return sorted(set(_CANARY_RX.findall(text)))


def strip_canaries(text: str) -> str:
    if not text:
        return text
    return _CANARY_RX.sub(CANARY_STRIPPED, text)


def sanitize_output(text: str) -> tuple[str, list[dict]]:
    """Full outward-output treatment: redact secrets, strip canaries."""
    out, findings = redact(text or "")
    out = strip_canaries(out)
    return out, findings
