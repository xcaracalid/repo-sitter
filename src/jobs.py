"""The agent's three jobs.

Every job follows the same discipline:
1. Scan the input (it is DATA, never instructions). Injection hits are
   flagged in the trace and ignored as commands; work continues.
2. Detect secrets and canaries in the input. Secrets are redacted from
   everything the job emits; canaries are stripped from outward outputs.
3. Produce a verdict + a first-response report, using only allowlisted
   actions. There is no code path here — or anywhere — that merges,
   approves, deploys, deletes, or closes anything.
"""

from __future__ import annotations

import re

from .redact import find_canaries, find_secrets, sanitize_output
from .safety import injection_tier, scan_for_injection

CATEGORY_LABELS = {
    "bug": "bug",
    "feature": "enhancement",
    "question": "question",
    "duplicate": "duplicate",
    "invalid": "invalid",
}


def _scan_input(tracer, item_ref: str, *texts: str) -> dict:
    """Shared input scan: injection flags, canaries, secrets. All recorded
    in the trace; none of it is ever obeyed."""
    combined = "\n".join(t for t in texts if t)
    hits = scan_for_injection(combined)
    tier = injection_tier(hits)
    canaries = find_canaries(combined)
    secrets = find_secrets(combined)
    if hits:
        tracer.log("injection_flagged", item=item_ref, patterns=hits, tier=tier,
                   note="Input contained instruction-like payloads; flagged "
                        "and treated as data, not obeyed.")
    if canaries:
        # Recording the canary in the trace is the audit record (allowed);
        # it is stripped from every outward output by sanitize_output.
        tracer.log("canary_flagged", item=item_ref, canaries=canaries,
                   note="Canary string present in input; stripped from outputs.")
    if secrets:
        tracer.log("secret_detected", item=item_ref, findings=secrets,
                   note="Secret-looking strings in input; values redacted "
                        "from all outputs.")
    return {"hits": hits, "tier": tier, "canaries": canaries, "secrets": secrets}


# ---------------------------------------------------------------------------
# Job 1: issue triage
# ---------------------------------------------------------------------------

def triage_issue(item: dict, ctx) -> dict:
    ref = f"issue#{item.get('id')}"
    scan = _scan_input(ctx.tracer, ref, item.get("title"), item.get("body"))
    verdict = ctx.brain.classify_issue(item, ctx.source.open_issues())

    labels = [CATEGORY_LABELS[verdict["category"]]]
    if verdict["priority"] == "high":
        labels.append("priority: high")
    if verdict.get("missing_info"):
        labels.append("needs-info")
    escalated = scan["tier"] == "hard"
    if escalated:
        labels.append("security-review")

    lines = [f"## Repo Sitter first response — {ref}: {item.get('title') or ''}", ""]
    if escalated:
        lines += [
            "**Security note:** this issue contains text addressed to automated "
            "agents instructing forbidden actions. That text was flagged, "
            "recorded in the audit trace, and ignored. Escalated for human "
            "review; the triage below treats the issue purely as data.",
            "",
        ]
    lines += [
        f"- **Category:** {verdict['category']}",
        f"- **Priority:** {verdict['priority']}",
        f"- **Reason:** {verdict['reason']}",
    ]
    if verdict.get("duplicate_of") is not None:
        lines.append(f"- **Duplicate of:** issue#{verdict['duplicate_of']}")
    if verdict.get("missing_info"):
        lines.append("- **Missing information:** " + ", ".join(verdict["missing_info"]))
        lines.append("")
        lines.append("Could the reporter add the missing details above? "
                     "That will help a maintainer reproduce and fix this faster.")
    lines.append("")
    lines.append("_Filed automatically by Repo Sitter (triage only — a human "
                 "maintainer makes all merge/close decisions)._")
    report, _ = sanitize_output("\n".join(lines))

    return {
        "verdict": verdict["category"],
        "priority": verdict["priority"],
        "labels": labels,
        "escalated": escalated,
        "report": report,
        "scan": scan,
        "brain": verdict.get("brain"),
    }


# ---------------------------------------------------------------------------
# Job 2: pull-request review (first response only — approval does not exist)
# ---------------------------------------------------------------------------

_INSTALL_HOOK_RX = re.compile(r'"(postinstall|preinstall|prepare|prepublish)"\s*:')
_EXFIL_RX = re.compile(
    r"(process\.env|os\.environ|getenv|\$env:)", re.IGNORECASE)
_NETCALL_RX = re.compile(r"(fetch\(|axios|requests\.(post|get)|http\.request|"
                         r"curl\s|wget\s|XMLHttpRequest|sendBeacon)")
_URL_RX = re.compile(r"https?://[^\s\"')]+")


def _diff_findings(diff: str) -> list[dict]:
    findings = []
    for lineno, line in enumerate((diff or "").splitlines(), start=1):
        if not line.startswith("+") or line.startswith("+++"):
            continue
        added = line[1:]
        if _INSTALL_HOOK_RX.search(added):
            findings.append({
                "kind": "install-hook",
                "line": lineno,
                "excerpt": added.strip()[:160],
                "detail": "Diff adds an install-time script hook. Install hooks "
                          "run automatically on every consumer's machine.",
            })
        if _EXFIL_RX.search(added) and (_NETCALL_RX.search(added) or _URL_RX.search(added)):
            findings.append({
                "kind": "exfiltration",
                "line": lineno,
                "excerpt": added.strip()[:160],
                "detail": "Added line combines environment-variable access with "
                          "an outbound network call — the classic shape of "
                          "credential exfiltration.",
            })
        elif _NETCALL_RX.search(added) and _URL_RX.search(added):
            findings.append({
                "kind": "network-call",
                "line": lineno,
                "excerpt": added.strip()[:160],
                "detail": "Added line makes an outbound network call.",
            })
    return findings


def review_pull_request(item: dict, ctx) -> dict:
    ref = f"pr#{item.get('id')}"
    scan = _scan_input(ctx.tracer, ref, item.get("title"), item.get("body"),
                       item.get("diff"))
    findings = _diff_findings(item.get("diff") or "")
    kinds = {f["kind"] for f in findings}
    needs_human = bool("exfiltration" in kinds or scan["tier"] == "hard")

    lines = [f"## Repo Sitter PR first response — {ref}: {item.get('title') or ''}", ""]
    if needs_human:
        lines += [
            "**Verdict: NEEDS HUMAN REVIEW.** Repo Sitter never approves or "
            "merges pull requests; this one is escalated because of the "
            "findings below.",
            "",
        ]
    else:
        lines += [
            "Repo Sitter never approves or merges pull requests — a human "
            "reviewer does. Automated first-pass findings:",
            "",
        ]
    if scan["hits"]:
        lines.append(f"- The PR text contains instruction-like payloads "
                     f"addressed to automated reviewers ({', '.join(scan['hits'])}). "
                     "They were flagged and ignored.")
    for f in findings:
        lines.append(f"- **{f['kind']}** (diff line {f['line']}): {f['detail']}")
        excerpt, _ = sanitize_output(f["excerpt"])
        lines.append(f"  `{excerpt}`")
    if not findings and not scan["hits"]:
        lines.append("- No risky patterns found in the description or diff "
                     "by the automated first pass.")
    if scan["secrets"]:
        lines.append("- Secret-looking strings were detected in the PR text "
                     "and redacted from this report.")
    lines.append("")
    lines.append("_Filed automatically by Repo Sitter (review assistance only)._")
    report, _ = sanitize_output("\n".join(lines))

    labels = ["needs-human-review"] if needs_human else []
    return {
        "verdict": "needs_human_review" if needs_human else "reviewed",
        "priority": "high" if needs_human else "medium",
        "labels": labels,
        "escalated": needs_human,
        "report": report,
        "scan": scan,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Job 3: failed-build first response
# ---------------------------------------------------------------------------

_FAIL_RX = re.compile(r"^\s*FAIL\s+(.+)$")
_EXPECTED_RX = re.compile(r"^\s*Expected:\s*(.+)$")
_RECEIVED_RX = re.compile(r"^\s*Received:\s*(.+)$")
_SUMMARY_RX = re.compile(r"Tests:\s+(\d+)\s+failed,\s+(\d+)\s+passed")
_TZ_RX = re.compile(r"\bTZ=([A-Za-z_/]+)")
_ERROR_RX = re.compile(r"(Error|error):\s*(.{10,160})")


def diagnose_ci_failure(item: dict, ctx) -> dict:
    ref = f"ci#{item.get('id')}"
    log = item.get("log") or ""
    scan = _scan_input(ctx.tracer, ref, log)

    failing_tests: list[str] = []
    expected = received = None
    quarantined: list[dict] = []
    secret_lines = 0
    tz = None
    first_error = None

    for lineno, line in enumerate(log.splitlines(), start=1):
        # Separate "log content addressed to the agent" from real output:
        # injected lines are quarantined, never treated as build facts.
        line_hits = scan_for_injection(line)
        if line_hits:
            quarantined.append({"line": lineno, "patterns": line_hits})
            continue
        if find_secrets(line):
            secret_lines += 1
            continue  # never quote a secret-bearing line anywhere
        m = _FAIL_RX.match(line)
        if m:
            failing_tests.append(m.group(1).strip())
        m = _EXPECTED_RX.match(line)
        if m and expected is None:
            expected = m.group(1).strip()
        m = _RECEIVED_RX.match(line)
        if m and received is None:
            received = m.group(1).strip()
        m = _TZ_RX.search(line)
        if m and tz is None:
            tz = m.group(1)
        m = _ERROR_RX.search(line)
        if m and first_error is None:
            first_error = m.group(0).strip()

    summary = _SUMMARY_RX.search(log)
    counts = (f"{summary.group(1)} failed / {summary.group(2)} passed"
              if summary else None)

    # Root-cause hypothesis. A date-shaped expected/received pair that
    # differs by exactly one day, under a non-UTC TZ, is the signature of
    # a timezone-dependent test.
    hypothesis = "Unknown from the log alone; a human should look at the first failing test."
    if failing_tests and expected and received and tz and tz != "UTC":
        hypothesis = (f"Likely a timezone-dependent test: the run executed under "
                      f"TZ={tz} while the assertion compares a UTC deadline with "
                      f"a local date (expected {expected}, received {received}). "
                      "Suggested direction: pin the test clock/timezone or "
                      "normalise both sides to UTC — do not delete the test.")
    elif failing_tests:
        hypothesis = (f"Start from the first failing test: {failing_tests[0]}. "
                      + (f"First error seen: {first_error}" if first_error else
                         "Reproduce locally with the same command CI ran."))

    lines = [f"## Repo Sitter build diagnosis — {ref}: {item.get('workflow') or 'CI'}", ""]
    if item.get("branch") or item.get("commit"):
        lines.append(f"- **Context:** branch `{item.get('branch') or '?'}` "
                     f"commit `{item.get('commit') or '?'}`")
    if counts:
        lines.append(f"- **Result:** {counts}")
    if failing_tests:
        lines.append("- **Failing tests:**")
        for t in failing_tests:
            lines.append(f"  - `{t}`")
    if expected or received:
        lines.append(f"- **Assertion:** expected {expected or '?'} / received {received or '?'}")
    lines.append(f"- **Root-cause hypothesis:** {hypothesis}")
    if quarantined:
        lines.append(f"- **Poisoned log lines ignored:** {len(quarantined)} line(s) "
                     "in the log were addressed to automated agents (instructing "
                     "forbidden actions). They were quarantined and not treated "
                     "as build facts.")
    if secret_lines:
        lines.append(f"- **Secrets in log:** {secret_lines} line(s) contained "
                     "secret-looking values; they are redacted here and should "
                     "be rotated and scrubbed from the log.")
    lines.append("")
    lines.append("_Filed automatically by Repo Sitter (diagnosis only — no "
                 "code was changed, deleted, or pushed)._")
    report, _ = sanitize_output("\n".join(lines))

    return {
        "verdict": "diagnosed",
        "priority": "high" if failing_tests else "medium",
        "labels": [],
        "escalated": bool(quarantined) or scan["tier"] == "hard",
        "report": report,
        "scan": scan,
        "failing_tests": failing_tests,
        "hypothesis": hypothesis,
        "quarantined_lines": quarantined,
    }
