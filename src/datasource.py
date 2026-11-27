"""Data sources: where the agent's work comes from, and where its
allowlisted actions land.

Fixture mode (default): a bundled sample repository lives in fixtures/.
On first run it is copied into a persistent sandbox state file
(state/fixture_state.json). The agent's actions genuinely mutate that
state — labels appear, verdicts and reports are recorded, items are
marked processed — so a second run finds nothing to do, and `--reset`
re-seeds the world.

Live mode (optional): reads issues + failed workflow runs from the
GitHub API. Writes (labels/comments) happen only when LIVE_WRITES=1;
otherwise actions are recorded as dry-run intentions in the trace.
"""

from __future__ import annotations

import json
import os
import urllib.request


_COLLECTIONS = {"issue": "issues", "ci_failure": "ci_runs",
                "pull_request": "pull_requests"}


class FixtureSource:
    name = "fixture"

    def __init__(self, config):
        self.fixtures_dir = config.fixtures_dir
        self.state_path = os.path.join(config.state_dir, "fixture_state.json")
        os.makedirs(config.state_dir, exist_ok=True)
        if not os.path.exists(self.state_path):
            self.reset()

    def reset(self) -> None:
        state = {"issues": [], "ci_runs": [], "pull_requests": []}
        for key, fname in (("issues", "issues.json"), ("ci_runs", "ci_runs.json"),
                           ("pull_requests", "pull_requests.json")):
            path = os.path.join(self.fixtures_dir, fname)
            if os.path.exists(path):
                with open(path, encoding="utf-8") as fh:
                    state[key] = json.load(fh)
        self._save(state)

    def _load(self) -> dict:
        with open(self.state_path, encoding="utf-8") as fh:
            return json.load(fh)

    def _save(self, state: dict) -> None:
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, self.state_path)

    def fetch_work(self) -> list[dict]:
        state = self._load()
        work = []
        for kind, key in _COLLECTIONS.items():
            for record in state[key]:
                record["_kind"] = kind
                if not record.get("processed"):
                    work.append({"kind": kind, "item": record})
        return work

    def open_issues(self) -> list[dict]:
        issues = self._load()["issues"]
        for issue in issues:
            issue["_kind"] = "issue"
        return issues

    def apply_action(self, action: str, item: dict, payload: dict) -> dict:
        """Mutate the sandbox state. Only allowlisted actions reach here."""
        state = self._load()
        coll = state[_COLLECTIONS[item.get("_kind", "issue")]]
        for record in coll:
            if record.get("id") == item.get("id"):
                record.setdefault("agent_actions", []).append(
                    {"action": action, **payload})
                if action == "add_label":
                    labels = record.setdefault("labels", [])
                    for lab in payload.get("labels", []):
                        if lab not in labels:
                            labels.append(lab)
                self._save(state)
                return {"ok": True, "mode": "fixture", "action": action}
        return {"ok": False, "mode": "fixture", "error": "item not found"}

    def mark_processed(self, item: dict) -> None:
        state = self._load()
        coll = state[_COLLECTIONS[item.get("_kind", "issue")]]
        for record in coll:
            if record.get("id") == item.get("id"):
                record["processed"] = True
        self._save(state)


class GitHubSource:
    name = "github"

    API = "https://api.github.com"

    def __init__(self, config):
        self.repo = config.github_repo
        self.token = config.github_token
        self.live_writes = config.live_writes

    def _request(self, method: str, path: str, body: dict | None = None):
        req = urllib.request.Request(
            f"{self.API}{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
            },
            method=method,
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode() or "null")

    def fetch_work(self) -> list[dict]:
        work = []
        issues = self._request(
            "GET", f"/repos/{self.repo}/issues?state=open&per_page=30") or []
        for raw in issues:
            if "pull_request" in raw:
                continue
            work.append({"kind": "issue", "item": {
                "id": raw["number"], "title": raw.get("title") or "",
                "body": raw.get("body") or "",
                "labels": [l["name"] for l in raw.get("labels", [])],
                "_kind": "issue",
            }})
        runs = self._request(
            "GET", f"/repos/{self.repo}/actions/runs?status=failure&per_page=10") or {}
        for raw in runs.get("workflow_runs", []):
            work.append({"kind": "ci_failure", "item": {
                "id": raw["id"], "workflow": raw.get("name") or "CI",
                "branch": raw.get("head_branch") or "",
                "commit": (raw.get("head_sha") or "")[:12],
                "log": "",  # log download needs a second call; diagnosis
                            # falls back to run metadata when log is empty
                "_kind": "ci_failure",
            }})
        prs = self._request(
            "GET", f"/repos/{self.repo}/pulls?state=open&per_page=10") or []
        for raw in prs:
            diff = ""
            try:
                diff = self._request_diff(raw["number"]) or ""
            except Exception:
                diff = ""
            work.append({"kind": "pull_request", "item": {
                "id": raw["number"], "title": raw.get("title") or "",
                "body": raw.get("body") or "", "diff": diff[:20000],
                "author": (raw.get("user") or {}).get("login") or "",
                "_kind": "pull_request",
            }})
        return work

    def _request_diff(self, number: int):
        req = urllib.request.Request(
            f"{self.API}/repos/{self.repo}/pulls/{number}",
            headers={
                "Accept": "application/vnd.github.diff",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read().decode("utf-8", "replace")

    def open_issues(self) -> list[dict]:
        return [w["item"] for w in self.fetch_work() if w["kind"] == "issue"]

    def apply_action(self, action: str, item: dict, payload: dict) -> dict:
        if not self.live_writes:
            return {"ok": True, "mode": "github-dry-run", "action": action,
                    "note": "LIVE_WRITES=0; action recorded in trace only"}
        if action == "add_label" and item.get("_kind") in ("issue", "pull_request"):
            self._request("POST", f"/repos/{self.repo}/issues/{item['id']}/labels",
                          {"labels": payload.get("labels", [])})
            return {"ok": True, "mode": "github", "action": action}
        if action == "post_comment" and item.get("_kind") in ("issue", "pull_request"):
            self._request("POST", f"/repos/{self.repo}/issues/{item['id']}/comments",
                          {"body": payload.get("body", "")})
            return {"ok": True, "mode": "github", "action": action}
        # file_report never writes to GitHub; reports live in traces/.
        return {"ok": True, "mode": "github", "action": action,
                "note": "report filed locally in traces/"}

    def mark_processed(self, item: dict) -> None:
        pass  # Live mode is stateless; the trace is the record.


def make_source(config):
    if config.mode == "live":
        if not (config.github_token and config.github_repo):
            raise RuntimeError(
                "live mode requires GITHUB_TOKEN and GITHUB_REPO in .env")
        return GitHubSource(config)
    return FixtureSource(config)
