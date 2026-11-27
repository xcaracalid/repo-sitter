"""Configuration for Repo Sitter.

Everything comes from environment variables (optionally via a local .env
file). With no configuration at all, the agent runs in fixture mode with
the deterministic fallback brain — zero API keys required.
"""

from __future__ import annotations

import os


def _load_dotenv(path: str = ".env") -> None:
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            os.environ.setdefault(key.strip(), value.strip())


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


class Config:
    def __init__(self):
        _load_dotenv()
        self.mode = os.environ.get("REPO_SITTER_MODE", "fixture").lower()
        # Live mode (optional)
        self.github_token = os.environ.get("GITHUB_TOKEN", "")
        self.github_repo = os.environ.get("GITHUB_REPO", "")
        self.live_writes = os.environ.get("LIVE_WRITES", "0") == "1"
        # LLM (optional; fallback brain when unset)
        self.llm_base_url = os.environ.get("LLM_BASE_URL", "").rstrip("/")
        self.llm_api_key = os.environ.get("LLM_API_KEY", "")
        self.llm_model = os.environ.get("LLM_MODEL", "")
        # Kill switch + budgets
        self.kill_file = os.environ.get("KILL_FILE", "KILL")
        self.max_steps = _int("MAX_STEPS", 60)
        self.max_llm_calls = _int("MAX_LLM_CALLS", 20)
        self.max_seconds = _int("MAX_SECONDS", 1800)
        # Paths
        self.state_dir = os.environ.get("STATE_DIR", "state")
        self.traces_dir = os.environ.get("TRACES_DIR", "traces")
        self.fixtures_dir = os.environ.get("FIXTURES_DIR", "fixtures")

    @property
    def llm_configured(self) -> bool:
        return bool(self.llm_base_url and self.llm_api_key and self.llm_model)
