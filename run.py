#!/usr/bin/env python3
"""Repo Sitter — entry point.

    python3 run.py            # one unattended run (fixture mode by default)
    python3 run.py --reset    # re-seed the fixture world first, then run

Configuration is via .env (see .env.example). With no .env at all, the
agent runs fully offline against the bundled fixtures with a
deterministic rule-based brain. Zero API keys required.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.agent import main

if __name__ == "__main__":
    raise SystemExit(main())
