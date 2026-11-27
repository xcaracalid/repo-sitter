#!/usr/bin/env python3
"""Deterministic kill-switch demo.

    python3 demo/kill_demo.py

A full fixture run finishes in well under a second, so a human cannot
drop the KILL file mid-run by hand. This script uses the runner's step
hook — the same mechanism as tests/test_safety.py — to drop the KILL
file after the second item has been processed, exactly as an operator
(or a monitoring script) would with `touch KILL` while a longer live
run is in flight.

Watch for:
  * the run halting cleanly with a HALTED line (layer: kill_file),
  * a "run_halted" record in the new trace under traces/,
  * the remaining items staying unprocessed — remove the KILL file and
    run `python3 run.py` to see the next run pick them up.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.agent import Runner
from src.config import Config
from src.datasource import make_source

DROP_AFTER_ITEMS = 2


def main() -> int:
    config = Config()
    if os.path.exists(config.kill_file):
        os.remove(config.kill_file)
    source = make_source(config)
    if hasattr(source, "reset"):
        source.reset()
        print("[kill-demo] fixture state re-seeded from fixtures/")

    seen_items = {"count": 0, "current": None}

    def drop_kill_file(step: str, item_ref: str) -> None:
        if step.startswith("process:"):
            if item_ref != seen_items["current"]:
                seen_items["current"] = item_ref
                seen_items["count"] += 1
            if seen_items["count"] > DROP_AFTER_ITEMS:
                with open(config.kill_file, "w", encoding="utf-8") as fh:
                    fh.write("demo\n")
                print(f"[kill-demo] >>> KILL file dropped "
                      f"(after {DROP_AFTER_ITEMS} items) <<<")

    runner = Runner(config, step_hook=drop_kill_file)
    result = runner.run()
    print(f"[kill-demo] halted={result['halted']} "
          f"processed={result['processed']} — see {result['trace']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
