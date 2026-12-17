#!/usr/bin/env python3
"""Full clean of the lab to replay the demo from scratch.

  - deletes the 'lab' alerts from .alerts-security-*
  - deletes the logs-lab-* and soc-triage-decisions indices
  - resets the local state (state/state.json)
  - --rules option: also deletes the 'lab' rules (recreated by 01_setup_elastic.py)

Usage from the root: uv run python lab/scripts/99_reset_demo.py [--rules]
Then replay: 02_attack_scenarios.py -> wait ~1-2 min -> 03_triage_loop.py --once
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab import config
from soc_triage_lab.elastic import ElasticClient


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--rules", action="store_true", help="Also delete the 'lab' rules")
    args = p.parse_args()

    es = ElasticClient()
    es.wait_es()
    out = es.reset_lab_data(delete_rules=args.rules)
    print("[99] Reset done:")
    for k, v in out.items():
        print(f"     - {k}: {v}")
    if config.STATE_FILE.is_file():
        config.STATE_FILE.unlink()
        print("     - state/state.json deleted")
    print("\n[99] Lab cleaned. To replay the demo:")
    print("     uv run python lab/scripts/02_attack_scenarios.py --wait-alerts 7")
    print("     uv run python lab/scripts/03_triage_loop.py --once")
    if args.rules:
        print("     (then) uv run python lab/scripts/01_setup_elastic.py  # recreates the rules")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
