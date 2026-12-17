#!/usr/bin/env python3
"""Injects the attack scenarios (fictional logs) into logs-lab-* in bulk.

Usage from the root: uv run python lab/scripts/02_attack_scenarios.py [--wait-alerts N]
The rules (interval 1m, from now-15m) will produce the alerts in .alerts-security-* within ~1-2 min.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab.elastic import ElasticClient
from soc_triage_lab.scenarios import scenario_summary, scenarios


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--wait-alerts", type=int, default=0, metavar="N",
                   help="Wait for N 'lab' alerts to appear in .alerts-security-*")
    p.add_argument("--if-empty", action="store_true",
                   help="Inject nothing if scenario documents already exist")
    args = p.parse_args()

    es = ElasticClient()
    es.wait_es()
    existing = es.count_scenario_docs() if args.if_empty else 0
    if existing:
        print(f"[02] {existing} scenario documents already present: injection skipped (--if-empty).")
    else:
        print("[02] Injecting attack scenarios:")
        total = 0
        for index, docs in scenarios().items():
            n = es.bulk_index(index, docs)
            total += n
            print(f"     + {n:>2} docs -> {index:<22} ({scenario_summary().get(index, '')})")
        print(f"[02] {total} documents injected (stable IDs: replay = upsert).")

    if args.wait_alerts:
        print(f"[02] Waiting for {args.wait_alerts} 'lab' alert(s) (rules every 1m)...")
        count = 0
        for _ in range(40):
            count = es.count_lab_alerts()
            print(f"     lab alerts: {count}")
            if count >= args.wait_alerts:
                break
            time.sleep(10)
        if count < args.wait_alerts:
            print(f"[02] Only {count}/{args.wait_alerts} alerts after 400 s. "
                  "Check the rules and the Kibana/Elastic logs.", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
