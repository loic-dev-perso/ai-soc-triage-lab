#!/usr/bin/env python3
"""Idempotent Elastic setup for the lab:
  - logs-lab-* mapping template
  - soc-triage-decisions index
  - (re)creation of the 7 detection rules tagged 'lab' via the Kibana API

Usage from the root: uv run python lab/scripts/01_setup_elastic.py
"""
from __future__ import annotations

import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab.elastic import ElasticClient
from soc_triage_lab.rules import lab_rules


def main() -> int:
    es = ElasticClient()
    print("[01] Waiting for Elasticsearch...")
    es.wait_es()
    print("[01] logs-lab-* template + soc-triage-decisions index...")
    es.ensure_logs_template()
    es.ensure_decisions_index()

    print("[01] Deleting old 'lab' rules (idempotent)...")
    for r in es.list_lab_rules():
        es.delete_rule(r["id"])
        print(f"     - deleted: {r['name']}")

    print("[01] Creating detection rules:")
    for payload in lab_rules():
        created = es.create_rule(payload)
        print(f"     + {created['id'][:8]}… {created['name']}  (enabled={created.get('enabled')})")
    print("\n[01] Setup complete. Rules run every 1m over now-15m.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
