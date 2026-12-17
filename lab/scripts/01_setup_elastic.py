#!/usr/bin/env python3
"""Setup idempotent d'Elastic pour le lab:
  - template de mapping logs-lab-*
  - index soc-triage-decisions
  - (re)création des 7 règles de détection taguées 'lab' via l'API Kibana

Usage depuis la racine : uv run python lab/scripts/01_setup_elastic.py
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
    print("[01] Attente d'Elasticsearch...")
    es.wait_es()
    print("[01] Template logs-lab-* + index soc-triage-decisions...")
    es.ensure_logs_template()
    es.ensure_decisions_index()

    print("[01] Suppression des anciennes règles 'lab' (idempotent)...")
    for r in es.list_lab_rules():
        es.delete_rule(r["id"])
        print(f"     - supprimée: {r['name']}")

    print("[01] Création des règles de détection:")
    for payload in lab_rules():
        created = es.create_rule(payload)
        print(f"     + {created['id'][:8]}… {created['name']}  (enabled={created.get('enabled')})")
    print("\n[01] Setup terminé. Les règles tournent toutes les 1m sur now-15m.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
