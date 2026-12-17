#!/usr/bin/env python3
"""Injecte les scénarios d'attaque (logs fictifs) dans logs-lab-* en bulk.

Usage depuis la racine : uv run python lab/scripts/02_attack_scenarios.py [--wait-alerts N]
Les règles (interval 1m, from now-15m) produiront les alertes dans .alerts-security-* d'ici ~1-2 min.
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
                   help="Attendre que N alertes 'lab' apparaissent dans .alerts-security-*")
    p.add_argument("--if-empty", action="store_true",
                   help="Ne rien injecter si des documents de scénario existent déjà")
    args = p.parse_args()

    es = ElasticClient()
    es.wait_es()
    existing = es.count_scenario_docs() if args.if_empty else 0
    if existing:
        print(f"[02] {existing} documents de scénario déjà présents : injection ignorée (--if-empty).")
    else:
        print("[02] Injection des scénarios d'attaque:")
        total = 0
        for index, docs in scenarios().items():
            n = es.bulk_index(index, docs)
            total += n
            print(f"     + {n:>2} docs -> {index:<22} ({scenario_summary().get(index, '')})")
        print(f"[02] {total} documents injectés (IDs stables : rejeu = upsert).")

    if args.wait_alerts:
        print(f"[02] Attente de {args.wait_alerts} alerte(s) 'lab' (règles toutes les 1m)...")
        count = 0
        for _ in range(40):
            count = es.count_lab_alerts()
            print(f"     alertes lab: {count}")
            if count >= args.wait_alerts:
                break
            time.sleep(10)
        if count < args.wait_alerts:
            print(f"[02] Seulement {count}/{args.wait_alerts} alertes après 400 s. "
                  "Vérifiez les règles et les logs Kibana/Elastic.", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
