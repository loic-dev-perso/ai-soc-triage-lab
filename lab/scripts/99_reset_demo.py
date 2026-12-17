#!/usr/bin/env python3
"""Clean complet du lab pour rejouer la démo from scratch.

  - supprime les alertes 'lab' de .alerts-security-*
  - supprime les index logs-lab-* et soc-triage-decisions
  - reset le state local (state/state.json)
  - option --rules: supprime aussi les règles 'lab' (recréées par 01_setup_elastic.py)

Usage depuis la racine : uv run python lab/scripts/99_reset_demo.py [--rules]
Puis rejouer: 02_attack_scenarios.py -> attendre ~1-2 min -> 03_triage_loop.py --once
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
    p.add_argument("--rules", action="store_true", help="Supprimer aussi les règles 'lab'")
    args = p.parse_args()

    es = ElasticClient()
    es.wait_es()
    out = es.reset_lab_data(delete_rules=args.rules)
    print("[99] Reset effectué:")
    for k, v in out.items():
        print(f"     - {k}: {v}")
    if config.STATE_FILE.is_file():
        config.STATE_FILE.unlink()
        print("     - state/state.json supprimé")
    print("\n[99] Lab nettoyé. Pour rejouer la démo:")
    print("     uv run python lab/scripts/02_attack_scenarios.py --wait-alerts 7")
    print("     uv run python lab/scripts/03_triage_loop.py --once")
    if args.rules:
        print("     (puis) uv run python lab/scripts/01_setup_elastic.py  # recrée les règles")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
