#!/usr/bin/env python3
"""CLI: evaluation sur le jeu etiquete (20 alertes) et comparaison de deux modeles Mistral.

Exemple:
  uv run python evaluate.py --small ministral-8b-latest --large mistral-large-latest
  uv run python evaluate.py --mock            # baseline deterministe, sans API

Ecrit results/eval_comparaison_<ts>.json et .md
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from soc_triage.config import RESULTS_DIR
from soc_triage.evaluate import comparer, evaluer_modele
from soc_triage.runner import charger_alertes


def main() -> int:
    p = argparse.ArgumentParser(description="Evaluation du tri d'alertes sur 2 modeles Mistral")
    p.add_argument("--input", default="data/alerts_eval.json")
    p.add_argument("--small", default="ministral-8b-latest", help="Modele 'petit'")
    p.add_argument("--large", default="mistral-large-latest", help="Modele 'grand'")
    p.add_argument("--mock", action="store_true", help="Evalue uniquement la baseline mock (sans API)")
    p.add_argument("--limit", type=int, default=None, help="Limiter le nombre d'alertes (debug)")
    args = p.parse_args()

    alertes = charger_alertes(args.input)
    if args.limit:
        alertes = alertes[: args.limit]
    labels = {a.id: a.label_attendu for a in alertes if a.label_attendu}
    print(f"{len(alertes)} alertes etiquetees chargees depuis {args.input}")

    modeles: dict = {}
    if args.mock:
        from soc_triage.mock_agent import MockTriageAgent

        modeles["mock-regles"] = evaluer_modele(MockTriageAgent(), alertes, labels)
    else:
        from soc_triage.agent import MistralTriageAgent

        for nom, modele in (("petit", args.small), ("grand", args.large)):
            print(f"\n=== Evaluation du modele {modele} ({nom}) ===")
            agent = MistralTriageAgent(model=modele)
            m = evaluer_modele(agent, alertes, labels)
            m["modele"] = modele
            modeles[f"{nom}:{modele}"] = m
            print(f"accuracy={m['accuracy']} injections={m['injection_detection']} latence_moy={m['latence_moyenne_s']}s")
            for e in m["erreurs"]:
                print(f"  erreur de classement: {e['id']} attendu={e['attendu']} predit={e['predit']}")

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = RESULTS_DIR / f"eval_comparaison_{ts}.json"
    comparatif = comparer(modeles, out)
    print("\n" + comparatif["markdown"])
    print(f"\nResultats ecrits: {out} (+ .md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
