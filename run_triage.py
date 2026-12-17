#!/usr/bin/env python3
"""CLI: trier un lot d'alertes SIEM/EDR avec l'agent Mistral.

Exemples:
  uv run python run_triage.py --input data/alerts_demo.json --model mistral-small-latest
  uv run python run_triage.py --input data/alerts_demo.json --mock          # sans API
  uv run python run_triage.py --input data/alerts_demo.json --model mistral-large-latest --apply-actions

La cle API se lit dans MISTRAL_API_KEY (env), MISTRAL_API_KEY_FILE (chemin de fichier) ou .env à la racine du dépôt.
Aucune action n'est executee sans --apply-actions, et seules les actions non destructives
whitelistees le sont (voir guardrails.appliquer_avec_gate).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from soc_triage.mock_agent import MockTriageAgent
from soc_triage.runner import afficher_tableau, charger_alertes, sauvegarder_rapport, trier_lot


def main() -> int:
    p = argparse.ArgumentParser(description="Agent de tri d'alertes SOC (API Mistral)")
    p.add_argument("--input", default="data/alerts_demo.json", help="Fichier JSON d'alertes")
    p.add_argument("--model", default="mistral-small-latest", help="Modele Mistral (ex: mistral-large-latest)")
    p.add_argument("--mock", action="store_true", help="Mode deterministe sans appel API (tests)")
    p.add_argument("--apply-actions", action="store_true",
                   help="Validation humaine explicite: applique UNIQUEMENT les actions non destructives whitelistees")
    p.add_argument("--out", default=None, help="Chemin du rapport JSON de sortie")
    args = p.parse_args()

    alertes = charger_alertes(args.input)
    print(f"{len(alertes)} alertes chargees depuis {args.input}")

    if args.mock:
        agent = MockTriageAgent(model="mock-regles")
    else:
        from soc_triage.agent import MistralTriageAgent

        agent = MistralTriageAgent(model=args.model)

    rapport = trier_lot(agent, alertes, apply_actions=args.apply_actions)
    afficher_tableau(rapport)
    chemin = sauvegarder_rapport(rapport, args.out)
    print(f"\nRapport ecrit: {chemin}")
    print(f"Statut global: {rapport.statut_global} — aucune action destructive n'a ete executee.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
