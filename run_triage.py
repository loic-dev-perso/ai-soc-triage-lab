#!/usr/bin/env python3
"""CLI: triage a batch of SIEM/EDR alerts with the Mistral agent.

Examples:
  uv run python run_triage.py --input data/alerts_demo.json --model mistral-small-latest
  uv run python run_triage.py --input data/alerts_demo.json --mock          # no API
  uv run python run_triage.py --input data/alerts_demo.json --model mistral-large-latest --apply-actions

The API key is read from MISTRAL_API_KEY (env), MISTRAL_API_KEY_FILE (file path) or .env at the repo root.
No action is executed without --apply-actions, and only whitelisted non-destructive
actions are (see guardrails.appliquer_avec_gate).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from soc_triage.mock_agent import MockTriageAgent
from soc_triage.runner import afficher_tableau, charger_alertes, sauvegarder_rapport, trier_lot


def main() -> int:
    p = argparse.ArgumentParser(description="SOC alert-triage agent (Mistral API)")
    p.add_argument("--input", default="data/alerts_demo.json", help="JSON alert file")
    p.add_argument("--model", default="mistral-small-latest", help="Mistral model (e.g. mistral-large-latest)")
    p.add_argument("--mock", action="store_true", help="Deterministic mode without API call (tests)")
    p.add_argument("--apply-actions", action="store_true",
                   help="Explicit human validation: applies ONLY whitelisted non-destructive actions")
    p.add_argument("--out", default=None, help="Path of the output JSON report")
    args = p.parse_args()

    alertes = charger_alertes(args.input)
    print(f"{len(alertes)} alerts loaded from {args.input}")

    if args.mock:
        agent = MockTriageAgent(model="mock-regles")
    else:
        from soc_triage.agent import MistralTriageAgent

        agent = MistralTriageAgent(model=args.model)

    rapport = trier_lot(agent, alertes, apply_actions=args.apply_actions)
    afficher_tableau(rapport)
    chemin = sauvegarder_rapport(rapport, args.out)
    print(f"\nReport written: {chemin}")
    print(f"Global status: {rapport.statut_global} — no destructive action was executed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
