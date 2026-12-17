#!/usr/bin/env python3
"""Boucle de tri du lab: poll les alertes Elastic 'lab' -> agent Mistral -> maj statut + Slack.

Usage depuis la racine du dépôt :
  uv run python lab/scripts/03_triage_loop.py --once                 # une passe
  uv run python lab/scripts/03_triage_loop.py --interval 15          # boucle toutes les 15s
  uv run python lab/scripts/03_triage_loop.py --once --mock           # sans API Mistral
  SLACK_DRY_RUN=1 ...                                                 # sans Slack (affiche les blocs)

Prérequis: stack up (00), règles créées (01), scénarios injectés (02), alertes générées (~1-2 min).
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path
from typing import Callable

LAB = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab.elastic import ElasticClient
from soc_triage_lab.slack_client import SlackPoster
from soc_triage_lab.triage import triage_nouvelles_alertes


def run_triage_loop(agent, es: ElasticClient, slack: SlackPoster, *, once: bool = False,
                    interval: int = 15, max_consecutive_errors: int = 12,
                    sleep_fn: Callable[[float], None] = time.sleep) -> int:
    """Exécute le polling et borne les pannes consécutives en mode démon.

    Une passe réussie réinitialise le compteur. Le processus sort avec le code 1
    dès le seuil atteint au lieu de rester apparent « actif » alors qu'il ne trie plus.
    """
    if interval < 0:
        raise ValueError("interval doit être positif ou nul")
    if max_consecutive_errors < 1:
        raise ValueError("max_consecutive_errors doit être >= 1")

    consecutive_errors = 0
    while True:
        try:
            results = triage_nouvelles_alertes(agent, es, slack)
        except Exception as exc:
            consecutive_errors += 1
            print(
                f"[03] ERREUR boucle de tri ({consecutive_errors}/{max_consecutive_errors}): "
                f"{type(exc).__name__}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            if once:
                return 1
            if consecutive_errors >= max_consecutive_errors:
                print(
                    f"[03] Arrêt après {consecutive_errors} erreurs consécutives ; "
                    "corrigez la cause puis relancez bash scripts/agent.sh start.",
                    file=sys.stderr,
                    flush=True,
                )
                return 1
            sleep_fn(interval)
            continue

        consecutive_errors = 0
        if not results:
            print(f"[03] aucune nouvelle alerte ({time.strftime('%H:%M:%S')})", flush=True)
        if once:
            return 0
        sleep_fn(interval)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--once", action="store_true", help="Une seule passe puis sortie")
    p.add_argument("--interval", type=int, default=15, help="Intervalle de polling (s) en mode boucle")
    p.add_argument("--model", default="mistral-small-latest", help="Modele Mistral pour le tri")
    p.add_argument("--mock", action="store_true", help="Agent déterministe sans API Mistral")
    p.add_argument("--max-consecutive-errors", type=int, default=12,
                   help="Arrêt du démon après ce nombre d'erreurs de polling consécutives (défaut: 12)")
    args = p.parse_args()
    if args.interval < 0:
        p.error("--interval doit être positif ou nul")
    if args.max_consecutive_errors < 1:
        p.error("--max-consecutive-errors doit être >= 1")

    es = ElasticClient()
    es.wait_es()
    slack = SlackPoster()
    print(f"[03] Slack: {'DRY-RUN (blocs affichés)' if slack.dry_run else 'réel -> ' + slack.channel}")

    if args.mock:
        from soc_triage.mock_agent import MockTriageAgent
        agent = MockTriageAgent()
    else:
        from soc_triage_lab.config import export_cti_env
        export_cti_env()  # branche l'agent sur OpenCTI + GLPI si configurés
        from soc_triage.agent import MistralTriageAgent
        agent = MistralTriageAgent(model=args.model)
    print(f"[03] Agent: {getattr(agent, 'model', '?')}", flush=True)

    return run_triage_loop(
        agent,
        es,
        slack,
        once=args.once,
        interval=args.interval,
        max_consecutive_errors=args.max_consecutive_errors,
    )


if __name__ == "__main__":
    raise SystemExit(main())
