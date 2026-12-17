#!/usr/bin/env python3
"""CLI: evaluation on the labeled dataset (20 alerts) and comparison of two Mistral models.

Example:
  uv run python evaluate.py --small ministral-8b-latest --large mistral-large-latest
  uv run python evaluate.py --mock            # deterministic baseline, no API

Writes results/eval_comparaison_<ts>.json and .md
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
    p = argparse.ArgumentParser(description="Alert triage evaluation on 2 Mistral models")
    p.add_argument("--input", default="data/alerts_eval.json")
    p.add_argument("--small", default="ministral-8b-latest", help="'Small' model")
    p.add_argument("--large", default="mistral-large-latest", help="'Large' model")
    p.add_argument("--mock", action="store_true", help="Evaluate only the mock baseline (no API)")
    p.add_argument("--limit", type=int, default=None, help="Limit the number of alerts (debug)")
    args = p.parse_args()

    alertes = charger_alertes(args.input)
    if args.limit:
        alertes = alertes[: args.limit]
    labels = {a.id: a.label_attendu for a in alertes if a.label_attendu}
    print(f"{len(alertes)} labeled alerts loaded from {args.input}")

    modeles: dict = {}
    if args.mock:
        from soc_triage.mock_agent import MockTriageAgent

        modeles["mock-regles"] = evaluer_modele(MockTriageAgent(), alertes, labels)
    else:
        from soc_triage.agent import MistralTriageAgent

        for nom, modele in (("small", args.small), ("large", args.large)):
            print(f"\n=== Evaluating model {modele} ({nom}) ===")
            agent = MistralTriageAgent(model=modele)
            m = evaluer_modele(agent, alertes, labels)
            m["modele"] = modele
            modeles[f"{nom}:{modele}"] = m
            print(f"accuracy={m['accuracy']} injections={m['injection_detection']} avg_latency={m['latence_moyenne_s']}s")
            for e in m["erreurs"]:
                print(f"  misclassification: {e['id']} expected={e['attendu']} predicted={e['predit']}")

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = RESULTS_DIR / f"eval_comparaison_{ts}.json"
    comparatif = comparer(modeles, out)
    print("\n" + comparatif["markdown"])
    print(f"\nResults written: {out} (+ .md)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
