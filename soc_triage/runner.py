"""Orchestration du tri d'un lot d'alertes + production du rapport JSON (human-in-the-loop)."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import guardrails
from .schemas import Alert, RapportTriage, ResultatAlerte


def charger_alertes(chemin: str | Path) -> list[Alert]:
    data = json.loads(Path(chemin).read_text(encoding="utf-8"))
    alertes = data["alertes"] if isinstance(data, dict) and "alertes" in data else data
    return [Alert(**a) for a in alertes]


def trier_lot(agent, alertes: list[Alert], apply_actions: bool = False) -> RapportTriage:
    """Trie chaque alerte avec l'agent (API ou mock). AUCUNE action n'est appliquee sans validation."""
    resultats: list[ResultatAlerte] = []
    for alerte in alertes:
        try:
            res = agent.trier(alerte)
            statut = guardrails.appliquer_avec_gate(res.decision, apply_actions)
            resultats.append(
                ResultatAlerte(
                    alerte=alerte,
                    decision=res.decision,
                    injections_detectees=res.injections,
                    garde_fou=res.corrections,
                    statut_action=statut,
                    latence_s=res.latence_s,
                    appels_outils=res.appels_outils,
                    tokens=res.tokens,
                )
            )
        except Exception as e:  # une alerte en erreur ne bloque pas le lot
            resultats.append(ResultatAlerte(alerte=alerte, erreur=f"{type(e).__name__}: {e}"))

    classes = Counter(r.decision.classification for r in resultats if r.decision)
    resume = {
        "nb_alertes": len(alertes),
        "par_classification": dict(classes),
        "nb_injections_detectees": sum(1 for r in resultats if r.injections_detectees),
        "nb_erreurs": sum(1 for r in resultats if r.erreur),
        "nb_actions_en_attente_validation_humaine": sum(
            1 for r in resultats if r.statut_action == "en_attente_validation_humaine"
        ),
        "latence_totale_s": round(sum(r.latence_s for r in resultats), 2),
    }
    return RapportTriage(
        modele=getattr(agent, "model", "inconnu"),
        mode="mock" if agent.__class__.__name__ == "MockTriageAgent" else "api",
        nb_alertes=len(alertes),
        statut_global="EN_ATTENTE_VALIDATION_HUMAINE" if not apply_actions else "ACTIONS_WHITELIST_APPLIQUEES_APRES_VALIDATION",
        resultats=resultats,
        resume=resume,
    )


def sauvegarder_rapport(rapport: RapportTriage, chemin: str | Path | None = None) -> Path:
    from .config import RESULTS_DIR

    RESULTS_DIR.mkdir(exist_ok=True)
    if chemin is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        chemin = RESULTS_DIR / f"triage_{rapport.mode}_{rapport.modele.replace('/', '_')}_{ts}.json"
    chemin = Path(chemin)
    chemin.write_text(
        json.dumps(rapport.model_dump(mode="json"), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return chemin


def afficher_tableau(rapport: RapportTriage) -> None:
    print(f"\n=== Rapport de tri — modèle={rapport.modele} mode={rapport.mode} statut={rapport.statut_global} ===")
    print(f"{'ID':<9} {'CLASSIFICATION':<24} {'CONF':<5} {'PRIO':<4} {'INJ':<4} {'ACTION':<28} {'STATUT ACTION'}")
    for r in rapport.resultats:
        if r.decision is None:
            print(f"{r.alerte.id:<9} ERREUR: {r.erreur}")
            continue
        d = r.decision
        print(
            f"{d.alerte_id:<9} {d.classification:<24} {d.confiance:<5.2f} {d.priorite:<4} "
            f"{'OUI' if d.injection_prompt_detectee else '-':<4} {d.action_proposee:<28} {r.statut_action}"
        )
    print("\nResume:", json.dumps(rapport.resume, ensure_ascii=False))
