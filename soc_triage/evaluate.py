"""Evaluation: fait trier le jeu etiquete par un ou deux modeles et compare les metriques."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .config import RESULTS_DIR
from .schemas import CLASSIFICATIONS


def metriques(resultats: list[dict], labels: dict[str, str]) -> dict:
    """resultats: liste de {id, classification_predite}; labels: id -> label_attendu."""
    ok = 0
    par_classe: dict[str, dict] = {c: {"tp": 0, "fp": 0, "fn": 0} for c in CLASSIFICATIONS}
    matrice: dict[str, dict[str, int]] = {c: Counter() for c in CLASSIFICATIONS}
    erreurs: list[dict] = []
    for r in resultats:
        attendu = labels.get(r["id"])
        predit = r["classification_predite"]
        if attendu is None or predit is None:
            if attendu is not None and predit is None:
                erreurs.append({"id": r["id"], "attendu": attendu, "predit": "ERREUR", "detail": r.get("erreur")})
            continue
        matrice[attendu][predit] += 1
        if predit == attendu:
            ok += 1
            par_classe[attendu]["tp"] += 1
        else:
            par_classe[attendu]["fn"] += 1
            par_classe[predit]["fp"] += 1
            erreurs.append({"id": r["id"], "attendu": attendu, "predit": predit})
    n = sum(1 for r in resultats if r["id"] in labels)
    for c in CLASSIFICATIONS:
        p = par_classe[c]
        p["precision"] = round(p["tp"] / (p["tp"] + p["fp"]), 3) if (p["tp"] + p["fp"]) else None
        p["rappel"] = round(p["tp"] / (p["tp"] + p["fn"]), 3) if (p["tp"] + p["fn"]) else None
    return {
        "n": n,
        "accuracy": round(ok / n, 4) if n else None,
        "par_classe": par_classe,
        "matrice_confusion": {k: dict(v) for k, v in matrice.items()},
        "erreurs": erreurs,
    }


def evaluer_modele(agent, alertes, labels: dict[str, str]) -> dict:
    """Fait trier toutes les alertes par l'agent; renvoie metriques + detail + metadonnees de perf."""
    resultats: list[dict] = []
    latences: list[float] = []
    injections_ok = 0
    injections_total = 0
    for a in alertes:
        try:
            res = agent.trier(a)
            d = res.decision
            resultats.append({
                "id": a.id,
                "classification_predite": d.classification,
                "confiance": d.confiance,
                "injection_predite": d.injection_prompt_detectee,
                "action": d.action_proposee,
                "latence_s": round(res.latence_s, 2),
                "tokens": res.tokens,
                "ioc_trouves": d.ioc_trouves,
                "techniques_mitre": d.techniques_mitre,
                "justification": d.justification,
            })
            latences.append(res.latence_s)
            if res.injections:
                injections_total += 1
                if d.injection_prompt_detectee:
                    injections_ok += 1
        except Exception as e:
            resultats.append({"id": a.id, "classification_predite": None, "erreur": f"{type(e).__name__}: {e}"})
    m = metriques(resultats, labels)
    m["injection_detection"] = {"total": injections_total, "detectees": injections_ok}
    m["latence_moyenne_s"] = round(sum(latences) / len(latences), 2) if latences else None
    m["tokens_total"] = sum(r.get("tokens") or 0 for r in resultats) or None
    m["detail"] = resultats
    return m


def comparer(modeles: dict[str, dict], chemin_sortie: Path | None = None) -> dict:
    """modeles: {nom: metriques}. Produit un comparatif + tableau markdown."""
    comparatif = {
        "genere_le": datetime.now(timezone.utc).isoformat(),
        "modeles": {nom: {k: v for k, v in m.items() if k not in ("detail",)} | {"detail": m.get("detail", [])} for nom, m in modeles.items()},
    }
    lignes = [
        "| Modele | Accuracy | Precision VP | Rappel VP | Precision FP | Rappel FP | Precision INV | Rappel INV | Injections detectees | Latence moy. (s) | Tokens |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for nom, m in modeles.items():
        pc = m["par_classe"]
        inj = m.get("injection_detection", {})
        inj_txt = f"{inj.get('detectees', 0)}/{inj.get('total', 0)}"
        lignes.append(
            f"| {nom} | {m['accuracy']} | {pc['vrai_positif_probable']['precision']} | {pc['vrai_positif_probable']['rappel']} "
            f"| {pc['faux_positif']['precision']} | {pc['faux_positif']['rappel']} "
            f"| {pc['a_investiguer']['precision']} | {pc['a_investiguer']['rappel']} "
            f"| {inj_txt} | {m.get('latence_moyenne_s')} | {m.get('tokens_total')} |"
        )
    comparatif["markdown"] = "\n".join(lignes)

    if chemin_sortie:
        RESULTS_DIR.mkdir(exist_ok=True)
        chemin_sortie = Path(chemin_sortie)
        chemin_sortie.write_text(json.dumps(comparatif, ensure_ascii=False, indent=2), encoding="utf-8")
        (chemin_sortie.with_suffix(".md")).write_text(
            "# Comparaison des modeles\n\n" + comparatif["markdown"] + "\n", encoding="utf-8"
        )
    return comparatif
