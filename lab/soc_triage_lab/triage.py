"""Boucle de tri du lab: alerte Elastic (.alerts-security-*) -> agent Mistral (soc_triage)
-> mise à jour du statut de l'alerte (API Kibana) + décision indexée + notification Slack.

Mapping décision -> statut Kibana:
  - vrai_positif_probable -> "acknowledged" + message Slack VP (boutons)
  - a_investiguer         -> "acknowledged" + message Slack doute (boutons)
  - faux_positif          -> "closed" (aucune notif Slack; décision indexée)
Le clic sur "Prendre en charge" dans Slack passera l'alerte en "in_progress" (slack_app.py).
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from . import config
from .elastic import ElasticClient
from .slack_blocks import doute_blocks, vp_blocks
from .slack_client import SlackPoster

# Le package soc_triage vit à la racine du dépôt.
import sys
_PROJECT_ROOT = str(config.PROJECT_ROOT)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from soc_triage.schemas import Alert  # noqa: E402

STATUS_BY_CLASSIFICATION = {
    "vrai_positif_probable": "acknowledged",
    "a_investiguer": "acknowledged",
    "faux_positif": "closed",
}


def _flatten(prefix: str, obj, out: dict) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(f"{prefix}.{k}" if prefix else k, v, out)
    elif isinstance(obj, list):
        out[prefix] = obj if all(not isinstance(x, (dict, list)) for x in obj) else json.dumps(obj)
    else:
        out[prefix] = obj


def alert_doc_to_soc_alert(alert_id: str, doc: dict) -> Alert:
    """Convertit un doc d'alerte Elastic 8.x en Alert du POC soc_triage.

    En 8.x, le doc d'alerte a les champs de l'event à la racine (event, source, process, host...)
    et les métadonnées en clés aplaties 'kibana.alert.*'.
    """
    champs: dict = {}
    for k, v in doc.items():
        if k.startswith("kibana.") or k in ("@timestamp", "_id"):
            continue
        if isinstance(v, dict):
            _flatten_into(champs, k, v)
        else:
            champs[k] = v
    champs["rule_name"] = doc.get("kibana.alert.rule.name", "")
    champs["rule_uuid"] = doc.get("kibana.alert.rule.uuid", "")
    champs["risk_score"] = doc.get("kibana.alert.risk_score")
    champs["severity_regle"] = doc.get("kibana.alert.rule.severity")
    champs["statut_elastic"] = doc.get("kibana.alert.workflow_status")
    champs["mitre_regle"] = json.dumps(doc.get("kibana.alert.rule.threat", []), ensure_ascii=False)
    description = doc.get("message") or doc.get("kibana.alert.reason") or doc.get("kibana.alert.rule.description", "")
    return Alert(
        id=alert_id,
        source="SIEM-ELASTIC",
        timestamp=doc.get("@timestamp", ""),
        severite_brute=str(doc.get("kibana.alert.severity", "medium")),
        titre=doc.get("kibana.alert.rule.name", "Alerte Elastic"),
        description=str(description),
        champs=champs,
    )


def _flatten_into(out: dict, prefix: str, obj) -> dict:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten_into(out, f"{prefix}.{k}", v)
    elif isinstance(obj, list):
        out[prefix] = obj if all(not isinstance(x, (dict, list)) for x in obj) else json.dumps(obj, ensure_ascii=False)
    else:
        out[prefix] = obj
    return out


def _pour_contre(decision, alert: Alert) -> tuple[list[str], list[str]]:
    """Extrait des éléments pour/contre simples à partir de la décision (pour le message Slack doute)."""
    pour: list[str] = []
    contre: list[str] = []
    if decision.ioc_trouves:
        pour.append(f"IOC confirmé(s) en base TI locale/OpenCTI: {', '.join(decision.ioc_trouves)}")
    if decision.techniques_mitre:
        pour.append(f"Techniques MITRE probables: {', '.join(decision.techniques_mitre)}")
    if decision.injection_prompt_detectee:
        pour.append("Tentative d'injection de prompt détectée dans le contenu de l'alerte")
    if not decision.ioc_trouves:
        contre.append("Aucun IOC connu dans les sources TI ne correspond")
    if alert.severite_brute in ("low", "medium"):
        contre.append(f"Sévérité brute de la règle seulement '{alert.severite_brute}'")
    if decision.confiance < 0.75:
        contre.append(f"Confiance du modèle faible ({decision.confiance:.2f})")
    return pour or ["Comportement anormal remonté par la règle"], contre or ["Aucun élément bénin identifié"]


def _load_state() -> dict:
    if config.STATE_FILE.is_file():
        return json.loads(config.STATE_FILE.read_text(encoding="utf-8"))
    return {"traitees": [], "signatures": []}


def _signature(doc: dict) -> str:
    """Empreinte d'un événement sous-jacent (évite les doublons quand une règle re-tire
    sur la même fenêtre glissante): règle + hôte + ip + commande + hash."""
    import hashlib
    core = json.dumps({
        "rule": doc.get("kibana.alert.rule.uuid", ""),
        "host": doc.get("host", {}).get("name", ""),
        "src": doc.get("source", {}).get("ip", doc.get("source.ip", "")),
        "proc": doc.get("process", {}).get("name", ""),
        "cmd": doc.get("process", {}).get("command_line", ""),
        "hash": doc.get("hash", {}).get("sha256", ""),
        "dns": doc.get("dns", {}).get("question", {}).get("name", ""),
        "user": doc.get("user", {}).get("name", ""),
    }, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(core.encode()).hexdigest()[:16]


def _save_state(state: dict) -> None:
    config.STATE_DIR.mkdir(exist_ok=True)
    config.STATE_FILE.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def triage_nouvelles_alertes(agent, es: ElasticClient, slack: SlackPoster,
                             statuses: list[str] = ("open", "acknowledged"),
                             max_alertes: int = 50) -> list[dict]:
    """Traite les alertes lab non encore vues. Renvoie la liste des décisions appliquées."""
    state = _load_state()
    vus = set(state.get("traitees", []))
    signatures = set(state.get("signatures", []))
    alertes = es.find_lab_alerts(size=max_alertes, statuses=list(statuses))
    results = []
    for a in alertes:
        alert_id = a["_id"]
        if alert_id in vus:
            continue
        doc = a["doc"]
        sig = _signature(doc)
        if sig in signatures:
            vus.add(alert_id)  # même détection déjà traitée (règle re-tirée sur la fenêtre)
            continue
        try:
            alert = alert_doc_to_soc_alert(alert_id, doc)
            res = agent.trier(alert)
            decision = res.decision
            nouveau_statut = STATUS_BY_CLASSIFICATION[decision.classification]

            # 1. maj statut côté Kibana (API officielle signals/status)
            es.update_alert_status(alert_id, nouveau_statut)

            # 1b. la justification de l'agent va automatiquement dans les NOTES de l'alerte (flyout Kibana)
            note_text = (
                f"[soc_triage · {getattr(agent, 'model', '?')}] classification={decision.classification} "
                f"(confiance {decision.confiance:.2f}, {decision.priorite})\n"
                f"action_proposee={decision.action_proposee} (validation humaine requise: "
                f"{decision.validation_humaine_requise})\n"
                f"ioc_trouves={', '.join(decision.ioc_trouves) or 'aucun'}\n"
                f"mitre={', '.join(decision.techniques_mitre) or '—'}\n"
                f"injection_prompt_detectee={decision.injection_prompt_detectee}\n"
                f"justification: {decision.justification}"
            )
            try:
                es.add_alert_note(alert_id, note_text)
            except Exception as e:
                print(f"[triage] note non écrite sur {alert_id[:12]}…: {e}")

            # 2. décision indexée dans soc-triage-decisions
            rule_name = doc.get("kibana.alert.rule.name", "")
            event_view = {k: v for k, v in doc.items() if not k.startswith("kibana.") and k != "@timestamp"}
            slack_ts = None
            if decision.classification in ("vrai_positif_probable", "a_investiguer"):
                d = decision.model_dump()
                if decision.classification == "vrai_positif_probable":
                    text, blocks = vp_blocks(alert_id, rule_name, d, event_view)
                else:
                    pour, contre = _pour_contre(decision, alert)
                    text, blocks = doute_blocks(alert_id, rule_name, d, event_view, pour, contre)
                slack_ts = slack.post(text, blocks)

            payload = {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "alert_id": alert_id,
                "rule_name": rule_name,
                "classification": decision.classification,
                "confiance": decision.confiance,
                "action_proposee": decision.action_proposee,
                "nouveau_statut": nouveau_statut,
                "injection_prompt_detectee": decision.injection_prompt_detectee,
                "ioc_trouves": decision.ioc_trouves,
                "techniques_mitre": decision.techniques_mitre,
                "justification": decision.justification,
                "slack_ts": slack_ts,
                "slack_channel": slack.channel or "#soc-triage",
                "modele": getattr(agent, "model", "inconnu"),
                "decision_complete": decision.model_dump(mode="json"),
            }
            es.index_decision(alert_id, payload)

            vus.add(alert_id)
            signatures.add(sig)
            results.append({"alert_id": alert_id, "rule": rule_name,
                            "classification": decision.classification,
                            "statut": nouveau_statut, "slack_ts": slack_ts,
                            "injection": decision.injection_prompt_detectee})
            print(f"[triage] {alert_id[:12]}… {rule_name[:45]:<45} -> "
                  f"{decision.classification:<24} statut={nouveau_statut}"
                  f"{' INJECTION' if decision.injection_prompt_detectee else ''}"
                  f"{' slack_ts=' + slack_ts if slack_ts else ''}")
        except Exception as e:
            print(f"[triage] ERREUR alerte {alert_id[:12]}…: {type(e).__name__}: {e}")
            results.append({"alert_id": alert_id, "erreur": f"{type(e).__name__}: {e}"})
    state["traitees"] = sorted(vus)
    state["signatures"] = sorted(signatures)
    state["maj"] = datetime.now(timezone.utc).isoformat()
    _save_state(state)
    return results
