"""Lab triage loop: Elastic alert (.alerts-security-*) -> Mistral agent (soc_triage)
-> alert status update (Kibana API) + indexed decision + Slack notification.

Decision -> Kibana status mapping:
  - vrai_positif_probable -> "acknowledged" + Slack TP message (buttons)
  - a_investiguer         -> "acknowledged" + Slack uncertainty message (buttons)
  - faux_positif          -> "closed" (no Slack notification; decision indexed)
Clicking "Take ownership" in Slack will move the alert to "in_progress" (slack_app.py).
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

# The soc_triage package lives at the repo root.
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
    """Converts an Elastic 8.x alert doc into a POC soc_triage Alert.

    In 8.x, the alert doc has the event fields at the root (event, source, process, host...)
    and the metadata as flattened 'kibana.alert.*' keys.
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
        titre=doc.get("kibana.alert.rule.name", "Elastic alert"),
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
    """Extracts simple for/against elements from the decision (for the Slack uncertainty message)."""
    pour: list[str] = []
    contre: list[str] = []
    if decision.ioc_trouves:
        pour.append(f"IOC(s) confirmed in local TI base/OpenCTI: {', '.join(decision.ioc_trouves)}")
    if decision.techniques_mitre:
        pour.append(f"Likely MITRE techniques: {', '.join(decision.techniques_mitre)}")
    if decision.injection_prompt_detectee:
        pour.append("Prompt injection attempt detected in the alert content")
    if not decision.ioc_trouves:
        contre.append("No known IOC in the TI sources matches")
    if alert.severite_brute in ("low", "medium"):
        contre.append(f"Rule raw severity only '{alert.severite_brute}'")
    if decision.confiance < 0.75:
        contre.append(f"Low model confidence ({decision.confiance:.2f})")
    return pour or ["Abnormal behavior flagged by the rule"], contre or ["No benign element identified"]


def _load_state() -> dict:
    if config.STATE_FILE.is_file():
        return json.loads(config.STATE_FILE.read_text(encoding="utf-8"))
    return {"traitees": [], "signatures": []}


def _signature(doc: dict) -> str:
    """Fingerprint of an underlying event (avoids duplicates when a rule re-fires
    on the same sliding window): rule + host + ip + command + hash."""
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
    """Processes lab alerts not yet seen. Returns the list of applied decisions."""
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
            vus.add(alert_id)  # same detection already processed (rule re-fired on the window)
            continue
        try:
            alert = alert_doc_to_soc_alert(alert_id, doc)
            res = agent.trier(alert)
            decision = res.decision
            nouveau_statut = STATUS_BY_CLASSIFICATION[decision.classification]

            # 1. status update on the Kibana side (official signals/status API)
            es.update_alert_status(alert_id, nouveau_statut)

            # 1b. the agent's justification automatically goes into the alert NOTES (Kibana flyout)
            # Field tokens (classification=, action_proposee=, ioc_trouves=, ...) mirror the
            # decision schema keys — keep them untranslated.
            note_text = (
                f"[soc_triage · {getattr(agent, 'model', '?')}] classification={decision.classification} "
                f"(confidence {decision.confiance:.2f}, {decision.priorite})\n"
                f"action_proposee={decision.action_proposee} (human validation required: "
                f"{decision.validation_humaine_requise})\n"
                f"ioc_trouves={', '.join(decision.ioc_trouves) or 'none'}\n"
                f"mitre={', '.join(decision.techniques_mitre) or '—'}\n"
                f"injection_prompt_detectee={decision.injection_prompt_detectee}\n"
                f"justification: {decision.justification}"
            )
            try:
                es.add_alert_note(alert_id, note_text)
            except Exception as e:
                print(f"[triage] note not written on {alert_id[:12]}…: {e}")

            # 2. decision indexed in soc-triage-decisions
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
                "modele": getattr(agent, "model", "unknown"),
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
                  f"{decision.classification:<24} status={nouveau_statut}"
                  f"{' INJECTION' if decision.injection_prompt_detectee else ''}"
                  f"{' slack_ts=' + slack_ts if slack_ts else ''}")
        except Exception as e:
            print(f"[triage] ERROR alert {alert_id[:12]}…: {type(e).__name__}: {e}")
            results.append({"alert_id": alert_id, "erreur": f"{type(e).__name__}: {e}"})
    state["traitees"] = sorted(vus)
    state["signatures"] = sorted(signatures)
    state["maj"] = datetime.now(timezone.utc).isoformat()
    _save_state(state)
    return results
