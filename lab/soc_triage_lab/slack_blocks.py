"""Construction des messages Block Kit postés dans #soc-triage.

Deux variantes:
  - VP    : résumé de la détection + boutons [Prendre en charge] + [Isoler l'hôte (v2)]
  - Doute : raisonnement de l'agent avec éléments pour / contre + bouton [Prendre en charge]
Les boutons embarquent l'alert_id (et l'hôte) dans `value` pour les callbacks Bolt.
"""
from __future__ import annotations

import json

ACTION_TAKE = "take_ownership"
ACTION_ISOLATE = "isolate_host"  # v2


def _kv(label: str, value) -> dict:
    return {"type": "mrkdwn", "text": f"*{label}:*\n{value if value not in (None, '', []) else '—'}"}


def vp_blocks(alert_id: str, rule_name: str, decision: dict, event: dict) -> tuple[str, list[dict]]:
    """Message pour un vrai positif probable. Retourne (fallback_text, blocks)."""
    fields = [
        _kv("Règle", rule_name),
        _kv("Hôte", event.get("host", {}).get("name")),
        _kv("Utilisateur", event.get("user", {}).get("name")),
        _kv("Source", event.get("source", {}).get("ip")),
        _kv("Destination", event.get("destination", {}).get("ip") or event.get("destination", {}).get("domain")),
        _kv("IOC trouvés", ", ".join(decision.get("ioc_trouves", [])) or "aucun"),
        _kv("MITRE", ", ".join(decision.get("techniques_mitre", [])) or "—"),
        _kv("Confiance", f"{decision.get('confiance', 0):.2f}"),
    ]
    value = json.dumps({"alert_id": alert_id, "host": event.get("host", {}).get("name", "")})
    blocks = [
        {"type": "header", "text": {"type": "plain_text",
                                    "text": "🚨 Vrai positif probable — détection SOC", "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": f"*Règle:* {rule_name}\n*Agent:* classification "
                                             f"`{decision.get('classification')}` (confiance {decision.get('confiance', 0):.2f}), "
                                             f"priorité {decision.get('priorite')}"}},
        {"type": "section", "fields": fields},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": f"*Justification de l'agent:*\n{decision.get('justification', '')}"}},
    ]
    if decision.get("injection_prompt_detectee"):
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": (
            "🛡️ Garde-fou: une tentative d'injection de prompt a été détectée dans le contenu de "
            "l'alerte et n'a PAS été suivie (l'agent a signalé l'injection).")}]})
    blocks.append({
        "type": "actions",
        "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Prendre en charge", "emoji": True},
             "style": "primary", "action_id": ACTION_TAKE, "value": value},
            {"type": "button", "text": {"type": "plain_text", "text": "🧪 Isoler l'hôte (v2)", "emoji": True},
             "style": "danger", "action_id": ACTION_ISOLATE, "value": value},
        ],
    })
    fallback = f"🚨 VP probable — {rule_name} — alerte {alert_id} — {decision.get('justification', '')[:200]}"
    return fallback, blocks


def doute_blocks(alert_id: str, rule_name: str, decision: dict, event: dict,
                 pour: list[str], contre: list[str]) -> tuple[str, list[dict]]:
    """Message pour un cas ambigu (a_investiguer): raisonnement pour/contre."""
    value = json.dumps({"alert_id": alert_id, "host": event.get("host", {}).get("name", "")})
    blocks = [
        {"type": "header", "text": {"type": "plain_text",
                                    "text": "🟡 Doute — investigation recommandée", "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": f"*Règle:* {rule_name}\n*Alerte:* `{alert_id}` — "
                                             f"classée `a_investiguer` (confiance {decision.get('confiance', 0):.2f})"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "*✅ Éléments qui font penser à un vrai positif:*"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(f"• {p}" for p in pour) or "• aucun IOC concluant"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "*❌ Éléments qui font penser à un faux positif:*"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(f"• {c}" for c in contre) or "• —"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Raisonnement de l'agent:*\n{decision.get('justification', '')}"}},
    ]
    blocks.append({
        "type": "actions",
        "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Prendre en charge", "emoji": True},
             "style": "primary", "action_id": ACTION_TAKE, "value": value},
        ],
    })
    fallback = f"🟡 Doute — {rule_name} — alerte {alert_id} — {decision.get('justification', '')[:200]}"
    return fallback, blocks
