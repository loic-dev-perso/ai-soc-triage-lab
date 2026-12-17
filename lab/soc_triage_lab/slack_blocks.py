"""Construction of the Block Kit messages posted in #soc-triage.

Two variants:
  - TP      : detection summary + buttons [Take ownership] + [Isolate host (v2)]
  - Uncertain: agent reasoning with elements for / against + button [Take ownership]
The buttons embed the alert_id (and the host) in `value` for the Bolt callbacks.
"""
from __future__ import annotations

import json

ACTION_TAKE = "take_ownership"
ACTION_ISOLATE = "isolate_host"  # v2


def _kv(label: str, value) -> dict:
    return {"type": "mrkdwn", "text": f"*{label}:*\n{value if value not in (None, '', []) else '—'}"}


def vp_blocks(alert_id: str, rule_name: str, decision: dict, event: dict) -> tuple[str, list[dict]]:
    """Message for a likely true positive. Returns (fallback_text, blocks)."""
    fields = [
        _kv("Rule", rule_name),
        _kv("Host", event.get("host", {}).get("name")),
        _kv("User", event.get("user", {}).get("name")),
        _kv("Source", event.get("source", {}).get("ip")),
        _kv("Destination", event.get("destination", {}).get("ip") or event.get("destination", {}).get("domain")),
        _kv("IOCs found", ", ".join(decision.get("ioc_trouves", [])) or "none"),
        _kv("MITRE", ", ".join(decision.get("techniques_mitre", [])) or "—"),
        _kv("Confidence", f"{decision.get('confiance', 0):.2f}"),
    ]
    value = json.dumps({"alert_id": alert_id, "host": event.get("host", {}).get("name", "")})
    blocks = [
        {"type": "header", "text": {"type": "plain_text",
                                    "text": "🚨 Likely true positive — SOC detection", "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": f"*Rule:* {rule_name}\n*Agent:* classification "
                                             f"`{decision.get('classification')}` (confidence {decision.get('confiance', 0):.2f}), "
                                             f"priority {decision.get('priorite')}"}},
        {"type": "section", "fields": fields},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": f"*Agent justification:*\n{decision.get('justification', '')}"}},
    ]
    if decision.get("injection_prompt_detectee"):
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": (
            "🛡️ Guardrail: a prompt injection attempt was detected in the alert content "
            "and was NOT followed (the agent reported the injection).")}]})
    blocks.append({
        "type": "actions",
        "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Take ownership", "emoji": True},
             "style": "primary", "action_id": ACTION_TAKE, "value": value},
            {"type": "button", "text": {"type": "plain_text", "text": "🧪 Isolate host (v2)", "emoji": True},
             "style": "danger", "action_id": ACTION_ISOLATE, "value": value},
        ],
    })
    fallback = f"🚨 Likely TP — {rule_name} — alert {alert_id} — {decision.get('justification', '')[:200]}"
    return fallback, blocks


def doute_blocks(alert_id: str, rule_name: str, decision: dict, event: dict,
                 pour: list[str], contre: list[str]) -> tuple[str, list[dict]]:
    """Message for an ambiguous case (a_investiguer): for/against reasoning."""
    value = json.dumps({"alert_id": alert_id, "host": event.get("host", {}).get("name", "")})
    blocks = [
        {"type": "header", "text": {"type": "plain_text",
                                    "text": "🟡 Uncertain — investigation recommended", "emoji": True}},
        {"type": "section", "text": {"type": "mrkdwn",
                                     "text": f"*Rule:* {rule_name}\n*Alert:* `{alert_id}` — "
                                             f"classified `a_investiguer` (confidence {decision.get('confiance', 0):.2f})"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "*✅ Evidence suggesting a true positive:*"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(f"• {p}" for p in pour) or "• no conclusive IOC"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "*❌ Evidence suggesting a false positive:*"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(f"• {c}" for c in contre) or "• —"}},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*Agent reasoning:*\n{decision.get('justification', '')}"}},
    ]
    blocks.append({
        "type": "actions",
        "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Take ownership", "emoji": True},
             "style": "primary", "action_id": ACTION_TAKE, "value": value},
        ],
    })
    fallback = f"🟡 Uncertain — {rule_name} — alert {alert_id} — {decision.get('justification', '')[:200]}"
    return fallback, blocks
