"""App Slack Bolt (Socket Mode) pour les clics de boutons dans #soc-triage.

Actions:
  - take_ownership ("Prendre en charge"): alerte Elastic -> statut "in_progress" (API Kibana),
    confirmation postée en thread.
  - isolate_host ("Isoler l'hôte", v2): appel au stub EDR (simulation sans EDR_API_URL),
    confirmation en thread.

Lancement réel:   uv run python -m soc_triage_lab.slack_app            (depuis lab/)
Test sans Slack:  uv run python -m soc_triage_lab.slack_app --simulate take_ownership '{"alert_id":"<id>"}'
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))  # racine du dépôt
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))          # lab/

from soc_triage_lab import config  # noqa: E402
from soc_triage_lab.elastic import ElasticClient  # noqa: E402
from soc_triage_lab.edr_stub import isolate_host  # noqa: E402
from soc_triage_lab.slack_client import SlackPoster  # noqa: E402


def handle_action(action_id: str, value: dict, es: ElasticClient, slack: SlackPoster,
                  slack_user: dict | None = None) -> str:
    """Logique commune des boutons (appelée par Bolt en réel, ou par --simulate en test).

    slack_user: {"id": "U...", "username": "loic"} — l'alerte est assignée à cet utilisateur Slack
    (assignee 'slack:<username>' dans kibana.alert.workflow_assignee_ids).
    """
    alert_id = value.get("alert_id", "")
    host = value.get("host", "")
    user = (slack_user or {}).get("id", "analyste")
    username = (slack_user or {}).get("username") or user
    if action_id == "take_ownership":
        es.update_alert_status(alert_id, "in-progress")  # enum API 8.18: open|closed|acknowledged|in-progress
        assignee = f"slack:{username}"
        es.assign_alert(alert_id, assignee)  # assigne l'alerte à l'utilisateur Slack cliquant
        msg = (f"✅ Alerte `{alert_id[:12]}…` prise en charge par <@{user}> (`{assignee}`) — "
               f"statut Elastic passé à *in-progress* et alerte *assignée à {assignee}*.")
        return msg
    if action_id == "isolate_host":
        res = isolate_host(host, dry_run=True)  # v2: simulation tant que EDR_API_URL absent
        msg = (f"🧪 [v2] Isolation de l'hôte *{host}* demandée par <@{user}> — alerte `{alert_id[:12]}…` — "
               f"résultat EDR: `{res.get('status')}` (simulation sans EDR_API_URL).")
        return msg
    return f"Action inconnue: {action_id}"


def run_bolt() -> None:
    if not config.slack_configured():
        raise SystemExit(
            "Config Slack incomplète (SLACK_BOT_TOKEN, SLACK_APP_TOKEN, SLACK_SIGNING_SECRET, "
            "SLACK_CHANNEL_ID). Renseignez lab/.env.slack (gitignoré) ou l'env, ou testez avec --simulate."
        )
    from slack_bolt import App
    from slack_bolt.adapter.socket_mode import SocketModeHandler

    app = App(token=config.SLACK_BOT_TOKEN, signing_secret=config.SLACK_SIGNING_SECRET)
    es = ElasticClient()
    slack = SlackPoster(dry_run=False)

    def _make_handler(action_id: str):
        def handler(ack, body, say, client):
            ack()
            value = json.loads(body.get("actions", [{}])[0].get("value", "{}"))
            slack_user = {
                "id": body.get("user", {}).get("id", "inconnu"),
                "username": body.get("user", {}).get("username", ""),
            }
            channel = body.get("channel", {}).get("id", config.SLACK_CHANNEL_ID)
            thread_ts = body.get("container", {}).get("thread_ts") or body.get("message", {}).get("ts")
            msg = handle_action(action_id, value, es, slack, slack_user=slack_user)
            client.chat_postMessage(channel=channel, thread_ts=thread_ts, text=msg)
            print(f"[bolt] {action_id} par {slack_user}: {msg[:140]}")
        return handler

    app.action("take_ownership")(_make_handler("take_ownership"))
    app.action("isolate_host")(_make_handler("isolate_host"))

    print(f"[bolt] Socket Mode démarré — écoute les clics dans #soc-triage ({config.SLACK_CHANNEL_ID})")
    SocketModeHandler(app, config.SLACK_APP_TOKEN).start()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--simulate", metavar="ACTION", default=None,
                   help="Simule un clic: ACTION = take_ownership|isolate_host, voir --value")
    p.add_argument("--value", default='{"alert_id":"demo","host":"WS-DEV-07"}',
                   help="JSON du champ value du bouton (alert_id, host)")
    p.add_argument("--slack-user", default="U_DEMO", help="Slack user id du cliqueur (simulation)")
    p.add_argument("--slack-username", default="demo", help="Username Slack du cliqueur (simulation)")
    args = p.parse_args()
    if args.simulate:
        es = ElasticClient()
        slack = SlackPoster(dry_run=True)
        msg = handle_action(args.simulate, json.loads(args.value), es, slack,
                            slack_user={"id": args.slack_user, "username": args.slack_username})
        print("[simulate] réponse qui serait postée en thread Slack:\n" + msg)
        return 0
    run_bolt()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
