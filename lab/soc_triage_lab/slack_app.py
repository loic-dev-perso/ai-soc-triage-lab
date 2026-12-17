"""Slack Bolt app (Socket Mode) for button clicks in #soc-triage.

Actions:
  - take_ownership ("Take ownership"): Elastic alert -> "in-progress" status (Kibana API),
    confirmation posted in thread.
  - isolate_host ("Isolate host", v2): call to the EDR stub (simulation without EDR_API_URL),
    confirmation in thread.

Real launch:      uv run python -m soc_triage_lab.slack_app            (from lab/)
Test without Slack: uv run python -m soc_triage_lab.slack_app --simulate take_ownership '{"alert_id":"<id>"}'
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))  # repo root
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))          # lab/

from soc_triage_lab import config  # noqa: E402
from soc_triage_lab.elastic import ElasticClient  # noqa: E402
from soc_triage_lab.edr_stub import isolate_host  # noqa: E402
from soc_triage_lab.slack_client import SlackPoster  # noqa: E402


def handle_action(action_id: str, value: dict, es: ElasticClient, slack: SlackPoster,
                  slack_user: dict | None = None) -> str:
    """Common button logic (called by Bolt in real mode, or by --simulate in test).

    slack_user: {"id": "U...", "username": "loic"} — the alert is assigned to this Slack user
    (assignee 'slack:<username>' in kibana.alert.workflow_assignee_ids).
    """
    alert_id = value.get("alert_id", "")
    host = value.get("host", "")
    user = (slack_user or {}).get("id", "analyst")
    username = (slack_user or {}).get("username") or user
    if action_id == "take_ownership":
        es.update_alert_status(alert_id, "in-progress")  # 8.18 API enum: open|closed|acknowledged|in-progress
        assignee = f"slack:{username}"
        es.assign_alert(alert_id, assignee)  # assigns the alert to the clicking Slack user
        msg = (f"✅ Alert `{alert_id[:12]}…` taken over by <@{user}> (`{assignee}`) — "
               f"Elastic status set to *in-progress* and alert *assigned to {assignee}*.")
        return msg
    if action_id == "isolate_host":
        res = isolate_host(host, dry_run=True)  # v2: simulation while EDR_API_URL is absent
        msg = (f"🧪 [v2] Isolation of host *{host}* requested by <@{user}> — alert `{alert_id[:12]}…` — "
               f"EDR result: `{res.get('status')}` (simulation without EDR_API_URL).")
        return msg
    return f"Unknown action: {action_id}"


def run_bolt() -> None:
    if not config.slack_configured():
        raise SystemExit(
            "Incomplete Slack config (SLACK_BOT_TOKEN, SLACK_APP_TOKEN, SLACK_SIGNING_SECRET, "
            "SLACK_CHANNEL_ID). Fill in lab/.env.slack (gitignored) or the environment, or test with --simulate."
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
                "id": body.get("user", {}).get("id", "unknown"),
                "username": body.get("user", {}).get("username", ""),
            }
            channel = body.get("channel", {}).get("id", config.SLACK_CHANNEL_ID)
            thread_ts = body.get("container", {}).get("thread_ts") or body.get("message", {}).get("ts")
            msg = handle_action(action_id, value, es, slack, slack_user=slack_user)
            client.chat_postMessage(channel=channel, thread_ts=thread_ts, text=msg)
            print(f"[bolt] {action_id} by {slack_user}: {msg[:140]}")
        return handler

    app.action("take_ownership")(_make_handler("take_ownership"))
    app.action("isolate_host")(_make_handler("isolate_host"))

    # NOTE: scripts/agent.sh greps this line for readiness (SLACK_READY pattern)
    # — keep the "[bolt] Socket Mode started" prefix in sync with that pattern.
    print(f"[bolt] Socket Mode started — listening for clicks in #soc-triage ({config.SLACK_CHANNEL_ID})")
    SocketModeHandler(app, config.SLACK_APP_TOKEN).start()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--simulate", metavar="ACTION", default=None,
                   help="Simulate a click: ACTION = take_ownership|isolate_host, see --value")
    p.add_argument("--value", default='{"alert_id":"demo","host":"WS-DEV-07"}',
                   help="JSON of the button's value field (alert_id, host)")
    p.add_argument("--slack-user", default="U_DEMO", help="Slack user id of the clicker (simulation)")
    p.add_argument("--slack-username", default="demo", help="Slack username of the clicker (simulation)")
    args = p.parse_args()
    if args.simulate:
        es = ElasticClient()
        slack = SlackPoster(dry_run=True)
        msg = handle_action(args.simulate, json.loads(args.value), es, slack,
                            slack_user={"id": args.slack_user, "username": args.slack_username})
        print("[simulate] reply that would be posted in the Slack thread:\n" + msg)
        return 0
    run_bolt()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
