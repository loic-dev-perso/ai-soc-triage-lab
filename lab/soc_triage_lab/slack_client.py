"""Poste les alertes dans Slack.

- Mode réel: Web API chat.postMessage (SLACK_BOT_TOKEN + SLACK_CHANNEL_ID).
- Mode dry-run (défaut si pas de token): affiche le JSON Block Kit exact dans la console,
  identique à ce qui serait envoyé — rejouable sans workspace Slack.
"""
from __future__ import annotations

import json

from . import config


class SlackPoster:
    def __init__(self, dry_run: bool | None = None):
        self.dry_run = config.SLACK_DRY_RUN if dry_run is None else dry_run
        self.channel = config.SLACK_CHANNEL_ID
        self._client = None
        if not self.dry_run:
            if not config.slack_configured():
                raise RuntimeError("Config Slack incomplète (SLACK_BOT_TOKEN/SLACK_CHANNEL_ID manquants)")
            from slack_sdk import WebClient
            self._client = WebClient(token=config.SLACK_BOT_TOKEN)

    def post(self, text: str, blocks: list[dict]) -> str | None:
        """Poste un message; renvoie le ts Slack (None en dry-run après impression)."""
        if self.dry_run:
            print("\n----- SLACK DRY-RUN : message qui serait posté dans #soc-triage -----")
            print(json.dumps({"channel": "#soc-triage", "text": text, "blocks": blocks},
                             ensure_ascii=False, indent=2))
            print("---------------------------------------------------------------------\n")
            return None
        resp = self._client.chat_postMessage(channel=self.channel, text=text, blocks=blocks)
        return resp.get("ts")
