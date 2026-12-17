"""Posts alerts to Slack.

- Real mode: Web API chat.postMessage (SLACK_BOT_TOKEN + SLACK_CHANNEL_ID).
- Dry-run mode (default when no token): prints the exact Block Kit JSON to the console,
  identical to what would be sent — replayable without a Slack workspace.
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
                raise RuntimeError("Incomplete Slack config (SLACK_BOT_TOKEN/SLACK_CHANNEL_ID missing)")
            from slack_sdk import WebClient
            self._client = WebClient(token=config.SLACK_BOT_TOKEN)

    def post(self, text: str, blocks: list[dict]) -> str | None:
        """Posts a message; returns the Slack ts (None in dry-run after printing)."""
        if self.dry_run:
            print("\n----- SLACK DRY-RUN: message that would be posted to #soc-triage -----")
            print(json.dumps({"channel": "#soc-triage", "text": text, "blocks": blocks},
                             ensure_ascii=False, indent=2))
            print("---------------------------------------------------------------------\n")
            return None
        resp = self._client.chat_postMessage(channel=self.channel, text=text, blocks=blocks)
        return resp.get("ts")
