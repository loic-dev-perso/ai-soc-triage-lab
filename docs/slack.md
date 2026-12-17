# Slack configuration

The lab posts triaged alerts to a Slack channel and receives button clicks via **Socket Mode** (no port to open, no public URL). This page describes the app creation step by step, the configuration files, validation, the buttons and troubleshooting. Without Slack configuration, the lab runs in **dry-run**: the exact Block Kit messages are displayed in the console (`lab/state/triage.log`).

The four credentials to collect are:

| Variable | Where to find it | Format |
|---|---|---|
| `SLACK_BOT_TOKEN` | OAuth & Permissions → *Bot User OAuth Token* (after installation in the workspace) | starts with `xoxb-...` |
| `SLACK_APP_TOKEN` | Socket Mode → *app-level* token generated with the `connections:write` scope | starts with `xapp-...` |
| `SLACK_SIGNING_SECRET` | Basic Information → App Credentials → *Signing Secret* | hexadecimal string |
| `SLACK_CHANNEL_ID` | channel details ("Channel ID" field at the bottom of the "About" panel) | starts with `C` |

## 1. Create the Slack app

1. Go to https://api.slack.com/apps → **Create New App** → **From scratch**.
2. Name the app (e.g. `soc-triage-lab`) and choose your test workspace.
3. In **Basic Information → App Credentials**, note the **Signing Secret** → `SLACK_SIGNING_SECRET`.

## 2. Enable Socket Mode and create the app-level token

1. Menu **Socket Mode** → enable **Enable Socket Mode**.
2. Slack asks you to create an *app-level* token: name it (e.g. `socket-mode`) and add the **`connections:write`** scope.
3. Copy the generated token (it starts with `xapp-...`) → `SLACK_APP_TOKEN`.

Socket Mode establishes an outgoing WebSocket connection from your machine: the lab's Bolt app (`lab/soc_triage_lab/slack_app.py`) receives interactions (button clicks) with no public HTTP endpoint.

## 3. Bot scopes and installation in the workspace

1. Menu **OAuth & Permissions → Scopes → Bot Token Scopes**: add **`chat:write`** (used by `chat.postMessage` to post the alerts; it is the only outgoing API call in the lab's code).
2. Still in **OAuth & Permissions**, click **Install to Workspace** (or **Reinstall to Workspace** after any scope change) and authorize.
3. Copy the **Bot User OAuth Token** (starts with `xoxb-...`) → `SLACK_BOT_TOKEN`.

Button clicks are received via Socket Mode (app-level token): no additional bot scope is needed for interactions in the lab's code.

## 4. Create the channel and invite the bot

1. In Slack, create a public channel, for example `#soc-triage`.
2. Invite the bot to the channel: `/invite @soc-triage-lab` (otherwise `chat.postMessage` will fail with `not_in_channel`).
3. Retrieve the **channel ID**: open the channel → channel name at the top → "About" panel at the bottom → **Channel ID** (starts with `C`) → `SLACK_CHANNEL_ID`.

## 5. Fill in the .env files

The interactive installer (`bash scripts/install.sh`) asks for these four values on `/dev/tty` (masked entry) and writes them for you. To fill them in manually:

`lab/.env.slack` (gitignored, **permissions 600**):

```dotenv
SLACK_BOT_TOKEN=xoxb-...
SLACK_APP_TOKEN=xapp-...
SLACK_SIGNING_SECRET=...
SLACK_CHANNEL_ID=C...
```

`.env` at the root (gitignored, permissions 600) — written by the installer:

```dotenv
SLACK_DRY_RUN=0
```

Permissions: `chmod 600 lab/.env.slack .env`.

Advanced variant: `lab/soc_triage_lab/config.py` reads `SLACK_ENV_FILE` (settable in `lab/.env.lab`) to load the Slack secrets from a path other than `lab/.env.slack`. Shell environment variables always take precedence over files.

## 6. Validate the configuration (auth.test)

The installer performs this check automatically (skippable with `SKIP_SLACK_CHECK=1`, including when a Slack configuration already existed). Manually, passing the token via stdin so that it does not appear in the process list:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$SLACK_BOT_TOKEN" \
  | curl -fsS --config - https://slack.com/api/auth.test
```

Expected response: a JSON with `"ok": true` (and the `url`, `team`, `user`, `bot_id` fields). If `"ok": false` with `error: "invalid_auth"`, the token is revoked or invalid — regenerate it (see troubleshooting).

Then launch the demo: `bash run_demo.sh`. The installer starts the Socket Mode app via `bash scripts/agent.sh start` only if the four values are present **and** `SLACK_DRY_RUN` is not `1`.

## 7. What is posted, and the buttons

The triage loop (`lab/soc_triage_lab/triage.py`) posts a message according to the agent's classification:

- **`vrai_positif_probable`** → "🚨 Likely true positive — SOC detection" message: rule, host, user, source/destination, found IOCs, MITRE techniques, confidence, agent justification, guardrail banner if a prompt injection was detected, and **two buttons**;
- **`a_investiguer`** → "🟡 Uncertain — investigation recommended" message: elements **for** / **against** the true positive, agent reasoning, and the **Take ownership** button;
- **`faux_positif`** → **no Slack message** (alert moved to `closed`, decision indexed in `soc-triage-decisions`).

The buttons (defined in `lab/soc_triage_lab/slack_blocks.py`, handled by `lab/soc_triage_lab/slack_app.py`):

| Button | `action_id` | Real effect |
|---|---|---|
| **Take ownership** | `take_ownership` | moves the Elastic alert to **`in-progress`** status (`POST /api/detection_engine/signals/status`) and **assigns** it to `slack:<your-username>` (`POST /api/detection_engine/signals/assignees`); confirmation posted in thread |
| **🧪 Isolate host (v2)** | `isolate_host` | calls the **EDR stub** `lab/soc_triage_lab/edr_stub.py` with `dry_run=True` forced by the handler: **systematic simulation in this lab**, even if `EDR_API_URL` is set (no network call); confirmation in thread |

Each button carries a JSON `value` `{"alert_id": ..., "host": ...}` that lets the handler find the alert.

### Testing the buttons without Slack (simulation)

`slack_app.py` exposes a `--simulate` mode that replays the handler logic without a workspace:

```bash
PYTHONPATH=lab:. uv run python -m soc_triage_lab.slack_app \
  --simulate take_ownership --value '{"alert_id":"<alert_id>","host":"WS-DEV-07"}'
```

Options: `--slack-user` / `--slack-username` (identity of the simulated clicker, used for the `slack:<username>` assignment). The reply that would be posted in thread is displayed. Requires the Elastic stack to be reachable (the handler writes the status via the Kibana API).

## 8. Dry-run mode

- `SLACK_DRY_RUN=1` in `.env` (root), **or** incomplete/absent Slack configuration → `SlackPoster` (`lab/soc_triage_lab/slack_client.py`) **displays the exact Block Kit JSON** that would be posted (in `lab/state/triage.log`) and does not contact Slack;
- in this mode, `scripts/agent.sh start` **does not start** the Socket Mode app (message "[agent] Slack not configured or SLACK_DRY_RUN=1: Socket Mode app not started.");
- dry-run is the installer's default behavior if you decline the Slack configuration.

## Troubleshooting

| Symptom | Probable cause | Fix |
|---|---|---|
| `auth.test` returns `"ok": false`, `invalid_auth` | revoked/regenerated bot token | regenerate the token in OAuth & Permissions, reinstall the app, update `lab/.env.slack` |
| Installer: "[install] ERROR: Slack token rejected by auth.test." | same, or mis-copied secret (spaces) | re-enter the four values; or `SKIP_SLACK_CHECK=1` to skip the check |
| `chat.postMessage` fails `not_in_channel` | bot not invited to the channel | `/invite @your-bot` in `#soc-triage` |
| `missing_scope` | `chat:write` scope missing | add the scope then **Reinstall to Workspace** (a new token is issued) |
| The Socket Mode app does not start | `SLACK_APP_TOKEN` absent/invalid or `connections:write` scope missing | check the app-level token in Socket Mode; relaunch `bash scripts/agent.sh start` |
| "[agent] Slack not configured or SLACK_DRY_RUN=1: Socket Mode app not started." at startup | incomplete config or intentional dry-run | fill in the 4 variables or set `SLACK_DRY_RUN=0` |
| The buttons do nothing | Socket Mode app stopped | `bash scripts/agent.sh status` / `check`, then consult `lab/state/slack.log` |
| `channel_not_found` | incorrect `SLACK_CHANNEL_ID` | retrieve the exact ID in the channel details |
| Duplicate messages after reconnection | the loop deduplicates via `lab/state/state.json` | if in doubt: `bash scripts/reset.sh` then `bash run_demo.sh` |

Logs: `tail -f lab/state/slack.log` (Bolt/Socket Mode app) and `tail -f lab/state/triage.log` (triage loop posts, including dry-run blocks).

Security: these tokens give access to your workspace. Never commit them (`.gitignore` excludes `.env*`), do not paste them into tickets or chats; if they have leaked, **revoke them immediately** in api.slack.com and regenerate them — see [security.md](security.md).
