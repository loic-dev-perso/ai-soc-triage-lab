# Installation

This document describes the two ways to install the lab, the installer options, non-interactive variables, port customization, and then stopping, resuming, and uninstalling. All commands below come from the repository's actual scripts (`install.sh`, `scripts/install.sh`, `run_demo.sh`, `scripts/*.sh`).

## Prerequisites

Verified by `scripts/install.sh` at startup (explicit failure otherwise):

- **Docker** with an accessible daemon (`docker info`) — on macOS, Docker Desktop must be running;
- **Docker Compose v2** (`docker compose version`);
- **RAM allocated to Docker**: on macOS, installation **fails below 6 GiB** and warns between 6 and 8 GiB. **Allocate at least 8 GiB** in Docker Desktop (Settings → Resources). On Linux, `MemTotal` describes the host: manually verify the resources available to containers;
- `bash` (scripts explicitly refuse `sh`), `curl`, `python3`, and `git` (the latter only for cloning);
- **uv**: if missing, the installer offers to install it with the official Astral script (`curl -LsSf https://astral.sh/uv/install.sh | sh`); if you decline, it stops with a message pointing to https://docs.astral.sh/uv/;
- Python >= 3.10 (required by `pyproject.toml`).

A **Mistral API key** is required for real triage; without a key, the installer offers to continue in **mock mode** (no API calls). **Slack** configuration is optional: without it, messages are displayed in dry-run in the console.

## Option A — one line (curl | bash)

Exact command, with `SOC_TRIAGE_REPO` pointing to the repository's clone URL:

```bash
curl -fsSL https://raw.githubusercontent.com/loic-dev-perso/ai-soc-triage-lab/main/install.sh | SOC_TRIAGE_REPO=https://github.com/loic-dev-perso/ai-soc-triage-lab.git bash
```

The URLs below target the personal GitHub account `loic-dev-perso` and the `ai-soc-triage-lab` repository. To pin a version with `SOC_TRIAGE_REF`, use the same tag in the raw URL (instead of `main`) and in the clone URL.

Behavior of the `install.sh` bootstrap outside a clone:

1. `SOC_TRIAGE_REPO` is **required**; without it, the script displays an example and exits with code 2;
2. the repository is cloned (`git clone --depth 1`) into `$HOME/soc-triage-lab` — configurable via `SOC_TRIAGE_INSTALL_DIR`;
3. if the directory already exists and contains `scripts/install.sh`, it is **reused as is** after verifying the remote URL (no pull, no reset of your changes);
4. the presence of `pyproject.toml`, `lab/docker-compose.yml`, `scripts/install.sh`, and `run_demo.sh` is verified, then `scripts/install.sh` is executed with the same arguments.

To pass options through the pipe, use the standard `bash -s --` syntax:

```bash
curl -fsSL https://raw.githubusercontent.com/loic-dev-perso/ai-soc-triage-lab/main/install.sh \
  | SOC_TRIAGE_REPO=https://github.com/loic-dev-perso/ai-soc-triage-lab.git bash -s -- --configure-only
```

## Option B — from a clone

```bash
git clone https://github.com/loic-dev-perso/ai-soc-triage-lab.git
cd ai-soc-triage-lab
./install.sh                 # or: bash scripts/install.sh
```

When a valid clone is detected (presence of `pyproject.toml`, `lab/docker-compose.yml`, `scripts/install.sh`), `./install.sh` directly invokes `scripts/install.sh` in the current directory — no second clone is created.

## What the installer does (`scripts/install.sh`)

1. verifies Docker, Compose v2, the daemon, and RAM;
2. installs `uv` if missing (with your confirmation);
3. prompts for the **Mistral API key** on `/dev/tty` (masked entry, never displayed on screen); validates the key with a `GET https://api.mistral.ai/v1/models` without displaying the secret; if unavailable, switches to mock mode after confirmation;
4. prompts for the **four Slack credentials** on `/dev/tty` (masked entry for the three secrets) and validates the bot token with `auth.test`;
5. writes `.env` (root) and `lab/.env.slack` with **permissions 600**;
6. installs Python dependencies: `uv sync --group lab --group dev`;
7. unless `--configure-only` is set, runs `run_demo.sh`: starts containers, creates Elastic rules, seeds OpenCTI/GLPI, launches the Slack app and triage loop, injects scenarios, displays URLs.

`lab/.env.lab` (ports + random container secrets: Elastic/Kibana/OpenCTI/GLPI/MariaDB/RabbitMQ/SeaweedFS passwords, OpenCTI admin token, Kibana encryption key) is **not** written by the installer: it is generated on the first stack launch by `lab/scripts/_env.py`, called in `lab/scripts/00_start_stack.sh` and `lab/scripts/05_start_cti_cmdb.sh`. The generator **preserves existing values** (idempotent) and applies `chmod 600`.

Files written (all gitignored, permissions 600):

| File | Content |
|---|---|
| `.env` (root) | `MISTRAL_API_KEY`, `MISTRAL_MODEL`, `SLACK_DRY_RUN`, `SOC_TRIAGE_MOCK` |
| `lab/.env.slack` | `SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_CHANNEL_ID` |
| `lab/.env.lab` | ports (`ES_PORT`, `KIBANA_PORT`, `OPENCTI_PORT`, `GLPI_PORT`, `STACK_VERSION`) + randomly generated secrets |

`.env` files are read as **UTF-8** data by `scripts/env_parser.py`, without shell execution. An unreadable or non-UTF-8 file causes an explicit error before any variable is exported; correct its UTF-8 encoding and rerun the command.

## Installer options

```
Usage: bash scripts/install.sh [--dry-run] [--mock] [--configure-only] [--yes]
```

| Option | Effect |
|---|---|
| `--dry-run` | performs **no modifications** and starts no containers; displays the list of actual steps and non-interactive variables, then exits (code 0) |
| `--mock` | forces `SOC_TRIAGE_MOCK=1`: local deterministic agent, **no calls to the Mistral API**, no key required |
| `--configure-only` | writes the configuration and installs dependencies, but **starts no containers**; tells you to run `bash run_demo.sh` afterwards |
| `--yes` | equivalent to `ASSUME_YES=1`: answers “yes” to all confirmations (uv installation, mock mode, Slack configuration) |

`bash scripts/install.sh --help` displays this summary.

## Environment variables (non-interactive mode)

All are read by `scripts/install.sh`; when set, they bypass interactive questions:

| Variable | Purpose |
|---|---|
| `MISTRAL_API_KEY` | Mistral API key (avoids interactive entry) |
| `MISTRAL_MODEL` | model used (default `mistral-small-latest`) |
| `SKIP_API_CHECK=1` | skips Mistral key validation (`GET /v1/models`) |
| `SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_CHANNEL_ID` | the four Slack credentials (see [slack.md](slack.md)) |
| `SLACK_DRY_RUN=1` | Slack dry-run: blocks displayed in console, Socket Mode app not launched |
| `SKIP_SLACK_CHECK=1` | skips the `auth.test` check during Slack configuration |
| `SOC_TRIAGE_MOCK=1` | mock mode (`--mock` equivalent) |
| `ASSUME_YES=1` | `--yes` equivalent |
| `SOC_TRIAGE_REPO` | clone URL for bootstrap outside a clone (option A) |
| `SOC_TRIAGE_INSTALL_DIR` | installation directory (default `$HOME/soc-triage-lab`) |
| `SOC_TRIAGE_REF` | branch or tag to clone (default: repository's default branch) |

Variables read at **launch** (not installation):

| Variable | Purpose | Default |
|---|---|---|
| `WAIT_ALERTS` | number of alerts expected by `run_demo.sh` (`02_attack_scenarios.py --wait-alerts`) | `7` |
| `POLL_INTERVAL` | triage loop polling interval (seconds) | `15` |
| `MAX_CONSECUTIVE_ERRORS` | number of consecutive polling errors before the daemon stops (≥ 1) | `12` |
| `MISTRAL_API_KEY_FILE` | path to a file containing the API key (priority: env > file > `.env`) | — |
| `MISTRAL_BASE_URL` | Mistral API URL (default `https://api.mistral.ai`) — useful for an internal gateway | — |

Complete non-interactive example:

```bash
MISTRAL_API_KEY=... SLACK_DRY_RUN=1 SOC_TRIAGE_MOCK=0 \
  bash scripts/install.sh --yes
```

## Customizable ports

Host ports are defined in `lab/.env.lab` (generated on first launch, values preserved thereafter) and used by `lab/docker-compose.yml`, all **bound to 127.0.0.1**:

| Variable | Default | Service |
|---|---|---|
| `ES_PORT` | `9200` | Elasticsearch |
| `KIBANA_PORT` | `5601` | Kibana |
| `OPENCTI_PORT` | `8080` | OpenCTI |
| `GLPI_PORT` | `8081` | GLPI |
| `STACK_VERSION` | `8.18.4` | Elastic/Kibana image version |

To change a port: stop the stack (`bash scripts/stop.sh`), edit `lab/.env.lab`, and relaunch (`bash run_demo.sh`). `scripts/status.sh` displays the URLs again with the actual configured ports. Redis, SeaweedFS (S3), RabbitMQ, and MariaDB expose **no host ports** (internal Docker network only).

**Installation isolation.** The Compose project is `soc-triage-<hash of the clone path>`: containers, volumes, and network are specific to each installation. Before each startup, scripts refuse a port already used by **another** installation without modifying that installation. A port used by the same project is reused (idempotent re-run). Use `bash scripts/compose.sh …` rather than `docker compose` directly to target the correct project.

## Stop, resume, reset, uninstall

```bash
bash scripts/stop.sh     # stops the triage loop, Slack app, and containers.
                         # Docker volumes and data are PRESERVED.

bash run_demo.sh         # resume: idempotent rules/seeds; scenarios already present
                         # are not re-injected (--if-empty). FORCE_SCENARIOS=1 forces an upsert.

bash scripts/reset.sh           # requires Elasticsearch to be accessible; purges 'lab' alerts, notes, logs-lab-* indices
                                # and soc-triage-decisions, plus lab/state/state.json.
                                # OpenCTI and GLPI are intentionally preserved (idempotent seed).
bash scripts/reset.sh --rules   # same + deletes the 7 'lab' rules (recreated on the next run)
```

Complete uninstallation (permanently deletes container data):

```bash
bash scripts/stop.sh
bash scripts/compose.sh down -v --remove-orphans  # deletes containers, network, and volumes
cd .. && rm -rf .env lab/.env.lab lab/.env.slack lab/state .venv
# then delete the installation directory itself (~/soc-triage-lab by default)
```

`bash scripts/compose.sh down -v` uses this installation's isolated project: it erases the `esdata`, `openctidata`, `dbdata`, etc. volumes — **the lab data is lost**. Do not delete `lab/.env.lab` without also erasing the volumes: ES/OpenCTI/GLPI were initialized with the old secrets. If the file is lost, restore it or perform a full `down -v` before regenerating it. Mistral/Slack tokens can still be revoked on the provider side.
