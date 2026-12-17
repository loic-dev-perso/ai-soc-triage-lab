# Troubleshooting

Frequent lab failures, tied to the repository's real scripts, with their fixes. If in doubt, start with:

```bash
bash scripts/status.sh        # processes, containers, URLs (without displaying secrets)
bash scripts/agent.sh check   # checks processes + readiness markers
tail -f lab/state/triage.log  # triage loop log
tail -f lab/state/slack.log   # Slack Socket Mode app log
bash scripts/compose.sh ps   # state of the isolated project's containers
bash scripts/compose.sh logs --tail=100 <service>
```

## Docker, RAM, ports

| Symptom | Cause | Fix |
|---|---|---|
| `[install] ERROR: The Docker daemon is not accessible. Start Docker Desktop.` | daemon stopped | start Docker Desktop (or `sudo systemctl start docker` on Linux), relaunch |
| `[install] ERROR: Docker Compose v2 is required.` | compose v1 or absent | install the Compose v2 plugin (`docker compose version` must respond) |
| `[install] ERROR: Docker has less than 6 GiB of RAM. Allocate at least 8 GiB in Docker Desktop.` | allocated memory < 6 GiB | Docker Desktop → Settings → Resources → memory ≥ 8 GiB, apply (restart), relaunch |
| `[install] Warning: less than 8 GiB of RAM for Docker; the full stack may be slow.` | 6–8 GiB allocated | warning only; increase if the containers are slow or OOM |
| `[compose] ERROR: port … is already used by another installation or another process` | conflict detected before startup | change `ES_PORT` / `KIBANA_PORT` / `OPENCTI_PORT` / `GLPI_PORT` in `lab/.env.lab` or stop the other stack, then relaunch. The `soc-triage-<hash>` project isolates containers and volumes; use `bash scripts/compose.sh …` |
| `port is already allocated` when starting a container | race between the pre-check and the bind, or manually modified configuration | re-read the port message, stop the concerned stack and relaunch |
| `[install] ERROR: uv still not found after installation.` | `~/.local/bin` not in the current shell's PATH | reopen the shell or `export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"`, relaunch |
| `Python environment missing. Run scripts/install.sh or uv sync --group lab first.` (agent.sh) | `.venv` absent | `uv sync --group lab --group dev` at the root |
| `[env] ERROR: cannot parse … (expected a readable UTF-8 file).` | `.env` non-UTF-8 or unreadable | convert the file to UTF-8 and check its permissions; no pair is exported after this error, then relaunch |

## Elasticsearch / Kibana (script `lab/scripts/00_start_stack.sh`)

The script waits for `_cluster/health` to be `green`/`yellow` (60 tries × 5 s), creates the `lab_kibana` role and the `kibana_lab` user, then waits for Kibana `available` on `/api/status` via `status.overall.level` (**120 tries × 5 s, i.e. 10 minutes**), with fallback on the legacy `state` field. The HTTP code and the response body are captured separately: on failure, the message indicates the last HTTP code and the last state received, then displays `bash scripts/compose.sh logs --tail=50 <service>` before exiting with an error.

| Symptom | Cause | Fix |
|---|---|---|
| `[00] Elasticsearch is not ready` | image not downloaded, insufficient RAM, port occupied | read the displayed logs; check RAM/ports; relaunch `bash run_demo.sh` |
| `[00] Kibana is not ready after 10 minutes (last HTTP …, state …)` | long first startup, refused authentication (401/403) or unavailable service (503) | read the indicated code/state then `bash scripts/compose.sh logs --tail=100 kibana`; check the credentials in `lab/.env.lab` and relaunch |
| 401 errors in the triage loop or `01_setup_elastic.py` | incorrect Elastic/Kibana credentials | they are read from `lab/.env.lab` (`ELASTIC_PASSWORD`, `KIBANA_USER`, `KIBANA_PASSWORD`); do not modify them by hand without reason, `_env.py` preserves the values |
| Rules absent from Kibana | `01_setup_elastic.py` not run or in error | `uv run python lab/scripts/01_setup_elastic.py` (recreates the 7 `lab` rules, idempotent) |

## OpenCTI / SeaweedFS / RabbitMQ / Redis (script `lab/scripts/05_start_cti_cmdb.sh`)

Startup order: Redis, SeaweedFS, RabbitMQ, MariaDB → SeaweedFS wait (`GET /cluster/status` with `"IsLeader":true`) → S3 identity configuration → OpenCTI + worker → OpenCTI wait via GraphQL `{ about { version } }` (80 × 5 s) → worker check → GLPI. The worker must be `running` **and** show in its logs of the last 5 minutes one of the markers `Thread for queue started`, `Health check (platform version)` or `Getting connectors` (30 tries × 3 s). Responses and logs are captured before `grep` to avoid false `EPIPE` failures under `pipefail`. On failure, `fail_with_logs` displays `bash scripts/compose.sh logs --tail=60 <service>`.

| Symptom | Cause | Fix |
|---|---|---|
| `[05] Failure: seaweedfs is not ready` | SeaweedFS slow to initialize or image unavailable on your registry/mirror | read the displayed logs; relaunch (idempotent) |
| `[05] Failure: opencti is not ready` | OpenCTI 6.x requires healthy RabbitMQ and Elasticsearch; long first startup (indexing) | check that `elasticsearch`, `rabbitmq`, `redis`, `seaweedfs` are `healthy` (`bash scripts/compose.sh ps`); wait then relaunch |
| `[05] Failure: opencti-worker is not ready` | container stopped/restarting or no recent activity in the logs | read `bash scripts/compose.sh logs --tail=100 opencti-worker`; check OpenCTI/RabbitMQ/Redis, wait for a recent health check then relaunch `05` |
| OpenCTI unreachable on http://127.0.0.1:8080 | modified port or stopped container | check `OPENCTI_PORT` in `lab/.env.lab` and `bash scripts/compose.sh ps opencti` |
| GraphQL 401 errors in `06_seed_cti_cmdb.py` | incorrect `OPENCTI_ADMIN_TOKEN` | value in `lab/.env.lab`; it is generated at first launch and kept afterwards |

## GLPI / API (scripts `05_start_cti_cmdb.sh` and `06_seed_cti_cmdb.py`)

`05` installs the schema if `glpi_users` is empty (`php bin/console database:install`), enables `enable_api`, `enable_api_login_credentials`, `enable_api_login_external_token` and creates the `soc-triage-lab` API client. `06` opens a GLPI session by trying `GLPI_ADMIN_PASSWORD` (from `.env.lab`) then the image's default password (`glpi`), and **switches the admin password** to the one from `.env.lab` if necessary, by providing `current_password` — a mandatory field in GLPI 12 for a change on one's own account.

| Symptom | Cause | Fix |
|---|---|---|
| `[05] Failure: glpi is not ready` | MariaDB not initialized or GLPI slow at first boot | check `bash scripts/compose.sh ps mariadb glpi` and the logs; relaunch |
| GLPI API sessions refused (401) in `06` or `lookup_cmdb_asset` | incorrect `GLPI_USER` / `GLPI_ADMIN_PASSWORD` in `lab/.env.lab` | check these values; `06_seed_cti_cmdb.py` retries with the `glpi` default then aligns the password |
| Assets absent from the CMDB | seed not run | `uv run python lab/scripts/06_seed_cti_cmdb.py` (idempotent: does not recreate existing assets) |
| `lookup_cmdb_asset` returns "asset absent from the GLPI CMDB" | alert host name different from the CMDB one | the scenarios use the seeded names (`SRV-DC-01`, `WS-DEV-07`, etc.); in real usage, align the naming |

## Slack Socket Mode

See also [slack.md](slack.md#troubleshooting).

| Symptom | Cause | Fix |
|---|---|---|
| `[agent] Slack not configured or SLACK_DRY_RUN=1: Socket Mode app not started.` | incomplete config or dry-run | fill in the 4 variables in `lab/.env.slack` and `SLACK_DRY_RUN=0` in `.env`, then `bash scripts/agent.sh start` |
| `[install] ERROR: Slack token rejected by auth.test.` | invalid/revoked bot token | regenerate the token (OAuth & Permissions → Reinstall), update `lab/.env.slack`; or `SKIP_SLACK_CHECK=1` to skip the check |
| `[agent] ERROR: the expected Slack app is not active and ready.` (agent.sh check) | Bolt app crashed at startup | `tail -n 50 lab/state/slack.log`; check `SLACK_APP_TOKEN` (`connections:write` scope) and the signing secret |
| Messages posted but buttons have no effect | Socket Mode app not connected | `bash scripts/agent.sh status`, `slack.log` logs; only one Socket Mode app must run |
| Button "🧪 Isolate host (v2)" does "nothing" | **normal** behavior in the lab | it is a stub: the handler forces `dry_run=True`, hence simulation even if `EDR_API_URL` is set (see [architecture.md](architecture.md)) |

## Mistral

| Symptom | Cause | Fix |
|---|---|---|
| `[install] ERROR: Mistral key rejected or API unreachable.` | invalid key, network, or proxy | check the key on console.mistral.ai; test with `printf 'header = "Authorization: Bearer %s"\n' "$MISTRAL_API_KEY" \| curl -fsS -o /dev/null --config - https://api.mistral.ai/v1/models` (secret out of `ps`); `SKIP_API_CHECK=1` skips this check |
| `RuntimeError: MISTRAL_API_KEY not found (env, MISTRAL_API_KEY_FILE or .env at the repo root). Use --mock for a test without API.` | key absent from the environment | fill in `.env` (root), `MISTRAL_API_KEY` or `MISTRAL_API_KEY_FILE`; or use `--mock` / `SOC_TRIAGE_MOCK=1` |
| 429 errors / high latency in `triage.log` | API rate limit | increase `POLL_INTERVAL` (e.g. `POLL_INTERVAL=60 bash scripts/agent.sh start`), or switch to `--mock` |
| `[agent] Deterministic mock mode (no Mistral API calls).` when you expected the API | `SOC_TRIAGE_MOCK=1` in `.env` (chosen at install or via `--mock`) | set `SOC_TRIAGE_MOCK=0` and a valid key in `.env`, relaunch `bash scripts/agent.sh start` |

## Triage loop and alerts

| Symptom | Cause | Fix |
|---|---|---|
| `[03] no new alerts (HH:MM:SS)` in a loop | normal if everything is processed; otherwise rules not yet executed | the rules run every **1 min** on `now-15m`: wait 1–2 min after the injection; check that the 7 rules are `enabled` in Kibana |
| `[02] Only X/7 alerts after 400 s` | a rule does not match or is disabled | check in Kibana (Detect → Rules) that the `lab` rules are active; replay `uv run python lab/scripts/01_setup_elastic.py` |
| Already-seen alerts not re-processed after a partial reset | dedup in `lab/state/state.json` (`traitees` + `signatures`) | `bash scripts/reset.sh` deletes this file; otherwise stop the loop, delete `lab/state/state.json`, relaunch |
| An alert in error in the log (`[triage] ERROR alert …`) | isolated error (network, API) | the loop continues on the other alerts; read the error message in `triage.log` |
| `[03] Stopping after N consecutive errors` | persistent polling failure (ES/Kibana/configuration); default threshold 12 | read the errors in `triage.log`, fix the cause then relaunch `bash scripts/agent.sh start`; adjust with `MAX_CONSECUTIVE_ERRORS` or `--max-consecutive-errors` |
| Manual diagnostic | — | `uv run python lab/scripts/03_triage_loop.py --once` (one pass) or `--once --mock` (no API); put `SLACK_DRY_RUN=1` before the command to see the Slack blocks without posting them |

## Logs and reset

- **Application logs**: `lab/state/triage.log` (triage loop, including dry-run Slack blocks) and `lab/state/slack.log` (Bolt app). PIDs in `lab/state/*.pid`.
- **Container logs**: `bash scripts/compose.sh logs -f <service>` (services: `elasticsearch`, `kibana`, `opencti`, `opencti-worker`, `redis`, `rabbitmq`, `seaweedfs`, `mariadb`, `glpi`).
- **Demo reset**:
  ```bash
  bash scripts/reset.sh           # 'lab' alerts, notes, logs-lab-* and soc-triage-decisions indexes, state.json
  bash scripts/reset.sh --rules   # + deletion of the 7 rules (recreated by 01_setup_elastic.py)
  bash run_demo.sh                # replays everything (OpenCTI/GLPI preserved, idempotent seed)
  ```
  `reset.sh` first checks that Elasticsearch responds (immediate failure otherwise), then stops the triage loop and the Slack app (`agent.sh stop`). OpenCTI and GLPI are **deliberately preserved**: their seed is idempotent. Do not delete `lab/.env.lab` without wiping the volumes: the secrets must match the initialization.
- **Clean reinstallation**: see "Stop, resume, reset, uninstall" in [installation.md](installation.md#stop-resume-reset-uninstall).

## Check that everything is fine

```bash
bash scripts/agent.sh check     # expecting "[agent] Demo processes active and ready."
bash scripts/status.sh          # triage + slack active, containers up, URLs displayed
uv run pytest -q                # the whole offline suite must pass
```
