#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Local installer called by install.sh (bootstrap) or directly from a clone.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

DRY_RUN=0
MOCK=0
CONFIGURE_ONLY=0
ASSUME_YES="${ASSUME_YES:-0}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --mock) MOCK=1 ;;
    --configure-only) CONFIGURE_ONLY=1 ;;
    --yes) ASSUME_YES=1 ;;
    -h|--help)
      echo "Usage: bash scripts/install.sh [--dry-run] [--mock] [--configure-only] [--yes]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$DRY_RUN" -eq 1 ]; then
  cat <<'EOF'
Dry-run: no changes and no containers will be started.
Real steps:
  1. check Docker, Docker Compose, Python 3 and uv;
  2. prompt for the Mistral key and the four Slack credentials on /dev/tty;
  3. write .env and lab/.env.slack with 600 permissions;
  4. uv sync --group lab --group dev;
  5. generate lab/.env.lab on first start, then start Elastic/OpenCTI/GLPI;
  6. create rules and seeds, launch Slack + the agent, inject the scenarios and display the URLs.
Available non-interactive variables: MISTRAL_API_KEY, MISTRAL_MODEL,
SLACK_BOT_TOKEN, SLACK_APP_TOKEN, SLACK_SIGNING_SECRET, SLACK_CHANNEL_ID,
SLACK_DRY_RUN, SOC_TRIAGE_MOCK, SKIP_API_CHECK=1, SKIP_SLACK_CHECK=1.
EOF
  exit 0
fi

fail() { echo "[install] ERROR: $*" >&2; exit 1; }
log() { echo "[install] $*"; }

have_tty() {
  [ -r /dev/tty ] && [ -w /dev/tty ] && { : </dev/tty; } 2>/dev/null
}

prompt_value() {
  local var="$1" prompt="$2" default="${3:-}" input
  [ -z "${!var:-}" ] || return 0
  have_tty || return 1
  if [ -n "$default" ]; then
    printf '%s [%s]: ' "$prompt" "$default" >/dev/tty
  else
    printf '%s: ' "$prompt" >/dev/tty
  fi
  IFS= read -r input </dev/tty || return 1
  printf -v "$var" '%s' "${input:-$default}"
}

prompt_secret() {
  local var="$1" prompt="$2" input
  [ -z "${!var:-}" ] || return 0
  have_tty || return 1
  printf '%s (hidden input): ' "$prompt" >/dev/tty
  IFS= read -r -s input </dev/tty || return 1
  printf '\n' >/dev/tty
  printf -v "$var" '%s' "$input"
}

confirm() {
  local prompt="$1" default="${2:-n}" input
  [ "$ASSUME_YES" = "1" ] && return 0
  have_tty || return 1
  while true; do
    printf '%s [%s/%s]: ' "$prompt" "$([ "$default" = y ] && echo Y || echo y)" "$([ "$default" = y ] && echo n || echo N)" >/dev/tty
    IFS= read -r input </dev/tty || return 1
    input=${input:-$default}
    case "$input" in
      y|Y|yes|YES|o|O|oui|OUI) return 0 ;;
      n|N|no|NO|non|NON) return 1 ;;
    esac
  done
}

set_env_key() {
  local file="$1" key="$2" value="$3"
  python3 -c '
import os
from pathlib import Path
import sys
path = Path(sys.argv[1])
key, value = sys.argv[2], sys.stdin.read().rstrip("\n")
lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
for index, line in enumerate(lines):
    if line.startswith(key + "="):
        lines[index] = f"{key}={value}"
        break
else:
    lines.append(f"{key}={value}")
if path.exists():
    path.chmod(0o600)
descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")
path.chmod(0o600)
' "$file" "$key" <<<"$value"
}

log "Checking prerequisites..."
for command_name in docker curl python3; do
  command -v "$command_name" >/dev/null 2>&1 || fail "$command_name is required."
done
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 is required."
docker info >/dev/null 2>&1 || fail "The Docker daemon is not accessible. Start Docker Desktop."

case "$(uname -s)" in
  Darwin)
    memory_bytes=$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)
    if [ "$memory_bytes" -lt 6442450944 ]; then
      fail "Docker has less than 6 GiB of RAM. Allocate at least 8 GiB in Docker Desktop."
    elif [ "$memory_bytes" -lt 8589934592 ]; then
      log "Warning: less than 8 GiB of RAM for Docker; the full stack may be slow."
    fi
    ;;
  Linux)
    # On Linux, MemTotal is the host RAM, not a Docker Desktop limit.
    log "Linux detected: manually verify that 8 GiB of RAM are available for the containers."
    ;;
  *)
    log "OS not identified: manually check the Docker resources (8 GiB recommended)."
    ;;
esac

if ! command -v uv >/dev/null 2>&1; then
  if confirm "uv is missing. Install it with the official Astral script?" y; then
    log "Installing uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  else
    fail "uv is required (https://docs.astral.sh/uv/)."
  fi
fi
command -v uv >/dev/null 2>&1 || fail "uv still not found after installation."

load_root_env
load_env_file "$SOC_ROOT/lab/.env.slack"

if [ "$MOCK" -eq 1 ] || { [ "${SOC_TRIAGE_MOCK:-0}" = "1" ] && [ -z "${MISTRAL_API_KEY:-}" ]; }; then
  SOC_TRIAGE_MOCK=1
  log "Mock mode active: no calls to the Mistral API."
else
  SOC_TRIAGE_MOCK=0
  if ! prompt_secret MISTRAL_API_KEY "Mistral API key (empty to choose mock mode)"; then
    if [ -z "${MISTRAL_API_KEY:-}" ] && confirm "No key provided. Continue in mock mode?" y; then
      SOC_TRIAGE_MOCK=1
    elif [ -z "${MISTRAL_API_KEY:-}" ]; then
      fail "MISTRAL_API_KEY required, or rerun with --mock."
    fi
  fi
  if [ -z "${MISTRAL_API_KEY:-}" ] && [ "$SOC_TRIAGE_MOCK" != "1" ]; then
    if confirm "Empty key. Continue in mock mode?" y; then
      SOC_TRIAGE_MOCK=1
    else
      fail "Empty Mistral key."
    fi
  fi
fi

MISTRAL_MODEL="${MISTRAL_MODEL:-mistral-small-latest}"
if [ "$SOC_TRIAGE_MOCK" != "1" ] && [ "${SKIP_API_CHECK:-0}" != "1" ]; then
  log "Validating the Mistral key (secret not displayed)..."
  printf 'header = "Authorization: Bearer %s"\n' "${MISTRAL_API_KEY}" \
    | curl -fsS -o /dev/null --config - https://api.mistral.ai/v1/models \
    || fail "Mistral key rejected or API unreachable."
fi

SLACK_DRY_RUN="${SLACK_DRY_RUN:-0}"
slack_complete=1
for name in SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_SIGNING_SECRET SLACK_CHANNEL_ID; do
  [ -n "${!name:-}" ] || slack_complete=0
done

if [ "$SLACK_DRY_RUN" = "1" ]; then
  log "Slack in dry-run (SLACK_DRY_RUN=1)."
elif [ "$slack_complete" -eq 1 ]; then
  log "Slack configuration already present."
elif confirm "Configure Slack now? (4 credentials required)" y; then
  prompt_secret SLACK_BOT_TOKEN "Slack Bot User OAuth Token (xoxb-...)" || true
  prompt_secret SLACK_APP_TOKEN "Slack App-Level Token Socket Mode (xapp-...)" || true
  prompt_secret SLACK_SIGNING_SECRET "Slack Signing Secret" || true
  prompt_value SLACK_CHANNEL_ID "Slack channel ID (C...)" || true
  slack_complete=1
  for name in SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_SIGNING_SECRET SLACK_CHANNEL_ID; do
    [ -n "${!name:-}" ] || slack_complete=0
  done
  if [ "$slack_complete" -ne 1 ]; then
    fail "Incomplete Slack configuration. Rerun with the four values or SLACK_DRY_RUN=1."
  fi
else
  SLACK_DRY_RUN=1
  log "Slack skipped: the blocks will be displayed in dry-run."
fi

if [ "$SLACK_DRY_RUN" != "1" ] && [ "$slack_complete" -eq 1 ]; then
  if [ "${SKIP_SLACK_CHECK:-0}" = "1" ]; then
    log "Slack auth.test check skipped (SKIP_SLACK_CHECK=1)."
  else
    log "Testing Slack auth.test..."
    slack_response=$(printf 'header = "Authorization: Bearer %s"\n' "${SLACK_BOT_TOKEN}" \
      | curl -fsS --config - https://slack.com/api/auth.test) \
      || fail "Slack auth.test call impossible."
    python3 -c 'import json,sys; data=json.load(sys.stdin); sys.exit(0 if data.get("ok") else 1)' \
      <<<"$slack_response" || fail "Slack token rejected by auth.test."
  fi
fi

set_env_key "$SOC_ROOT/.env" MISTRAL_API_KEY "${MISTRAL_API_KEY:-}"
set_env_key "$SOC_ROOT/.env" MISTRAL_MODEL "$MISTRAL_MODEL"
set_env_key "$SOC_ROOT/.env" SLACK_DRY_RUN "$SLACK_DRY_RUN"
set_env_key "$SOC_ROOT/.env" SOC_TRIAGE_MOCK "$SOC_TRIAGE_MOCK"
if [ "$SLACK_DRY_RUN" != "1" ] && [ "$slack_complete" -eq 1 ]; then
  for name in SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_SIGNING_SECRET SLACK_CHANNEL_ID; do
    set_env_key "$SOC_ROOT/lab/.env.slack" "$name" "${!name}"
  done
fi
log ".env files written with 600 permissions."

log "Installing Python dependencies..."
(cd "$SOC_ROOT" && uv sync --group lab --group dev)

if [ "$CONFIGURE_ONLY" -eq 1 ]; then
  log "Configuration complete. No containers were started."
  log "To launch the demo: bash "$SOC_ROOT/run_demo.sh""
  exit 0
fi

log "Starting the stack and the demo (several minutes on first launch)..."
bash "$SOC_ROOT/run_demo.sh"

cat <<EOF

[install] Done.
  Status  : bash "$SOC_ROOT/scripts/status.sh"
  Stop    : bash "$SOC_ROOT/scripts/stop.sh"
  Replay  : bash "$SOC_ROOT/scripts/reset.sh" && bash "$SOC_ROOT/run_demo.sh"
  Logs    : $SOC_ROOT/lab/state/triage.log and slack.log
EOF
