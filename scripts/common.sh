#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required (including for stop/status and the Compose project name)." >&2
  exit 2
fi
# Functions shared by the repository scripts. Source with bash; do not execute.

SOC_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"

# Isolates the containers/volumes/networks of each installation, including when
# several clones exist on the same machine. Can be overridden if needed.
if [ -z "${COMPOSE_PROJECT_NAME:-}" ]; then
  _project_hash=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:10])' "$SOC_ROOT")
  export COMPOSE_PROJECT_NAME="soc-triage-${_project_hash}"
  unset _project_hash
fi

# Parses a .env file without executing it as shell code. The pairs are
# passed via NUL to preserve spaces and special characters literally.
load_env_file() {
  local file="$1" _env_key _env_value _env_tmp
  [ -f "$file" ] || return 0
  _env_tmp=$(mktemp) || return 1
  chmod 600 "$_env_tmp"
  if ! python3 "$SOC_ROOT/scripts/env_parser.py" "$file" >"$_env_tmp"; then
    echo "[env] ERROR: cannot parse $file (expected a readable UTF-8 file)." >&2
    rm -f "$_env_tmp"
    return 1
  fi
  while IFS= read -r -d '' _env_key && IFS= read -r -d '' _env_value; do
    export "${_env_key}=${_env_value}"
  done <"$_env_tmp"
  rm -f "$_env_tmp"
  unset _env_key _env_value _env_tmp
}

load_root_env() {
  load_env_file "$SOC_ROOT/.env"
}

py() {
  if [ -x "$SOC_ROOT/.venv/bin/python" ]; then
    "$SOC_ROOT/.venv/bin/python" "$@"
  else
    (cd "$SOC_ROOT" && uv run python "$@")
  fi
}

compose() {
  (
    cd "$SOC_ROOT/lab"
    load_env_file "$SOC_ROOT/lab/.env.lab"
    docker compose "$@"
  )
}

ensure_state_dir() {
  mkdir -p "$SOC_ROOT/lab/state"
  chmod 700 "$SOC_ROOT/lab/state" 2>/dev/null || true
}

port_is_listening() {
  python3 - "$1" <<'PY'
import socket
import sys

with socket.socket() as sock:
    sock.settimeout(0.5)
    sys.exit(0 if sock.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)
PY
}

# Allows a port already used by THIS project (idempotent re-run), refuses any
# conflict with another installation before Compose changes anything.
check_port_available() {
  local port="$1" label="$2"
  if ! port_is_listening "$port"; then
    return 0
  fi
  local project_ports
  project_ports=$(docker ps --filter "label=com.docker.compose.project=${COMPOSE_PROJECT_NAME}" \
    --format '{{.Ports}}' 2>/dev/null || true)
  if grep -q ":${port}-" <<<"$project_ports"; then
    echo "[compose] Port $port already used by this project ($label), reusing."
    return 0
  fi
  echo "[compose] ERROR: port $port ($label) is already used by another installation or another process." >&2
  echo "Change ${label}_PORT in lab/.env.lab or stop the other stack before continuing." >&2
  return 1
}

print_urls() {
  local es_port kibana_port opencti_port glpi_port
  es_port=$(grep -E '^ES_PORT=' "$SOC_ROOT/lab/.env.lab" 2>/dev/null | cut -d= -f2 || true)
  kibana_port=$(grep -E '^KIBANA_PORT=' "$SOC_ROOT/lab/.env.lab" 2>/dev/null | cut -d= -f2 || true)
  opencti_port=$(grep -E '^OPENCTI_PORT=' "$SOC_ROOT/lab/.env.lab" 2>/dev/null | cut -d= -f2 || true)
  glpi_port=$(grep -E '^GLPI_PORT=' "$SOC_ROOT/lab/.env.lab" 2>/dev/null | cut -d= -f2 || true)
  cat <<EOF
  Kibana  : http://127.0.0.1:${kibana_port:-5601}/app/security/detections
  OpenCTI : http://127.0.0.1:${opencti_port:-8080}
  GLPI    : http://127.0.0.1:${glpi_port:-8081}
  Elastic : http://127.0.0.1:${es_port:-9200}
EOF
}
