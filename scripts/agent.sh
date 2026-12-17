#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Gère les processus de démo : app Slack Socket Mode + boucle de tri.
# Usage : bash scripts/agent.sh start|stop|status|check
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"
load_root_env
ensure_state_dir

ACTION="${1:-status}"
PYTHON_BIN="$SOC_ROOT/.venv/bin/python"
if [ "$ACTION" = "start" ] || [ "$ACTION" = "check" ]; then
  if [ ! -x "$PYTHON_BIN" ]; then
    echo "Environnement Python absent. Lancez d'abord scripts/install.sh ou uv sync --group lab." >&2
    exit 1
  fi
fi

TRIAGE_PATTERN="03_triage_loop.py"
TRIAGE_READY='\[03\] Agent:'
SLACK_PATTERN="soc_triage_lab.slack_app"
SLACK_READY='\[bolt\] Socket Mode démarré'

pid_file() { echo "$SOC_ROOT/lab/state/$1.pid"; }
log_file() { echo "$SOC_ROOT/lab/state/$1.log"; }

is_running() {
  local name="$1" pattern="$2" file pid command
  file=$(pid_file "$name")
  [ -f "$file" ] || return 1
  pid=$(cat "$file" 2>/dev/null || true)
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  command=$(ps -p "$pid" -o command= 2>/dev/null || true)
  [[ "$command" == *"$pattern"* ]]
}

is_ready() {
  local name="$1" pattern="$2" ready_pattern="$3"
  is_running "$name" "$pattern" && grep -q "$ready_pattern" "$(log_file "$name")" 2>/dev/null
}

start_one() {
  local name="$1" pattern="$2" ready_pattern="$3"
  shift 3
  local file log pid
  file=$(pid_file "$name")
  log=$(log_file "$name")
  if is_ready "$name" "$pattern" "$ready_pattern"; then
    echo "[agent] $name déjà actif et prêt (PID $(cat "$file"))."
    return 0
  fi
  if is_running "$name" "$pattern"; then
    echo "[agent] Arrêt d'une instance de $name qui n'est pas prête..."
    stop_one "$name" "$pattern"
  fi
  rm -f "$file"
  [ ! -f "$log" ] || mv -f "$log" "$log.1" 2>/dev/null || true
  echo "[agent] Démarrage de $name..."
  nohup env PYTHONPATH="$SOC_ROOT/lab:$SOC_ROOT" "$PYTHON_BIN" -u "$@" \
    >>"$log" 2>&1 </dev/null &
  pid=$!
  echo "$pid" >"$file.tmp"
  mv "$file.tmp" "$file"

  for _ in $(seq 1 30); do
    if ! is_running "$name" "$pattern"; then
      echo "[agent] $name s'est arrêté au démarrage. Dernières lignes:" >&2
      tail -n 30 "$log" >&2 || true
      rm -f "$file"
      return 1
    fi
    if grep -q "$ready_pattern" "$log" 2>/dev/null; then
      echo "[agent] $name actif et prêt (PID $pid), log: $log"
      return 0
    fi
    sleep 1
  done
  echo "[agent] $name ne devient pas prêt en 30 s. Dernières lignes:" >&2
  tail -n 30 "$log" >&2 || true
  stop_one "$name" "$pattern"
  return 1
}

stop_one() {
  local name="$1" pattern="$2" file pid
  file=$(pid_file "$name")
  if is_running "$name" "$pattern"; then
    pid=$(cat "$file")
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 20); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done
    # Re-valide le PID et le pattern avant un kill forcé (protection contre réutilisation).
    if is_running "$name" "$pattern"; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$file" "$file.tmp"
  # Fallback si le pidfile a été perdu : comparaison littérale du chemin de
  # .venv et du pattern, sans regex pkill sensible aux métacaractères du chemin.
  python3 - "$SOC_ROOT/.venv/bin/python" "$pattern" <<'PY' 2>/dev/null || true
import os
import signal
import subprocess
import sys

python_bin, pattern = sys.argv[1:]
try:
    processes = subprocess.check_output(["ps", "-eo", "pid=,command="], text=True)
except (OSError, subprocess.CalledProcessError):
    raise SystemExit(0)
for line in processes.splitlines():
    pid_text, _, command = line.strip().partition(" ")
    if not pid_text.isdigit() or int(pid_text) == os.getpid():
        continue
    if python_bin in command and pattern in command:
        try:
            os.kill(int(pid_text), signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
PY
  echo "[agent] $name arrêté."
}

status_one() {
  local name="$1" pattern="$2"
  if is_running "$name" "$pattern"; then
    echo "$name : actif (PID $(cat "$(pid_file "$name")"))"
  else
    echo "$name : arrêté"
  fi
}

slack_is_configured() {
  (cd "$SOC_ROOT" && PYTHONPATH="$SOC_ROOT/lab:$SOC_ROOT" "$PYTHON_BIN" - <<'PY'
from soc_triage_lab import config
print("1" if config.slack_configured() else "0")
PY
  )
}

case "$ACTION" in
  start)
    if ! slack_config=$(slack_is_configured); then
      echo "[agent] ERREUR: impossible de lire la configuration Slack." >&2
      exit 1
    fi
    if [ "$slack_config" = "1" ] && [ "${SLACK_DRY_RUN:-0}" != "1" ]; then
      start_one slack "$SLACK_PATTERN" "$SLACK_READY" -m soc_triage_lab.slack_app
    else
      echo "[agent] Slack non configuré ou SLACK_DRY_RUN=1 : app Socket Mode non lancée."
    fi

    triage_args=(lab/scripts/03_triage_loop.py --interval "${POLL_INTERVAL:-15}"
                 --model "${MISTRAL_MODEL:-mistral-small-latest}"
                 --max-consecutive-errors "${MAX_CONSECUTIVE_ERRORS:-12}")
    if [ "${SOC_TRIAGE_MOCK:-0}" = "1" ]; then
      triage_args+=(--mock)
      echo "[agent] Mode mock deterministe (aucun appel API Mistral)."
    fi
    (cd "$SOC_ROOT" && start_one triage "$TRIAGE_PATTERN" "$TRIAGE_READY" "${triage_args[@]}")
    ;;
  stop)
    stop_one triage "$TRIAGE_PATTERN"
    stop_one slack "$SLACK_PATTERN"
    ;;
  status)
    status_one triage "$TRIAGE_PATTERN"
    status_one slack "$SLACK_PATTERN"
    ;;
  check)
    failed=0
    if ! is_ready triage "$TRIAGE_PATTERN" "$TRIAGE_READY"; then
      echo "[agent] ERREUR: la boucle de tri n'est pas active et prête." >&2
      failed=1
    fi
    if ! slack_config=$(slack_is_configured); then
      echo "[agent] ERREUR: impossible de lire la configuration Slack." >&2
      exit 1
    fi
    if [ "$slack_config" = "1" ] && [ "${SLACK_DRY_RUN:-0}" != "1" ] \
      && ! is_ready slack "$SLACK_PATTERN" "$SLACK_READY"; then
      echo "[agent] ERREUR: l'app Slack attendue n'est pas active et prête." >&2
      failed=1
    fi
    if [ "$failed" -ne 0 ]; then
      echo "[agent] Consultez lab/state/triage.log et slack.log." >&2
      exit 1
    fi
    echo "[agent] Processus de démo actifs et prêts."
    ;;
  *)
    echo "Usage : bash scripts/agent.sh start|stop|status|check" >&2
    exit 2
    ;;
esac
