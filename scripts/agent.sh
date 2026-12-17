#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Manages the demo processes: Slack Socket Mode app + triage loop.
# Usage: bash scripts/agent.sh start|stop|status|check
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"
load_root_env
ensure_state_dir

ACTION="${1:-status}"
PYTHON_BIN="$SOC_ROOT/.venv/bin/python"
if [ "$ACTION" = "start" ] || [ "$ACTION" = "check" ]; then
  if [ ! -x "$PYTHON_BIN" ]; then
    echo "Python environment missing. Run scripts/install.sh or uv sync --group lab first." >&2
    exit 1
  fi
fi

TRIAGE_PATTERN="03_triage_loop.py"
TRIAGE_READY='\[03\] Agent:'
SLACK_PATTERN="soc_triage_lab.slack_app"
# Matches the log line printed by soc_triage_lab/slack_app.py ("[bolt] Socket Mode started ...").
# Keep in sync with that file if its message ever changes.
SLACK_READY='\[bolt\] Socket Mode started'

pid_file() { echo "$SOC_ROOT/lab/state/$1.pid"; }
log_file() { echo "$SOC_ROOT/lab/state/$1.log"; }

is_running() {
  local name="$1" pattern="$2" file pid command
  file=$(pid_file "$name")
  [ -f "$file" ] || return 1
  pid=$(cat "$file" 2>/dev/null || true)
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  # Wide output prevents Linux ps from truncating long paths before the pattern.
  command=$(ps -ww -p "$pid" -o command= 2>/dev/null || true)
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
    echo "[agent] $name already active and ready (PID $(cat "$file"))."
    return 0
  fi
  if is_running "$name" "$pattern"; then
    echo "[agent] Stopping a $name instance that is not ready..."
    stop_one "$name" "$pattern"
  fi
  rm -f "$file"
  [ ! -f "$log" ] || mv -f "$log" "$log.1" 2>/dev/null || true
  echo "[agent] Starting $name..."
  nohup env PYTHONPATH="$SOC_ROOT/lab:$SOC_ROOT" "$PYTHON_BIN" -u "$@" \
    >>"$log" 2>&1 </dev/null &
  pid=$!
  echo "$pid" >"$file.tmp"
  mv "$file.tmp" "$file"

  # Let the child complete exec before validating its command line. Without this
  # grace period, Linux can report the parent command and cause a false startup failure.
  sleep 1
  for _ in $(seq 1 30); do
    if ! is_running "$name" "$pattern"; then
      echo "[agent] $name stopped at startup. Last lines:" >&2
      tail -n 30 "$log" >&2 || true
      rm -f "$file"
      return 1
    fi
    if grep -q "$ready_pattern" "$log" 2>/dev/null; then
      echo "[agent] $name active and ready (PID $pid), log: $log"
      return 0
    fi
    sleep 1
  done
  echo "[agent] $name did not become ready within 30 s. Last lines:" >&2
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
    # Re-validate the PID and the pattern before a forced kill (protection against reuse).
    if is_running "$name" "$pattern"; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$file" "$file.tmp"
  # Fallback if the pidfile was lost: literal comparison of the .venv path and
  # the pattern, without a pkill regex sensitive to path metacharacters.
  python3 - "$SOC_ROOT/.venv/bin/python" "$pattern" <<'PY' 2>/dev/null || true
import os
import signal
import subprocess
import sys

python_bin, pattern = sys.argv[1:]
try:
    processes = subprocess.check_output(["ps", "-ww", "-eo", "pid=,command="], text=True)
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
  echo "[agent] $name stopped."
}

status_one() {
  local name="$1" pattern="$2"
  if is_running "$name" "$pattern"; then
    echo "$name: active (PID $(cat "$(pid_file "$name")"))"
  else
    echo "$name: stopped"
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
      echo "[agent] ERROR: cannot read the Slack configuration." >&2
      exit 1
    fi
    if [ "$slack_config" = "1" ] && [ "${SLACK_DRY_RUN:-0}" != "1" ]; then
      start_one slack "$SLACK_PATTERN" "$SLACK_READY" -m soc_triage_lab.slack_app
    else
      echo "[agent] Slack not configured or SLACK_DRY_RUN=1: Socket Mode app not started."
    fi

    triage_args=(lab/scripts/03_triage_loop.py --interval "${POLL_INTERVAL:-15}"
                 --model "${MISTRAL_MODEL:-mistral-small-latest}"
                 --max-consecutive-errors "${MAX_CONSECUTIVE_ERRORS:-12}")
    if [ "${SOC_TRIAGE_MOCK:-0}" = "1" ]; then
      triage_args+=(--mock)
      echo "[agent] Deterministic mock mode (no Mistral API calls)."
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
      echo "[agent] ERROR: the triage loop is not active and ready." >&2
      failed=1
    fi
    if ! slack_config=$(slack_is_configured); then
      echo "[agent] ERROR: cannot read the Slack configuration." >&2
      exit 1
    fi
    if [ "$slack_config" = "1" ] && [ "${SLACK_DRY_RUN:-0}" != "1" ] \
      && ! is_ready slack "$SLACK_PATTERN" "$SLACK_READY"; then
      echo "[agent] ERROR: the expected Slack app is not active and ready." >&2
      failed=1
    fi
    if [ "$failed" -ne 0 ]; then
      echo "[agent] See lab/state/triage.log and slack.log." >&2
      exit 1
    fi
    echo "[agent] Demo processes active and ready."
    ;;
  *)
    echo "Usage: bash scripts/agent.sh start|stop|status|check" >&2
    exit 2
    ;;
esac
