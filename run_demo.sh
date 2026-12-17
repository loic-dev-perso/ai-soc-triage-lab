#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Starts/resumes the whole stack, seeds the data, and launches the demo.
# To start from scratch: ./scripts/reset.sh && ./run_demo.sh
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck disable=SC1091
. scripts/common.sh
load_root_env

bash lab/scripts/00_start_stack.sh
bash lab/scripts/05_start_cti_cmdb.sh

echo "[demo] Configuring the Elastic rules..."
py lab/scripts/01_setup_elastic.py

echo "[demo] Seeding OpenCTI + GLPI (idempotent)..."
py lab/scripts/06_seed_cti_cmdb.py

echo "[demo] Launching Slack and the triage loop..."
bash scripts/agent.sh start
bash scripts/agent.sh check

echo "[demo] Injecting the attack scenarios (skipped if already present, unless FORCE_SCENARIOS=1)..."
scenario_args=(lab/scripts/02_attack_scenarios.py --wait-alerts "${WAIT_ALERTS:-7}")
if [ "${FORCE_SCENARIOS:-0}" != "1" ]; then
  scenario_args+=(--if-empty)
fi
py "${scenario_args[@]}"
bash scripts/agent.sh check

echo
bash scripts/status.sh
cat <<EOF

Demo launched. Watch the alerts in Kibana and the Slack messages.
  Agent logs : tail -f "$SOC_ROOT/lab/state/triage.log"
  Slack logs : tail -f "$SOC_ROOT/lab/state/slack.log"
  Stop       : ./scripts/stop.sh
  Replay     : ./scripts/reset.sh && ./run_demo.sh
EOF
