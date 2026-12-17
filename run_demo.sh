#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Démarre/resume toute la stack, seed les données et lance la démo.
# Pour repartir de zéro : ./scripts/reset.sh && ./run_demo.sh
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck disable=SC1091
. scripts/common.sh
load_root_env

bash lab/scripts/00_start_stack.sh
bash lab/scripts/05_start_cti_cmdb.sh

echo "[demo] Configuration des règles Elastic..."
py lab/scripts/01_setup_elastic.py

echo "[demo] Seed OpenCTI + GLPI (idempotent)..."
py lab/scripts/06_seed_cti_cmdb.py

echo "[demo] Lancement de Slack et de la boucle de tri..."
bash scripts/agent.sh start
bash scripts/agent.sh check

echo "[demo] Injection des scénarios d'attaque (ignorée si déjà présents, sauf FORCE_SCENARIOS=1)..."
scenario_args=(lab/scripts/02_attack_scenarios.py --wait-alerts "${WAIT_ALERTS:-7}")
if [ "${FORCE_SCENARIOS:-0}" != "1" ]; then
  scenario_args+=(--if-empty)
fi
py "${scenario_args[@]}"
bash scripts/agent.sh check

echo
bash scripts/status.sh
cat <<EOF

Démo lancée. Surveillez les alertes dans Kibana et les messages Slack.
  Logs agent : tail -f "$SOC_ROOT/lab/state/triage.log"
  Logs Slack : tail -f "$SOC_ROOT/lab/state/slack.log"
  Arrêt      : ./scripts/stop.sh
  Rejouer    : ./scripts/reset.sh && ./run_demo.sh
EOF
