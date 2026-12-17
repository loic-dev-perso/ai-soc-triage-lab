#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Arrête l'agent, l'app Slack et les conteneurs. Les volumes sont conservés.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

bash "$SOC_ROOT/scripts/agent.sh" stop
compose stop

echo "[stop] Stack arrêtée (données conservées). Pour redémarrer : ./run_demo.sh"
