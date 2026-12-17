#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Stops the agent, the Slack app, and the containers. Volumes are kept.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

bash "$SOC_ROOT/scripts/agent.sh" stop
compose stop

echo "[stop] Stack stopped (data kept). To restart: ./run_demo.sh"
