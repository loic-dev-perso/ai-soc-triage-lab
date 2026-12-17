#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Shows the status of processes and containers, without displaying secrets.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

bash "$SOC_ROOT/scripts/agent.sh" status
echo "Compose project: ${COMPOSE_PROJECT_NAME}"
echo
if ! compose ps; then
  echo "Docker Compose is unavailable (daemon stopped or missing configuration)." >&2
fi
echo
print_urls
echo "  Logs    : $SOC_ROOT/lab/state/triage.log and $SOC_ROOT/lab/state/slack.log"
