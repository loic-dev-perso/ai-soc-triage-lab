#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Affiche l'état des processus et des conteneurs, sans afficher les secrets.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

bash "$SOC_ROOT/scripts/agent.sh" status
echo "Projet Compose : ${COMPOSE_PROJECT_NAME}"
echo
if ! compose ps; then
  echo "Docker Compose est indisponible (daemon arrêté ou configuration absente)." >&2
fi
echo
print_urls
echo "  Logs    : $SOC_ROOT/lab/state/triage.log et $SOC_ROOT/lab/state/slack.log"
