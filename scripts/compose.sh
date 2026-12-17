#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Wrapper Compose qui utilise le projet isolé de CETTE installation.
# Exemple : bash scripts/compose.sh logs -f kibana
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

compose "$@"
