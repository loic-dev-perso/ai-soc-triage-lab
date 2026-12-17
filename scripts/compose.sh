#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Compose wrapper that uses the isolated project of THIS installation.
# Example: bash scripts/compose.sh logs -f kibana
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

compose "$@"
