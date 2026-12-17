#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# Deletes detections, scenario logs, decisions, and the triage state.
# OpenCTI and GLPI are intentionally kept: their seed is idempotent.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"
load_root_env

# Reset assumes Elasticsearch is reachable; fail immediately otherwise.
if ! PYTHONPATH="$SOC_ROOT/lab:$SOC_ROOT" py - <<'PY'
import sys
from soc_triage_lab.elastic import ElasticClient
try:
    ElasticClient().es_req("GET", "/_cluster/health")
except Exception as exc:
    print(f"[reset] Elasticsearch unreachable: {exc}", file=sys.stderr)
    sys.exit(1)
PY
then
  echo "[reset] Start the stack with ./run_demo.sh (or at least Elasticsearch) before retrying." >&2
  exit 1
fi

bash "$SOC_ROOT/scripts/agent.sh" stop
py "$SOC_ROOT/lab/scripts/99_reset_demo.py" "$@"

echo "[reset] To replay: ./run_demo.sh"
