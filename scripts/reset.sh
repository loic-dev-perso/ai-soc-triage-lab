#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Supprime les détections, logs de scénario, décisions et l'état de tri.
# OpenCTI et GLPI sont volontairement conservés : leur seed est idempotent.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"
load_root_env

# Le reset suppose Elasticsearch accessible ; échouer tout de suite sinon.
if ! PYTHONPATH="$SOC_ROOT/lab:$SOC_ROOT" py - <<'PY'
import sys
from soc_triage_lab.elastic import ElasticClient
try:
    ElasticClient().es_req("GET", "/_cluster/health")
except Exception as exc:
    print(f"[reset] Elasticsearch inaccessible: {exc}", file=sys.stderr)
    sys.exit(1)
PY
then
  echo "[reset] Démarrez la stack avec ./run_demo.sh (ou au minimum Elasticsearch) avant de réessayer." >&2
  exit 1
fi

bash "$SOC_ROOT/scripts/agent.sh" stop
py "$SOC_ROOT/lab/scripts/99_reset_demo.py" "$@"

echo "[reset] Pour rejouer : ./run_demo.sh"
