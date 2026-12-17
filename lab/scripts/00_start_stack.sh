#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Démarre Elasticsearch + Kibana et crée l'utilisateur Kibana dédié.
set -euo pipefail
SOC_ROOT="$(cd "$(dirname "$0")/../.." && pwd -P)"
# shellcheck disable=SC1091
. "$SOC_ROOT/scripts/common.sh"
cd "$SOC_ROOT/lab"

python3 scripts/_env.py
load_env_file "$SOC_ROOT/lab/.env.lab"

ES_URL="http://127.0.0.1:${ES_PORT:-9200}"
KIBANA_URL="http://127.0.0.1:${KIBANA_PORT:-5601}"
CURL_AUTH=$(mktemp)
CURL_BODY=$(mktemp)
chmod 600 "$CURL_AUTH" "$CURL_BODY"
trap 'rm -f "$CURL_AUTH" "$CURL_BODY"' EXIT

write_basic_auth() {
  printf 'user = "%s:%s"\n' "$1" "$2" >"$CURL_AUTH"
}

check_port_available "${ES_PORT:-9200}" ES

echo "[00] Démarrage d'Elasticsearch ${STACK_VERSION} (projet ${COMPOSE_PROJECT_NAME})..."
compose up -d elasticsearch

echo "[00] Attente d'Elasticsearch..."
ready=0
for _ in $(seq 1 60); do
  write_basic_auth elastic "$ELASTIC_PASSWORD"
  health=$(curl -fsS --config "$CURL_AUTH" "$ES_URL/_cluster/health" 2>/dev/null || true)
  if grep -qE '"status":"(green|yellow)"' <<<"$health"; then
    ready=1
    break
  fi
  sleep 5
done
if [ "$ready" -ne 1 ]; then
  echo "[00] Elasticsearch n'est pas prêt. Logs:" >&2
  compose logs --tail=50 elasticsearch >&2
  exit 1
fi

echo "[00] Création du rôle et de l'utilisateur Kibana..."
write_basic_auth elastic "$ELASTIC_PASSWORD"
curl -fsS --config "$CURL_AUTH" -H 'Content-Type: application/json' \
  -X PUT "$ES_URL/_security/role/lab_kibana" \
  --data-binary '{"cluster":["all"],"indices":[{"names":["*",".*"],"privileges":["all"],"allow_restricted_indices":true}],"applications":[{"application":"kibana-.kibana*","privileges":["all"],"resources":["*"]}]}' \
  >/dev/null
printf '{"password":"%s","roles":["lab_kibana"],"enabled":true}' "$KIBANA_PASSWORD" >"$CURL_BODY"
curl -fsS --config "$CURL_AUTH" -H 'Content-Type: application/json' \
  -X PUT "$ES_URL/_security/user/${KIBANA_USER}" \
  --data-binary @"$CURL_BODY" >/dev/null

check_port_available "${KIBANA_PORT:-5601}" KIBANA
echo "[00] Démarrage de Kibana..."
compose up -d kibana

echo "[00] Attente de Kibana (jusqu'à 10 minutes au premier démarrage)..."
ready=0
last_http_code="000"
last_state=""
for _ in $(seq 1 120); do
  write_basic_auth "$KIBANA_USER" "$KIBANA_PASSWORD"
  # Capturer le code HTTP et le corps séparément : une erreur 401/503 doit rester
  # diagnostiquable et ne doit pas être masquée par un pipe curl | python.
  last_http_code=$(curl -sS --config "$CURL_AUTH" -o "$CURL_BODY" -w '%{http_code}' \
    "$KIBANA_URL/api/status" 2>/dev/null || true)
  last_state=$(python3 -c 'import json,sys; overall=json.load(open(sys.argv[1], encoding="utf-8")).get("status", {}).get("overall", {}); print(overall.get("level", overall.get("state", "")))' \
    "$CURL_BODY" 2>/dev/null || true)
  if [ "$last_http_code" = "200" ] && [ "$last_state" = "available" ]; then
    ready=1
    break
  fi
  sleep 5
done
if [ "$ready" -ne 1 ]; then
  echo "[00] Kibana n'est pas prêt après 10 minutes (dernier HTTP ${last_http_code:-000}, état '${last_state:-illisible}'). Logs:" >&2
  compose logs --tail=50 kibana >&2
  exit 1
fi

cat <<EOF

[00] Stack Elastic prête (projet ${COMPOSE_PROJECT_NAME}) :
  Elasticsearch : $ES_URL
  Kibana        : $KIBANA_URL/app/security/detections
  Identifiants  : dans lab/.env.lab (permissions 600)
EOF
