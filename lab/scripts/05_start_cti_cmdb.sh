#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Démarre OpenCTI + worker + Redis + RabbitMQ + SeaweedFS (S3) et GLPI + MariaDB,
# puis initialise la base GLPI et son API REST. Idempotent.
set -euo pipefail
SOC_ROOT="$(cd "$(dirname "$0")/../.." && pwd -P)"
# shellcheck disable=SC1091
. "$SOC_ROOT/scripts/common.sh"
cd "$SOC_ROOT/lab"

python3 scripts/_env.py
load_env_file "$SOC_ROOT/lab/.env.lab"

OPENCTI_URL="http://127.0.0.1:${OPENCTI_PORT:-8080}"
GLPI_URL="http://127.0.0.1:${GLPI_PORT:-8081}"
CURL_AUTH=$(mktemp)
chmod 600 "$CURL_AUTH"
trap 'rm -f "$CURL_AUTH"' EXIT

# Le mot de passe est lu dans l'environnement DU conteneur MariaDB, jamais dans
# la ligne de commande du poste hôte.
mariadb_glpi() {
  compose exec -T mariadb sh -c 'MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb -u glpi "$@"' sh "$@"
}

fail_with_logs() {
  local service="$1"
  echo "[05] Échec: $service n'est pas prêt. Logs:" >&2
  compose logs --tail=60 "$service" >&2 || true
  exit 1
}

echo "[05] Démarrage de Redis, SeaweedFS, RabbitMQ et MariaDB (projet ${COMPOSE_PROJECT_NAME})..."
compose up -d redis seaweedfs rabbitmq mariadb

echo "[05] Attente de SeaweedFS..."
ready=0
for _ in $(seq 1 40); do
  seaweed_status=$(compose exec -T seaweedfs curl -fsS --max-time 3 \
    http://127.0.0.1:9333/cluster/status 2>/dev/null || true)
  if grep -q '"IsLeader":true' <<<"$seaweed_status"; then
    ready=1
    break
  fi
  sleep 3
done
[ "$ready" -eq 1 ] || fail_with_logs seaweedfs

echo "[05] Configuration de l'identité S3 OpenCTI..."
printf 's3.configure -user opencti -access_key %s -secret_key %s -actions Read,Write,List,Tagging,Admin -apply\n' \
  "${MINIO_ROOT_USER}" "${MINIO_ROOT_PASSWORD}" \
  | compose exec -T seaweedfs weed shell -master=127.0.0.1:9333 >/dev/null

check_port_available "${OPENCTI_PORT:-8080}" OPENCTI
echo "[05] Démarrage d'OpenCTI et du worker..."
compose up -d opencti opencti-worker

echo "[05] Attente d'OpenCTI..."
printf 'header = "Authorization: Bearer %s"\n' "${OPENCTI_ADMIN_TOKEN}" >"$CURL_AUTH"
ready=0
for _ in $(seq 1 80); do
  # Capturer avant grep : avec pipefail, grep -q peut fermer le pipe prématurément
  # et faire échouer curl (EPIPE) même lorsque la réponse est valide.
  graphql_response=$(curl -fsS --config "$CURL_AUTH" -X POST "$OPENCTI_URL/graphql" \
    -H 'Content-Type: application/json' \
    -d '{"query":"{ about { version } }"}' 2>/dev/null || true)
  if grep -q '"version"' <<<"$graphql_response"; then
    ready=1
    break
  fi
  sleep 5
done
[ "$ready" -eq 1 ] || fail_with_logs opencti

echo "[05] Vérification du worker OpenCTI..."
ready=0
for _ in $(seq 1 30); do
  worker_running=$(compose ps --status running --services opencti-worker 2>/dev/null || true)
  worker_logs=$(compose logs --no-log-prefix --since=5m --tail=200 opencti-worker 2>/dev/null || true)
  if [ "$worker_running" = "opencti-worker" ] \
    && grep -Eq 'Thread for queue started|Health check \(platform version\)|Getting connectors' <<<"$worker_logs"; then
    ready=1
    break
  fi
  sleep 3
done
[ "$ready" -eq 1 ] || fail_with_logs opencti-worker

check_port_available "${GLPI_PORT:-8081}" GLPI
echo "[05] Démarrage de GLPI..."
compose up -d glpi

echo "[05] Attente de GLPI et MariaDB..."
ready=0
for _ in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$GLPI_URL/" 2>/dev/null || true)
  if [[ "$code" =~ ^(200|302)$ ]] \
    && mariadb_glpi -e 'SELECT 1' glpi >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 5
done
[ "$ready" -eq 1 ] || fail_with_logs glpi

if ! mariadb_glpi -e 'SELECT 1 FROM glpi_users LIMIT 1' glpi >/dev/null 2>&1; then
  echo "[05] Installation du schéma GLPI..."
  compose exec -T glpi sh -c 'php bin/console database:install -H mariadb -d glpi -u glpi -p"$GLPI_DB_PASSWORD" -n -f --no-telemetry -L fr_FR >/dev/null'
fi

echo "[05] Activation de l'API GLPI et du client local..."
mariadb_glpi glpi <<'SQL'
UPDATE glpi_configs SET value='1'
 WHERE name IN ('enable_api', 'enable_api_login_credentials', 'enable_api_login_external_token');
INSERT INTO glpi_apiclients
  (entities_id, is_recursive, name, is_active, ipv4_range_start, ipv4_range_end,
   app_token, date_creation, date_mod)
SELECT 0, 1, 'soc-triage-lab', 1, INET_ATON('0.0.0.0'), INET_ATON('255.255.255.255'),
       NULL, NOW(), NOW()
 WHERE NOT EXISTS (SELECT 1 FROM glpi_apiclients WHERE name='soc-triage-lab');
SQL

cat <<EOF

[05] CTI + CMDB prêts (projet ${COMPOSE_PROJECT_NAME}) :
  OpenCTI : $OPENCTI_URL  (admin@lab.local ; identifiants dans lab/.env.lab)
  GLPI    : $GLPI_URL     (installation et API initialisées)
  S3/RabbitMQ/Redis/MariaDB : internes au réseau Docker, non exposés.
  Étape suivante : uv run python lab/scripts/06_seed_cti_cmdb.py
EOF
