#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Installateur local appelé par install.sh (bootstrap) ou directement depuis un clone.
set -euo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/common.sh"

DRY_RUN=0
MOCK=0
CONFIGURE_ONLY=0
ASSUME_YES="${ASSUME_YES:-0}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --mock) MOCK=1 ;;
    --configure-only) CONFIGURE_ONLY=1 ;;
    --yes) ASSUME_YES=1 ;;
    -h|--help)
      echo "Usage : bash scripts/install.sh [--dry-run] [--mock] [--configure-only] [--yes]"
      exit 0
      ;;
    *) echo "Option inconnue : $1" >&2; exit 2 ;;
  esac
  shift
done

if [ "$DRY_RUN" -eq 1 ]; then
  cat <<'EOF'
Dry-run : aucune modification ni aucun conteneur ne sera lancé.
Étapes réelles :
  1. vérifier Docker, Docker Compose, Python 3 et uv ;
  2. demander la clé Mistral et les quatre identifiants Slack sur /dev/tty ;
  3. écrire .env et lab/.env.slack en permissions 600 ;
  4. uv sync --group lab --group dev ;
  5. générer lab/.env.lab au premier démarrage, puis démarrer Elastic/OpenCTI/GLPI ;
  6. créer règles et seeds, lancer Slack + l'agent, injecter les scénarios et afficher les URLs.
Variables non interactives possibles : MISTRAL_API_KEY, MISTRAL_MODEL,
SLACK_BOT_TOKEN, SLACK_APP_TOKEN, SLACK_SIGNING_SECRET, SLACK_CHANNEL_ID,
SLACK_DRY_RUN, SOC_TRIAGE_MOCK, SKIP_API_CHECK=1, SKIP_SLACK_CHECK=1.
EOF
  exit 0
fi

fail() { echo "[install] ERREUR: $*" >&2; exit 1; }
log() { echo "[install] $*"; }

have_tty() {
  [ -r /dev/tty ] && [ -w /dev/tty ] && { : </dev/tty; } 2>/dev/null
}

prompt_value() {
  local var="$1" prompt="$2" default="${3:-}" input
  [ -z "${!var:-}" ] || return 0
  have_tty || return 1
  if [ -n "$default" ]; then
    printf '%s [%s] : ' "$prompt" "$default" >/dev/tty
  else
    printf '%s : ' "$prompt" >/dev/tty
  fi
  IFS= read -r input </dev/tty || return 1
  printf -v "$var" '%s' "${input:-$default}"
}

prompt_secret() {
  local var="$1" prompt="$2" input
  [ -z "${!var:-}" ] || return 0
  have_tty || return 1
  printf '%s (saisie masquée) : ' "$prompt" >/dev/tty
  IFS= read -r -s input </dev/tty || return 1
  printf '\n' >/dev/tty
  printf -v "$var" '%s' "$input"
}

confirm() {
  local prompt="$1" default="${2:-n}" input
  [ "$ASSUME_YES" = "1" ] && return 0
  have_tty || return 1
  while true; do
    printf '%s [%s/%s] : ' "$prompt" "$([ "$default" = o ] && echo O || echo o)" "$([ "$default" = o ] && echo n || echo N)" >/dev/tty
    IFS= read -r input </dev/tty || return 1
    input=${input:-$default}
    case "$input" in
      o|O|oui|OUI|y|Y|yes|YES) return 0 ;;
      n|N|non|NON|no|NO) return 1 ;;
    esac
  done
}

set_env_key() {
  local file="$1" key="$2" value="$3"
  python3 -c '
import os
from pathlib import Path
import sys
path = Path(sys.argv[1])
key, value = sys.argv[2], sys.stdin.read().rstrip("\n")
lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
for index, line in enumerate(lines):
    if line.startswith(key + "="):
        lines[index] = f"{key}={value}"
        break
else:
    lines.append(f"{key}={value}")
if path.exists():
    path.chmod(0o600)
descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
    handle.write("\n".join(lines) + "\n")
path.chmod(0o600)
' "$file" "$key" <<<"$value"
}

log "Vérification des prérequis..."
for command_name in docker curl python3; do
  command -v "$command_name" >/dev/null 2>&1 || fail "$command_name est requis."
done
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 est requis."
docker info >/dev/null 2>&1 || fail "Le daemon Docker n'est pas accessible. Démarrez Docker Desktop."

case "$(uname -s)" in
  Darwin)
    memory_bytes=$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)
    if [ "$memory_bytes" -lt 6442450944 ]; then
      fail "Docker dispose de moins de 6 Gio de RAM. Allouez au moins 8 Gio dans Docker Desktop."
    elif [ "$memory_bytes" -lt 8589934592 ]; then
      log "Attention : moins de 8 Gio de RAM pour Docker ; la stack complète peut être lente."
    fi
    ;;
  Linux)
    # Sous Linux, MemTotal est la RAM hôte, pas une limite Docker Desktop.
    log "Linux détecté : vérifiez manuellement que 8 Gio de RAM sont disponibles pour les conteneurs."
    ;;
  *)
    log "OS non identifié : vérifiez manuellement les ressources Docker (8 Gio recommandés)."
    ;;
esac

if ! command -v uv >/dev/null 2>&1; then
  if confirm "uv est absent. L'installer avec le script officiel Astral ?" o; then
    log "Installation de uv..."
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  else
    fail "uv est requis (https://docs.astral.sh/uv/)."
  fi
fi
command -v uv >/dev/null 2>&1 || fail "uv reste introuvable après installation."

load_root_env
load_env_file "$SOC_ROOT/lab/.env.slack"

if [ "$MOCK" -eq 1 ] || { [ "${SOC_TRIAGE_MOCK:-0}" = "1" ] && [ -z "${MISTRAL_API_KEY:-}" ]; }; then
  SOC_TRIAGE_MOCK=1
  log "Mode mock actif : aucun appel à l'API Mistral."
else
  SOC_TRIAGE_MOCK=0
  if ! prompt_secret MISTRAL_API_KEY "Clé API Mistral (vide pour choisir le mode mock)"; then
    if [ -z "${MISTRAL_API_KEY:-}" ] && confirm "Aucune clé fournie. Continuer en mode mock ?" o; then
      SOC_TRIAGE_MOCK=1
    elif [ -z "${MISTRAL_API_KEY:-}" ]; then
      fail "MISTRAL_API_KEY requis, ou relancez avec --mock."
    fi
  fi
  if [ -z "${MISTRAL_API_KEY:-}" ] && [ "$SOC_TRIAGE_MOCK" != "1" ]; then
    if confirm "Clé vide. Continuer en mode mock ?" o; then
      SOC_TRIAGE_MOCK=1
    else
      fail "Clé Mistral vide."
    fi
  fi
fi

MISTRAL_MODEL="${MISTRAL_MODEL:-mistral-small-latest}"
if [ "$SOC_TRIAGE_MOCK" != "1" ] && [ "${SKIP_API_CHECK:-0}" != "1" ]; then
  log "Validation de la clé Mistral (aucun affichage du secret)..."
  printf 'header = "Authorization: Bearer %s"\n' "${MISTRAL_API_KEY}" \
    | curl -fsS -o /dev/null --config - https://api.mistral.ai/v1/models \
    || fail "Clé Mistral refusée ou API inaccessible."
fi

SLACK_DRY_RUN="${SLACK_DRY_RUN:-0}"
slack_complete=1
for name in SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_SIGNING_SECRET SLACK_CHANNEL_ID; do
  [ -n "${!name:-}" ] || slack_complete=0
done

if [ "$SLACK_DRY_RUN" = "1" ]; then
  log "Slack en dry-run (SLACK_DRY_RUN=1)."
elif [ "$slack_complete" -eq 1 ]; then
  log "Configuration Slack déjà présente."
elif confirm "Configurer Slack maintenant ? (4 identifiants requis)" o; then
  prompt_secret SLACK_BOT_TOKEN "Slack Bot User OAuth Token (xoxb-...)" || true
  prompt_secret SLACK_APP_TOKEN "Slack App-Level Token Socket Mode (xapp-...)" || true
  prompt_secret SLACK_SIGNING_SECRET "Slack Signing Secret" || true
  prompt_value SLACK_CHANNEL_ID "ID du canal Slack (C...)" || true
  slack_complete=1
  for name in SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_SIGNING_SECRET SLACK_CHANNEL_ID; do
    [ -n "${!name:-}" ] || slack_complete=0
  done
  if [ "$slack_complete" -ne 1 ]; then
    fail "Configuration Slack incomplète. Relancez avec les quatre valeurs ou SLACK_DRY_RUN=1."
  fi
else
  SLACK_DRY_RUN=1
  log "Slack ignoré : les blocs seront affichés en dry-run."
fi

if [ "$SLACK_DRY_RUN" != "1" ] && [ "$slack_complete" -eq 1 ]; then
  if [ "${SKIP_SLACK_CHECK:-0}" = "1" ]; then
    log "Contrôle Slack auth.test ignoré (SKIP_SLACK_CHECK=1)."
  else
    log "Test Slack auth.test..."
    slack_response=$(printf 'header = "Authorization: Bearer %s"\n' "${SLACK_BOT_TOKEN}" \
      | curl -fsS --config - https://slack.com/api/auth.test) \
      || fail "Appel Slack auth.test impossible."
    python3 -c 'import json,sys; data=json.load(sys.stdin); sys.exit(0 if data.get("ok") else 1)' \
      <<<"$slack_response" || fail "Token Slack refusé par auth.test."
  fi
fi

set_env_key "$SOC_ROOT/.env" MISTRAL_API_KEY "${MISTRAL_API_KEY:-}"
set_env_key "$SOC_ROOT/.env" MISTRAL_MODEL "$MISTRAL_MODEL"
set_env_key "$SOC_ROOT/.env" SLACK_DRY_RUN "$SLACK_DRY_RUN"
set_env_key "$SOC_ROOT/.env" SOC_TRIAGE_MOCK "$SOC_TRIAGE_MOCK"
if [ "$SLACK_DRY_RUN" != "1" ] && [ "$slack_complete" -eq 1 ]; then
  for name in SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_SIGNING_SECRET SLACK_CHANNEL_ID; do
    set_env_key "$SOC_ROOT/lab/.env.slack" "$name" "${!name}"
  done
fi
log "Fichiers .env écrits en permissions 600."

log "Installation des dépendances Python..."
(cd "$SOC_ROOT" && uv sync --group lab --group dev)

if [ "$CONFIGURE_ONLY" -eq 1 ]; then
  log "Configuration terminée. Aucun conteneur n'a été démarré."
  log "Pour lancer la démo : bash "$SOC_ROOT/run_demo.sh""
  exit 0
fi

log "Démarrage de la stack et de la démo (plusieurs minutes au premier lancement)..."
bash "$SOC_ROOT/run_demo.sh"

cat <<EOF

[install] Terminé.
  Status  : bash "$SOC_ROOT/scripts/status.sh"
  Arrêt   : bash "$SOC_ROOT/scripts/stop.sh"
  Rejouer : bash "$SOC_ROOT/scripts/reset.sh" && bash "$SOC_ROOT/run_demo.sh"
  Logs    : $SOC_ROOT/lab/state/triage.log et slack.log
EOF
