#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "Ce script nécessite bash." >&2; exit 2; fi
# Bootstrap une ligne :
#   curl -fsSL <url-brute>/install.sh | SOC_TRIAGE_REPO=<url-du-depot> bash
# Depuis un clone, ./install.sh installe directement le dossier courant.
set -euo pipefail

SCRIPT_PATH="${BASH_SOURCE[0]:-}"
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
  CANDIDATE_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
  if [ -f "$CANDIDATE_DIR/pyproject.toml" ] \
    && [ -f "$CANDIDATE_DIR/lab/docker-compose.yml" ] \
    && [ -f "$CANDIDATE_DIR/scripts/install.sh" ]; then
    exec bash "$CANDIDATE_DIR/scripts/install.sh" "$@"
  fi
fi

REPO_URL="${SOC_TRIAGE_REPO:-}"
INSTALL_DIR="${SOC_TRIAGE_INSTALL_DIR:-$HOME/soc-triage-lab}"

if [ -z "$REPO_URL" ]; then
  cat >&2 <<'EOF'
SOC_TRIAGE_REPO est requis lorsque install.sh est téléchargé hors du dépôt.
Exemple :
  curl -fsSL https://raw.githubusercontent.com/loic-dev-perso/ai-soc-triage-lab/main/install.sh \
    | SOC_TRIAGE_REPO=https://github.com/loic-dev-perso/ai-soc-triage-lab.git bash
EOF
  exit 2
fi

if [ -d "$INSTALL_DIR" ]; then
  if [ ! -f "$INSTALL_DIR/scripts/install.sh" ]; then
    echo "Le dossier $INSTALL_DIR existe mais n'est pas un clone valide." >&2
    exit 1
  fi
  if [ -d "$INSTALL_DIR/.git" ]; then
    current_url=$(git -C "$INSTALL_DIR" remote get-url origin 2>/dev/null || true)
    if [ -n "$current_url" ] && [ "$current_url" != "$REPO_URL" ]; then
      echo "Le dossier $INSTALL_DIR suit une autre URL : $current_url" >&2
      echo "Choisissez un autre SOC_TRIAGE_INSTALL_DIR ou alignez SOC_TRIAGE_REPO." >&2
      exit 1
    fi
    echo "Remote actuel : ${current_url:-inconnu} (aucun pull automatique)."
  fi
  echo "Réutilisation de $INSTALL_DIR (aucun reset de vos modifications)."
else
  command -v git >/dev/null 2>&1 || { echo "git est requis pour cloner le dépôt." >&2; exit 1; }
  echo "Clonage de $REPO_URL dans $INSTALL_DIR..."
  if [ -n "${SOC_TRIAGE_REF:-}" ]; then
    git clone --depth 1 --branch "$SOC_TRIAGE_REF" "$REPO_URL" "$INSTALL_DIR"
  else
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  fi
fi

for required in pyproject.toml lab/docker-compose.yml scripts/install.sh run_demo.sh; do
  if [ ! -f "$INSTALL_DIR/$required" ]; then
    echo "Clone incomplet : $required est absent." >&2
    exit 1
  fi
done

exec bash "$INSTALL_DIR/scripts/install.sh" "$@"
