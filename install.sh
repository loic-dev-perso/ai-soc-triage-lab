#!/usr/bin/env bash
if [ -z "${BASH_VERSION:-}" ]; then echo "This script requires bash." >&2; exit 2; fi
# One-line bootstrap:
#   curl -fsSL <raw-url>/install.sh | SOC_TRIAGE_REPO=<repo-url> bash
# From a clone, ./install.sh installs the current directory directly.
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
SOC_TRIAGE_REPO is required when install.sh is downloaded outside the repository.
Example:
  curl -fsSL https://raw.githubusercontent.com/loic-dev-perso/ai-soc-triage-lab/main/install.sh \
    | SOC_TRIAGE_REPO=https://github.com/loic-dev-perso/ai-soc-triage-lab.git bash
EOF
  exit 2
fi

if [ -d "$INSTALL_DIR" ]; then
  if [ ! -f "$INSTALL_DIR/scripts/install.sh" ]; then
    echo "The directory $INSTALL_DIR exists but is not a valid clone." >&2
    exit 1
  fi
  if [ -d "$INSTALL_DIR/.git" ]; then
    current_url=$(git -C "$INSTALL_DIR" remote get-url origin 2>/dev/null || true)
    if [ -n "$current_url" ] && [ "$current_url" != "$REPO_URL" ]; then
      echo "The directory $INSTALL_DIR tracks a different URL: $current_url" >&2
      echo "Choose another SOC_TRIAGE_INSTALL_DIR or align SOC_TRIAGE_REPO." >&2
      exit 1
    fi
    echo "Current remote: ${current_url:-unknown} (no automatic pull)."
  fi
  echo "Reusing $INSTALL_DIR (no reset of your changes)."
else
  command -v git >/dev/null 2>&1 || { echo "git is required to clone the repository." >&2; exit 1; }
  echo "Cloning $REPO_URL into $INSTALL_DIR..."
  if [ -n "${SOC_TRIAGE_REF:-}" ]; then
    git clone --depth 1 --branch "$SOC_TRIAGE_REF" "$REPO_URL" "$INSTALL_DIR"
  else
    git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  fi
fi

for required in pyproject.toml lab/docker-compose.yml scripts/install.sh run_demo.sh; do
  if [ ! -f "$INSTALL_DIR/$required" ]; then
    echo "Incomplete clone: $required is missing." >&2
    exit 1
  fi
done

exec bash "$INSTALL_DIR/scripts/install.sh" "$@"
