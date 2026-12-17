"""Configuration: resolution de la cle API et des chemins, sans jamais ecrire la cle sur disque."""
from __future__ import annotations

import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
TI_DIR = DATA_DIR / "threat_intel"
RESULTS_DIR = PROJECT_ROOT / "results"

DEFAULT_BASE_URL = "https://api.mistral.ai"
DEFAULT_MODEL = "mistral-small-latest"


def load_api_key() -> str | None:
    """Ordre de precedence: env MISTRAL_API_KEY > fichier pointé par MISTRAL_API_KEY_FILE > .env local du projet."""
    key = os.environ.get("MISTRAL_API_KEY", "").strip()
    if key:
        return key
    key_file = os.environ.get("MISTRAL_API_KEY_FILE", "").strip()
    if key_file and Path(key_file).is_file():
        return Path(key_file).read_text(encoding="utf-8").strip()
    env_local = PROJECT_ROOT / ".env"
    if env_local.is_file():
        for line in env_local.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("MISTRAL_API_KEY=") and len(line) > len("MISTRAL_API_KEY="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return None


def load_base_url() -> str:
    return os.environ.get("MISTRAL_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
