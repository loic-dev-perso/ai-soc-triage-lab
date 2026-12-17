#!/usr/bin/env python3
"""Génère/complète lab/.env.lab sans jamais afficher ni écraser les secrets existants."""
from __future__ import annotations

import os
import secrets
import uuid
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent
ENV_FILE = LAB / ".env.lab"


def generated_values() -> dict[str, str]:
    return {
        "STACK_VERSION": "8.18.4",
        "ES_PORT": "9200",
        "KIBANA_PORT": "5601",
        "OPENCTI_PORT": "8080",
        "GLPI_PORT": "8081",
        "ELASTIC_PASSWORD": secrets.token_urlsafe(24),
        "KIBANA_USER": "kibana_lab",
        "KIBANA_PASSWORD": secrets.token_urlsafe(24),
        "KIBANA_ENCRYPTION_KEY": secrets.token_hex(32),
        "OPENCTI_ADMIN_EMAIL": "admin@lab.local",
        "OPENCTI_ADMIN_TOKEN": str(uuid.uuid4()),
        "OPENCTI_ADMIN_PASSWORD": secrets.token_urlsafe(18),
        "MINIO_ROOT_USER": "opencti",
        "MINIO_ROOT_PASSWORD": secrets.token_urlsafe(18),
        "RABBITMQ_USER": "opencti",
        "RABBITMQ_PASSWORD": secrets.token_urlsafe(18),
        "MARIADB_ROOT_PASSWORD": secrets.token_urlsafe(18),
        "MARIADB_PASSWORD": secrets.token_urlsafe(18),
        "GLPI_USER": "glpi",
        "GLPI_ADMIN_PASSWORD": secrets.token_urlsafe(18),
        "SLACK_ENV_FILE": "",
    }


def main() -> None:
    lines = ENV_FILE.read_text(encoding="utf-8").splitlines() if ENV_FILE.exists() else []
    existing = {
        line.split("=", 1)[0].strip(): line.split("=", 1)[1].strip()
        for line in lines
        if "=" in line and not line.lstrip().startswith("#")
    }
    values = generated_values()
    ordered_keys = list(values)
    output = [
        "# Généré automatiquement par lab/scripts/_env.py — ne pas committer.",
        *[f"{key}={existing.get(key) or values[key]}" for key in ordered_keys],
    ]
    # Conserve les éventuelles clés additionnelles déjà présentes.
    output.extend(
        f"{key}={value}" for key, value in existing.items() if key not in values
    )
    if ENV_FILE.exists():
        ENV_FILE.chmod(0o600)
    descriptor = os.open(ENV_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("\n".join(output) + "\n")
    ENV_FILE.chmod(0o600)
    print(f"[env] {ENV_FILE} prêt (secrets conservés, permissions 600)")


if __name__ == "__main__":
    main()
