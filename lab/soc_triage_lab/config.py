"""Lab configuration: Elastic, Kibana, OpenCTI, GLPI and Slack.

Secrets are read from the environment or from the gitignored files
`lab/.env.lab` and `lab/.env.slack`. They are never written to the repository.
"""
from __future__ import annotations

import os
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = LAB_DIR.parent
STATE_DIR = LAB_DIR / "state"
STATE_FILE = STATE_DIR / "state.json"


def _load_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                out[key.strip()] = value.strip().strip('"').strip("'")
    return out


_ENV_LAB = _load_env_file(LAB_DIR / ".env.lab")


def _get(name: str, default: str = "") -> str:
    return os.environ.get(name) or _ENV_LAB.get(name, default)


def _bool(value: str) -> bool:
    # Accepts the French "oui" as well: existing lab/.env.lab files may use it.
    return value.strip().lower() in {"1", "true", "yes", "oui"}


# ---------------------------------------------------------------- Elastic / Kibana
STACK_VERSION = _get("STACK_VERSION", "8.18.4")
ES_URL = os.environ.get("ES_URL", f"http://127.0.0.1:{_get('ES_PORT', '9200')}")
ES_USER = os.environ.get("ES_USER", "elastic")
ES_PASSWORD = os.environ.get("ES_PASSWORD") or _get("ELASTIC_PASSWORD", "")
KIBANA_URL = os.environ.get("KIBANA_URL", f"http://127.0.0.1:{_get('KIBANA_PORT', '5601')}")
KIBANA_USER = os.environ.get("KIBANA_USER") or _get("KIBANA_USER", "kibana_lab")
KIBANA_PASSWORD = os.environ.get("KIBANA_PASSWORD") or _get("KIBANA_PASSWORD", "")

ALERTS_INDEX_PATTERN = ".alerts-security.alerts-default,.internal.alerts-security.alerts-*,.siem-signals-default"
ALERTS_INDEX_ALIAS = ".alerts-security.alerts-default"
LOGS_INDEX_PATTERN = "logs-lab-*"
DECISIONS_INDEX = "soc-triage-decisions"
RULE_TAG = "lab"

# ---------------------------------------------------------------- CTI / CMDB
OPENCTI_URL = os.environ.get("OPENCTI_URL", f"http://127.0.0.1:{_get('OPENCTI_PORT', '8080')}")
OPENCTI_ADMIN_TOKEN = os.environ.get("OPENCTI_ADMIN_TOKEN") or _get("OPENCTI_ADMIN_TOKEN", "")
GLPI_URL = os.environ.get("GLPI_URL", f"http://127.0.0.1:{_get('GLPI_PORT', '8081')}")
GLPI_USER = os.environ.get("GLPI_USER") or _get("GLPI_USER", "glpi")
GLPI_PASSWORD = os.environ.get("GLPI_PASSWORD") or _get("GLPI_ADMIN_PASSWORD", "")


def export_cti_env() -> None:
    """Exports the CTI/CMDB configuration for `soc_triage.cti.ExternalSources`."""
    os.environ.setdefault("OPENCTI_URL", OPENCTI_URL)
    os.environ.setdefault("OPENCTI_ADMIN_TOKEN", OPENCTI_ADMIN_TOKEN)
    os.environ.setdefault("GLPI_URL", GLPI_URL)
    os.environ.setdefault("GLPI_USER", GLPI_USER)
    os.environ.setdefault("GLPI_PASSWORD", GLPI_PASSWORD)


# ---------------------------------------------------------------- Slack
SLACK_ENV_FILE = _get("SLACK_ENV_FILE", "")
_slack_file = Path(SLACK_ENV_FILE).expanduser() if SLACK_ENV_FILE else LAB_DIR / ".env.slack"
_SLACK = _load_env_file(_slack_file)


def slack_setting(name: str) -> str:
    return os.environ.get(name) or _SLACK.get(name, "")


SLACK_BOT_TOKEN = slack_setting("SLACK_BOT_TOKEN")
SLACK_APP_TOKEN = slack_setting("SLACK_APP_TOKEN")
SLACK_SIGNING_SECRET = slack_setting("SLACK_SIGNING_SECRET")
SLACK_CHANNEL_ID = slack_setting("SLACK_CHANNEL_ID")


def slack_configured() -> bool:
    return all([SLACK_BOT_TOKEN, SLACK_APP_TOKEN, SLACK_SIGNING_SECRET, SLACK_CHANNEL_ID])


SLACK_DRY_RUN = _bool(os.environ.get("SLACK_DRY_RUN", "")) or not slack_configured()
