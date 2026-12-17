"""Stub EDR pour l'action 'Isoler l'hôte' (v2).

En lab: SIMULATION (log). En production: remplacer par l'appel API réel de l'EDR
(ex: CrowdStrike / SentinelOne / Defender for Endpoint) — jamais d'appel réseau ici
sans EDR_API_URL explicitement configuré.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone


def isolate_host(host: str, dry_run: bool = True) -> dict:
    """Isole un hôte du réseau. dry_run=True -> simulation uniquement."""
    result = {
        "host": host,
        "action": "isolate_host",
        "dry_run": dry_run or not os.environ.get("EDR_API_URL"),
        "at": datetime.now(timezone.utc).isoformat(),
    }
    edr_url = os.environ.get("EDR_API_URL")
    if result["dry_run"] or not edr_url:
        print(f"[EDR-STUB][SIMULATION] isolation de l'hôte '{host}' (aucun appel réseau; "
              f"configurez EDR_API_URL + EDR_API_TOKEN pour un vrai appel)")
        result["status"] = "simulated"
        return result
    # v2 réelle: POST vers l'API EDR ici (ex: /devices/{host}/isolate)
    import requests
    r = requests.post(f"{edr_url.rstrip('/')}/devices/{host}/isolate",
                      headers={"Authorization": f"Bearer {os.environ['EDR_API_TOKEN']}"}, timeout=10)
    result["status"] = r.status_code
    return result
