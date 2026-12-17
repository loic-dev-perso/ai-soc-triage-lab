"""EDR stub for the 'isolate_host' action (v2).

In the lab: SIMULATION (log only). In production: replace with the real EDR
API call (e.g. CrowdStrike / SentinelOne / Defender for Endpoint) — never any
network call here without EDR_API_URL explicitly configured.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone


def isolate_host(host: str, dry_run: bool = True) -> dict:
    """Isolates a host from the network. dry_run=True -> simulation only."""
    result = {
        "host": host,
        "action": "isolate_host",
        "dry_run": dry_run or not os.environ.get("EDR_API_URL"),
        "at": datetime.now(timezone.utc).isoformat(),
    }
    edr_url = os.environ.get("EDR_API_URL")
    if result["dry_run"] or not edr_url:
        print(f"[EDR-STUB][SIMULATION] isolating host '{host}' (no network call; "
              f"set EDR_API_URL + EDR_API_TOKEN for a real call)")
        result["status"] = "simulated"
        return result
    # Real v2: POST to the EDR API here (e.g. /devices/{host}/isolate)
    import requests
    r = requests.post(f"{edr_url.rstrip('/')}/devices/{host}/isolate",
                      headers={"Authorization": f"Bearer {os.environ['EDR_API_TOKEN']}"}, timeout=10)
    result["status"] = r.status_code
    return result
