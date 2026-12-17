#!/usr/bin/env python3
"""Seed de la CTI (OpenCTI) et de la CMDB (GLPI) du lab.

- GLPI  : états de criticité (P1/P2/P3), lieux, utilisateurs propriétaires, actifs
          (Computers) avec IP + EXPOSE_INTERNET en commentaire. Idempotent.
- OpenCTI : crée les indicateurs et observables d'IOC fictifs (IP, domaines, hash)
          via l'API GraphQL, depuis data/threat_intel/iocs.json. Idempotent.

Usage depuis la racine du dépôt :
  uv run python lab/scripts/06_seed_cti_cmdb.py
Prérequis : lab/scripts/05_start_cti_cmdb.sh (OpenCTI + GLPI démarrés).
"""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

import requests

LAB = Path(__file__).resolve().parent.parent
ROOT = LAB.parent
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(ROOT))

from soc_triage_lab import config

OPENCTI_URL = config.OPENCTI_URL
OPENCTI_TOKEN = config.OPENCTI_ADMIN_TOKEN
GLPI_URL = config.GLPI_URL
GLPI_USER = config.GLPI_USER
GLPI_PASSWORD = config.GLPI_PASSWORD

# ---------------------------------------------------------------- CMDB (GLPI)
ASSETS = [
    # name, ip, criticité (state), lieu, propriétaire, exposé Internet, commentaire
    ("SRV-DC-01",     "10.10.0.10",  "P1 - Critique", "DC-Paris",   "it.admin",    "non", "Contrôleur de domaine AD. Backups chiffrés sur SRV-BACKUP-01."),
    ("SRV-DB-01",     "10.10.0.20",  "P1 - Critique", "DC-Paris",   "it.admin",    "non", "Base de données RH et paie."),
    ("SRV-APP-02",    "10.10.1.22",  "P2 - Elevé",    "DC-Paris",   "app.team",    "non", "Application métier interne (intranet RH)."),
    ("SRV-BACKUP-01", "10.10.2.5",   "P2 - Elevé",    "DC-Paris",   "it.admin",    "non", "Serveur de sauvegarde (cible privilégiée des ransomwares)."),
    ("BASTION-EXT",   "203.0.113.10", "P1 - Critique", "DMZ-Internet", "soc.analyst", "oui", "Bastion d'administration exposé sur Internet (SSH/HTTPS)."),
    ("VPN-GW-01",     "203.0.113.20", "P1 - Critique", "DMZ-Internet", "it.admin",   "oui", "Passerelle VPN d'accès distant."),
    ("WS-DEV-07",     "10.20.0.107", "P3 - Standard", "Bur-Paris",  "dev.jane",    "non", "Poste développeur."),
    ("WS-RH-021",     "10.20.0.121", "P3 - Standard", "Bur-Paris",  "rh.manager",  "non", "Poste RH (données sensibles paie)."),
    ("WS-PORT-014",   "10.20.0.114", "P3 - Standard", "Bur-Paris",  "recrut.team", "non", "Poste recrutement."),
    ("WS-LOG-003",    "10.20.0.103", "P3 - Standard", "Bur-Paris",  "soc.analyst", "non", "Poste analyste SOC."),
]
OWNERS = ["it.admin", "app.team", "soc.analyst", "dev.jane", "rh.manager", "recrut.team"]
CRITICITES = ["P1 - Critique", "P2 - Elevé", "P3 - Standard"]
LIEUX = ["DC-Paris", "DMZ-Internet", "Bur-Paris"]


class Glpi:
    def __init__(self):
        # Essaie le mot de passe de .env.lab, sinon le défaut d'install glpi/glpi,
        # puis bascule le mot de passe admin sur celui de .env.lab.
        last = None
        for pwd in dict.fromkeys([GLPI_PASSWORD, "glpi"]):
            try:
                r = requests.post(f"{GLPI_URL}/apirest.php/initSession", auth=(GLPI_USER, pwd), timeout=15)
                r.raise_for_status()
                self.token = r.json()["session_token"]
                self.h = {"Session-Token": self.token, "Content-Type": "application/json"}
                if pwd != GLPI_PASSWORD:
                    uid = requests.get(
                        f"{GLPI_URL}/apirest.php/User",
                        headers=self.h,
                        params={"criteria[0][field]": "1", "criteria[0][searchtype]": "equals",
                                "criteria[0][value]": GLPI_USER},
                        timeout=15,
                    ).json()[0]["id"]
                    response = requests.put(
                        f"{GLPI_URL}/apirest.php/User/{uid}", headers=self.h,
                        json={"input": {
                            "password": GLPI_PASSWORD,
                            "password2": GLPI_PASSWORD,
                            # GLPI 12 l'exige pour un changement sur son propre compte.
                            "current_password": pwd,
                        }},
                        timeout=15,
                    )
                    if not response.ok:
                        raise RuntimeError(
                            f"GLPI PUT User/{uid} -> {response.status_code}: {response.text[:500]}"
                        )
                return
            except Exception as e:
                last = e
        raise last

    def list_all(self, itemtype: str) -> dict[str, int]:
        r = requests.get(f"{GLPI_URL}/apirest.php/{itemtype}?range=0-1000", headers=self.h, timeout=15)
        r.raise_for_status()
        return {row["name"]: row["id"] for row in r.json() if isinstance(row, dict) and "name" in row}

    def ensure(self, itemtype: str, name: str, extra: dict) -> int:
        existing = self.list_all(itemtype)
        if name in existing:
            return existing[name]
        body = {"input": {"name": name, "entities_id": 0, **extra}}
        r = requests.post(f"{GLPI_URL}/apirest.php/{itemtype}", headers=self.h, json=body, timeout=15)
        r.raise_for_status()
        return int(r.json()["id"])

    def seed_cmdb(self):
        states = {c: self.ensure("State", c, {"comment": f"Criticité {c.split(' ')[0]}"}) for c in CRITICITES}
        locations = {l: self.ensure("Location", l, {}) for l in LIEUX}
        users = {u: self.ensure("User", u, {"password": "Lab!" + uuid.uuid4().hex[:8], "profiles_id": 4}) for u in OWNERS}
        for name, ip, crit, lieu, owner, expose, comment in ASSETS:
            existing = self.list_all("Computer")
            if name in existing:
                print(f"  [glpi] Computer {name} existe déjà (id={existing[name]})")
                continue
            body = {"input": {
                "name": name, "entities_id": 0,
                "states_id": states[crit], "locations_id": locations[lieu], "users_id": users[owner],
                "serial": f"LAB-{name}", "comment": f"IP={ip}; EXPOSE_INTERNET={expose}; {comment}",
            }}
            r = requests.post(f"{GLPI_URL}/apirest.php/Computer", headers=self.h, json=body, timeout=15)
            r.raise_for_status()
            print(f"  [glpi] Computer {name} créé (id={r.json()['id']}, criticité={crit}, exposé={expose})")
        print(f"  [glpi] CMDB seedée: {len(ASSETS)} actifs, {len(CRITICITES)} états de criticité, {len(OWNERS)} propriétaires")


# ---------------------------------------------------------------- CTI (OpenCTI)
def gq(query: str, variables: dict | None = None) -> dict:
    r = requests.post(f"{OPENCTI_URL}/graphql",
                      headers={"Authorization": f"Bearer {OPENCTI_TOKEN}"},
                      json={"query": query, "variables": variables or {}}, timeout=60)
    r.raise_for_status()
    payload = r.json()
    if payload.get("errors"):
        raise RuntimeError(f"GraphQL: {payload['errors']}")
    return payload["data"]


def add_indicator(value: str, stix_type: str, score: int, label: str, description: str) -> None:
    pattern = f"[{stix_type}:value = '{value}']" if stix_type != "StixFile" else f"[file:hashes.'SHA-256' = '{value}']"
    obs_type = {"IPv4Addr": "IPv4-Addr", "DomainName": "Domain-Name", "StixFile": "File"}[stix_type]
    q = """mutation ($input: IndicatorAddInput!) {
      indicatorAdd(input: $input) { id name pattern x_opencti_score }
    }"""
    gq(q, {"input": {
        "name": f"[Lab] {obs_type} {value}",
        "pattern": pattern, "pattern_type": "stix", "valid_from": "2026-01-01T00:00:00.000Z",
        "x_opencti_score": score, "x_opencti_main_observable_type": obs_type,
        "objectLabel": ["lab", label], "description": description, "createObservables": True,
    }})


def seed_opencti():
    iocs = json.loads((ROOT / "data/threat_intel/iocs.json").read_text())
    n = 0
    for ip, meta in iocs.get("ips", {}).items():
        if meta.get("reputation") != "malveillant":
            continue
        add_indicator(ip, "IPv4Addr", meta.get("confiance", 80), meta.get("type", "malicious"), meta.get("description", ""))
        n += 1
        print(f"  [opencti] indicator IPv4 {ip} (score={meta.get('confiance')})")
    for dom, meta in iocs.get("domaines", {}).items():
        if meta.get("reputation") != "malveillant":
            continue
        add_indicator(dom, "DomainName", meta.get("confiance", 80), meta.get("type", "malicious"), meta.get("description", ""))
        n += 1
        print(f"  [opencti] indicator domaine {dom} (score={meta.get('confiance')})")
    for h, meta in iocs.get("hashes_sha256", {}).items():
        if meta.get("reputation") != "malveillant":
            continue
        add_indicator(h, "StixFile", meta.get("confiance", 90), "malware", meta.get("description", ""))
        n += 1
        print(f"  [opencti] indicator hash {h[:12]}… (score={meta.get('confiance')})")
    # Vérification : on retrouve bien un IOC
    data = gq("query($s:String){ indicators(search:$s, first:5){ pageInfo{ globalCount } } stixCyberObservables(search:$s, first:5){ pageInfo{ globalCount } } }",
              {"s": "185.220.101.34"})
    ind = data["indicators"]["pageInfo"]["globalCount"]
    obs = data["stixCyberObservables"]["pageInfo"]["globalCount"]
    print(f"  [opencti] {n} indicators créés; lookup 185.220.101.34 -> {ind} indicator(s), {obs} observable(s)")
    return ind > 0


def main():
    print("[06] Seed CMDB GLPI...")
    glpi = Glpi()
    glpi.seed_cmdb()
    print("[06] Seed CTI OpenCTI...")
    ok = seed_opencti()
    if not ok:
        sys.exit(1)
    print(f"[06] Terminé. OpenCTI: {OPENCTI_URL}  |  GLPI: {GLPI_URL}")


if __name__ == "__main__":
    main()
