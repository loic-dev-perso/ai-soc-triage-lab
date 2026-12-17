"""Sources externes de l'agent : OpenCTI (CTI) et GLPI (CMDB).

En production on-premise, ces deux appels passent par les API internes de l'organisation
(OpenCTI GraphQL, GLPI REST) — exactement ce que fait ce module, branche sur le lab local.

Si les variables d'environnement ne sont pas renseignees, les outils sont DESACTIVES
(tool_definitions() renvoie une liste vide) : l'agent retombe sur la base locale seule.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass

import requests

_TYPE_OBS = {
    "ip": "IPv4-Addr",
    "domaine": "Domain-Name",
    "url": "Url",
    "email": "Email-Addr",
    "hash_sha256": "File",
    "hash_md5": "File",
}

_IP_COMMENT_RE = re.compile(r"IP=([0-9.]+)")
_EXPOSE_RE = re.compile(r"EXPOSE_INTERNET=(oui|non)", re.I)


@dataclass
class ExternalSources:
    """Clients OpenCTI (GraphQL) + GLPI (REST) exposés comme outils du modele."""

    opencti_url: str | None = None
    opencti_token: str | None = None
    glpi_url: str | None = None
    glpi_user: str | None = None
    glpi_password: str | None = None
    timeout: int = 15

    @classmethod
    def from_env(cls) -> "ExternalSources":
        return cls(
            opencti_url=os.environ.get("OPENCTI_URL", "").strip() or None,
            opencti_token=os.environ.get("OPENCTI_ADMIN_TOKEN", "").strip() or None,
            glpi_url=os.environ.get("GLPI_URL", "").strip() or None,
            glpi_user=os.environ.get("GLPI_USER", "").strip() or None,
            glpi_password=os.environ.get("GLPI_PASSWORD", "").strip() or None,
        )

    @property
    def opencti_enabled(self) -> bool:
        return bool(self.opencti_url and self.opencti_token)

    @property
    def glpi_enabled(self) -> bool:
        return bool(self.glpi_url and self.glpi_user and self.glpi_password)

    # ------------------------------------------------------------- OpenCTI

    def _gq(self, query: str, variables: dict | None = None) -> dict:
        r = requests.post(
            f"{self.opencti_url}/graphql",
            headers={"Authorization": f"Bearer {self.opencti_token}"},
            json={"query": query, "variables": variables or {}},
            timeout=self.timeout,
        )
        r.raise_for_status()
        payload = r.json()
        if payload.get("errors"):
            return {"erreur": payload["errors"][0].get("message", "erreur GraphQL")}
        return payload.get("data", {})

    def lookup_opencti(self, type_indicateur: str, valeur: str) -> dict:
        """Cherche un IOC dans OpenCTI (indicators + observables)."""
        if not self.opencti_enabled:
            return {"trouve": False, "raison": "OpenCTI non configure (OPENCTI_URL/OPENCTI_ADMIN_TOKEN)"}
        valeur = str(valeur).strip()
        type_indicateur = str(type_indicateur).strip().lower()
        obs_type = _TYPE_OBS.get(type_indicateur)
        q = """query($s:String, $t:[String]){
          indicators(search:$s, first:10){ edges{ node{ id name pattern x_opencti_score description objectLabel { value } } } pageInfo{ globalCount } }
          stixCyberObservables(search:$s, first:10, types:$t){ edges{ node{ id entity_type x_opencti_score } } pageInfo{ globalCount } }
        }"""
        try:
            data = self._gq(q, {"s": valeur, "t": [obs_type] if obs_type else []})
        except Exception as e:
            return {"trouve": False, "valeur": valeur, "erreur": f"OpenCTI indisponible: {e}"}
        if "erreur" in data:
            return {"trouve": False, "valeur": valeur, "erreur": data["erreur"]}
        inds = [
            {
                "id": e["node"]["id"], "name": e["node"].get("name"), "pattern": e["node"].get("pattern"),
                "score": e["node"].get("x_opencti_score"),
                "labels": [l.get("value") for l in (e["node"].get("objectLabel") or [])],
                "description": e["node"].get("description"),
            }
            for e in data.get("indicators", {}).get("edges", [])
        ]
        obs = data.get("stixCyberObservables", {}).get("pageInfo", {}).get("globalCount", 0)
        malveillant = any((i.get("score") or 0) >= 50 for i in inds)
        return {
            "trouve": bool(inds) or obs > 0,
            "source": "opencti",
            "type": type_indicateur,
            "valeur": valeur,
            "reputation": "malveillant" if malveillant else ("connu" if inds or obs else "inconnu"),
            "nb_indicateurs": len(inds),
            "nb_observables": obs,
            "indicateurs": inds,
        }

    # ------------------------------------------------------------- GLPI (CMDB)

    def _glpi_session(self) -> str:
        r = requests.post(f"{self.glpi_url}/apirest.php/initSession",
                          auth=(self.glpi_user, self.glpi_password), timeout=self.timeout)
        r.raise_for_status()
        return r.json()["session_token"]

    def lookup_cmdb_asset(self, nom: str) -> dict:
        """Cherche un actif (poste/serveur) dans GLPI et renvoie criticité, propriétaire, exposition."""
        if not self.glpi_enabled:
            return {"trouve": False, "raison": "GLPI non configure (GLPI_URL/GLPI_USER/GLPI_PASSWORD)"}
        nom = str(nom).strip()
        try:
            token = self._glpi_session()
            h = {"Session-Token": token}
            r = requests.get(
                f"{self.glpi_url}/apirest.php/Computer",
                headers=h, timeout=self.timeout,
                params={
                    "criteria[0][field]": "1", "criteria[0][searchtype]": "equals", "criteria[0][value]": nom,
                    "range": "0-5",
                },
            )
            r.raise_for_status()
            rows = r.json()
            if not rows:
                # recherche partielle si nom exact introuvable
                r = requests.get(
                    f"{self.glpi_url}/apirest.php/Computer",
                    headers=h, timeout=self.timeout,
                    params={
                        "criteria[0][field]": "1", "criteria[0][searchtype]": "contains", "criteria[0][value]": nom,
                        "range": "0-5",
                    },
                )
                r.raise_for_status()
                rows = r.json()
            if not rows:
                return {"trouve": False, "nom": nom, "raison": "actif absent de la CMDB GLPI"}
            asset = rows[0]
            asset_id = asset["id"]
            r = requests.get(f"{self.glpi_url}/apirest.php/Computer/{asset_id}",
                             headers=h, timeout=self.timeout, params={"expand_dropdowns": "true"})
            r.raise_for_status()
            full = r.json()
            comment = full.get("comment") or ""
            ip = _IP_COMMENT_RE.search(comment)
            expose = _EXPOSE_RE.search(comment)
            return {
                "trouve": True,
                "source": "glpi-cmdb",
                "id": asset_id,
                "nom": full.get("name"),
                "criticite": full.get("states_id"),          # ex: "P1 - Critique" (avec expand_dropdowns)
                "lieu": full.get("locations_id"),
                "proprietaire": full.get("users_id"),
                "ip": ip.group(1) if ip else None,
                "expose_internet": (expose.group(1).lower() == "oui") if expose else None,
                "commentaire": comment,
                "serial": full.get("serial"),
            }
        except Exception as e:
            return {"trouve": False, "nom": nom, "erreur": f"GLPI indisponible: {e}"}

    # ------------------------------------------------------------- outils pour le modele

    def tool_definitions(self) -> list[dict]:
        defs: list[dict] = []
        if self.opencti_enabled:
            defs.append({
                "type": "function",
                "function": {
                    "name": "lookup_opencti",
                    "description": (
                        "Interroge la plateforme OpenCTI (threat intelligence d'entreprise): cherche un IOC "
                        "(ip, domaine, hash_sha256, hash_md5, url, email) parmi les indicateurs et observables. "
                        "Renvoie la reputation (score OpenCTI, labels). A APPELER pour chaque IOC de l'alerte, "
                        "EN PLUS de la base locale lookup_ioc."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "type_indicateur": {"type": "string", "enum": ["ip", "domaine", "hash_sha256", "hash_md5", "url", "email"]},
                            "valeur": {"type": "string", "description": "Valeur exacte de l'IOC (IP, domaine, hash...)."},
                        },
                        "required": ["type_indicateur", "valeur"],
                    },
                },
            })
        if self.glpi_enabled:
            defs.append({
                "type": "function",
                "function": {
                    "name": "lookup_cmdb_asset",
                    "description": (
                        "Interroge la CMDB GLPI: renvoie la criticité (P1/P2/P3), le propriétaire, le lieu, "
                        "l'IP et si l'actif est exposé sur Internet (EXPOSE_INTERNET). A APPELER pour le host "
                        "concerné par l'alerte (champ host / host.name / source.hostname...) pour pondérer "
                        "la priorite: asset critique ou exposé Internet + IOC malveillant => P1."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "nom": {"type": "string", "description": "Nom exact de l'actif (ex: SRV-DC-01, WS-DEV-07)."},
                        },
                        "required": ["nom"],
                    },
                },
            })
        return defs

    def executer_outil(self, nom: str, arguments: dict) -> dict:
        if nom == "lookup_opencti":
            return self.lookup_opencti(arguments.get("type_indicateur", ""), arguments.get("valeur", ""))
        if nom == "lookup_cmdb_asset":
            return self.lookup_cmdb_asset(arguments.get("nom", ""))
        return {"erreur": f"outil inconnu: {nom}"}
