"""Base de threat intelligence LOCALE (fichiers JSON) + outils exposés au modele.

En production on-premise, ce module serait branche sur MISP/OpenCTI/TAXII au lieu de fichiers.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .config import TI_DIR

_TYPES_INDICATEURS = ("ip", "domaine", "hash_sha256", "hash_md5", "email", "utilisateur")

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")


class ThreatIntel:
    """Lecture seule sur les fichiers iocs.json et mitre_attack.json."""

    def __init__(self, ti_dir: Path = TI_DIR):
        self.ti_dir = Path(ti_dir)
        self.iocs = json.loads((self.ti_dir / "iocs.json").read_text(encoding="utf-8"))
        self.mitre = json.loads((self.ti_dir / "mitre_attack.json").read_text(encoding="utf-8"))["techniques"]

    # ------------------------------------------------------------- lookups unitaires

    def lookup_ioc(self, type_indicateur: str, valeur: str) -> dict:
        """Cherche un indicateur dans la base. Retourne un dict JSON-serialisable."""
        if not valeur:
            return {"trouve": False, "raison": "valeur vide"}
        valeur = str(valeur).strip().lower()
        type_indicateur = str(type_indicateur).strip().lower()
        table = {
            "ip": self.iocs.get("ips", {}),
            "domaine": self.iocs.get("domaines", {}),
            "hash_sha256": self.iocs.get("hashes_sha256", {}),
            "hash_md5": self.iocs.get("hashes_md5", {}),
        }.get(type_indicateur)
        if table is None:
            # types sans table dediee (email, utilisateur): on balaie toutes les tables texte
            for t in ("ips", "domaines", "hashes_sha256", "hashes_md5"):
                if valeur in self.iocs.get(t, {}):
                    table = self.iocs[t]
                    type_indicateur = t
                    break
            if table is None:
                return {"trouve": False, "type": type_indicateur, "valeur": valeur,
                        "raison": f"type d'indicateur '{type_indicateur}' non trace dans cette base"}
        entry = table.get(valeur)
        if entry is None:
            return {"trouve": False, "type": type_indicateur, "valeur": valeur,
                    "reputation": "inconnu", "raison": "absent de la base locale"}
        return {
            "trouve": True,
            "type": type_indicateur,
            "valeur": valeur,
            "reputation": entry.get("reputation"),
            "confiance": entry.get("confiance"),
            "details": {k: v for k, v in entry.items() if k not in ("reputation", "confiance", "mitre")},
            "mitre": entry.get("mitre", []),
        }

    def lookup_mitre(self, technique: str) -> dict:
        """Description d'une technique MITRE ATT&CK (ex: T1059.001)."""
        technique = str(technique).strip().upper()
        entry = self.mitre.get(technique)
        if entry is None:
            # tolerate 'T1059.001' vs 'T1059'
            base = technique.split(".")[0]
            entry = self.mitre.get(base)
            if entry is not None:
                return {"trouve": True, "technique": base, "sous_technique_demandee": technique,
                        "nom": entry["nom"], "tactiques": entry["tactiques"],
                        "description": entry["description"] + " (sous-technique non detaillee localement)"}
            return {"trouve": False, "technique": technique, "raison": "absente du sous-ensemble local"}
        return {"trouve": True, "technique": technique, "nom": entry["nom"],
                "tactiques": entry["tactiques"], "description": entry["description"]}

    # ------------------------------------------------------------- extraction d'indicateurs

    def extract_indicateurs(self, texte: str) -> dict[str, list[str]]:
        """Extrait les indicateurs (ip, domaine, hash) d'un texte brut d'alerte."""
        texte = texte or ""
        return {
            "ip": sorted(set(_IP_RE.findall(texte))),
            "domaine": sorted(set(d for d in _DOMAIN_RE.findall(texte) if not d[0].isdigit())),
            "hash_sha256": sorted(set(_SHA256_RE.findall(texte))),
            "hash_md5": sorted(set(_MD5_RE.findall(texte))),
        }

    # ------------------------------------------------------------- définitions d'outils pour le modele

    def tool_definitions(self) -> list[dict]:
        """Definitions JSON des outils (function calling) exposés au modele."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "lookup_ioc",
                    "description": (
                        "Interroge la base LOCALE de threat intelligence. Cherche un indicateur "
                        "(ip, domaine, hash_sha256, hash_md5, email, utilisateur) et renvoie sa reputation, "
                        "sa confiance et les techniques MITRE associees. A APPELER pour chaque indicateur "
                        "present dans l'alerte avant de decider."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "type_indicateur": {"type": "string", "enum": list(_TYPES_INDICATEURS)},
                            "valeur": {"type": "string", "description": "La valeur exacte de l'indicateur (IP, domaine, hash...)."},
                        },
                        "required": ["type_indicateur", "valeur"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "lookup_mitre",
                    "description": (
                        "Renvoie la description d'une technique MITRE ATT&CK (ex: T1059.001) depuis la base locale."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "technique": {"type": "string", "description": "Identifiant MITRE, ex: T1059.001"},
                        },
                        "required": ["technique"],
                    },
                },
            },
        ]

    def executer_outil(self, nom: str, arguments: dict) -> dict:
        """Dispatch d'un appel d'outil venant du modele vers la base locale."""
        if nom == "lookup_ioc":
            return self.lookup_ioc(arguments.get("type_indicateur", ""), arguments.get("valeur", ""))
        if nom == "lookup_mitre":
            return self.lookup_mitre(arguments.get("technique", ""))
        return {"erreur": f"outil inconnu: {nom}"}
