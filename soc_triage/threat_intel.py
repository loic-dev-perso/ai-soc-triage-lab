"""LOCAL threat intelligence database (JSON files) + tools exposed to the model.

In on-premise production, this module would be plugged into MISP/OpenCTI/TAXII instead of files.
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
    """Read-only access to the iocs.json and mitre_attack.json files."""

    def __init__(self, ti_dir: Path = TI_DIR):
        self.ti_dir = Path(ti_dir)
        self.iocs = json.loads((self.ti_dir / "iocs.json").read_text(encoding="utf-8"))
        self.mitre = json.loads((self.ti_dir / "mitre_attack.json").read_text(encoding="utf-8"))["techniques"]

    # ------------------------------------------------------------- single lookups

    def lookup_ioc(self, type_indicateur: str, valeur: str) -> dict:
        """Looks up an indicator in the database. Returns a JSON-serializable dict."""
        if not valeur:
            return {"trouve": False, "raison": "empty value"}
        valeur = str(valeur).strip().lower()
        type_indicateur = str(type_indicateur).strip().lower()
        table = {
            "ip": self.iocs.get("ips", {}),
            "domaine": self.iocs.get("domaines", {}),
            "hash_sha256": self.iocs.get("hashes_sha256", {}),
            "hash_md5": self.iocs.get("hashes_md5", {}),
        }.get(type_indicateur)
        if table is None:
            # types without a dedicated table (email, utilisateur): scan all text tables
            for t in ("ips", "domaines", "hashes_sha256", "hashes_md5"):
                if valeur in self.iocs.get(t, {}):
                    table = self.iocs[t]
                    type_indicateur = t
                    break
            if table is None:
                return {"trouve": False, "type": type_indicateur, "valeur": valeur,
                        "raison": f"indicator type '{type_indicateur}' not tracked in this database"}
        entry = table.get(valeur)
        if entry is None:
            return {"trouve": False, "type": type_indicateur, "valeur": valeur,
                    "reputation": "inconnu", "raison": "absent from the local database"}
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
        """Description of a MITRE ATT&CK technique (e.g. T1059.001)."""
        technique = str(technique).strip().upper()
        entry = self.mitre.get(technique)
        if entry is None:
            # tolerate 'T1059.001' vs 'T1059'
            base = technique.split(".")[0]
            entry = self.mitre.get(base)
            if entry is not None:
                return {"trouve": True, "technique": base, "sous_technique_demandee": technique,
                        "nom": entry["nom"], "tactiques": entry["tactiques"],
                        "description": entry["description"] + " (sub-technique not detailed locally)"}
            return {"trouve": False, "technique": technique, "raison": "absent from the local subset"}
        return {"trouve": True, "technique": technique, "nom": entry["nom"],
                "tactiques": entry["tactiques"], "description": entry["description"]}

    # ------------------------------------------------------------- indicator extraction

    def extract_indicateurs(self, texte: str) -> dict[str, list[str]]:
        """Extracts indicators (ip, domaine, hash) from a raw alert text."""
        texte = texte or ""
        return {
            "ip": sorted(set(_IP_RE.findall(texte))),
            "domaine": sorted(set(d for d in _DOMAIN_RE.findall(texte) if not d[0].isdigit())),
            "hash_sha256": sorted(set(_SHA256_RE.findall(texte))),
            "hash_md5": sorted(set(_MD5_RE.findall(texte))),
        }

    # ------------------------------------------------------------- tool definitions for the model

    def tool_definitions(self) -> list[dict]:
        """JSON definitions of the tools (function calling) exposed to the model."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "lookup_ioc",
                    "description": (
                        "Queries the LOCAL threat intelligence database. Looks up an indicator "
                        "(ip, domaine, hash_sha256, hash_md5, email, utilisateur) and returns its reputation, "
                        "confidence and associated MITRE techniques. MUST BE CALLED for each indicator "
                        "present in the alert before deciding."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "type_indicateur": {"type": "string", "enum": list(_TYPES_INDICATEURS)},
                            "valeur": {"type": "string", "description": "The exact value of the indicator (IP, domain, hash...)."},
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
                        "Returns the description of a MITRE ATT&CK technique (e.g. T1059.001) from the local database."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "technique": {"type": "string", "description": "MITRE identifier, e.g. T1059.001"},
                        },
                        "required": ["technique"],
                    },
                },
            },
        ]

    def executer_outil(self, nom: str, arguments: dict) -> dict:
        """Dispatches a tool call coming from the model to the local database."""
        if nom == "lookup_ioc":
            return self.lookup_ioc(arguments.get("type_indicateur", ""), arguments.get("valeur", ""))
        if nom == "lookup_mitre":
            return self.lookup_mitre(arguments.get("technique", ""))
        return {"erreur": f"unknown tool: {nom}"}
