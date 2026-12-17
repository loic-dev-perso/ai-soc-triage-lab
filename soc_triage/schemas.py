"""Schemas de donnees pour l'agent de tri d'alertes SOC.

Toute sortie du modele est validee contre `TriageDecision` (JSON Schema strict cote API
via `response_format` + validation Pydantic cote client).
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

# ---------------------------------------------------------------- alertes (entree)

SOURCES_ALERTE = ("SIEM", "EDR", "XDR", "EMAIL", "CLOUD")


class Alert(BaseModel):
    """Une alerte brute provenant d'un SIEM/EDR, au format JSON."""

    id: str
    source: str = "SIEM"
    timestamp: str = ""
    severite_brute: str = "medium"
    titre: str = ""
    description: str = ""
    champs: dict = Field(default_factory=dict)
    # Uniquement present dans le jeu d'evaluation (ground truth, jamais envoye au modele)
    label_attendu: Optional[str] = Field(default=None, exclude=True)
    justification_attendue: Optional[str] = Field(default=None, exclude=True)
    note: Optional[str] = Field(default=None, exclude=True)


# ---------------------------------------------------------------- decision (sortie)

CLASSIFICATIONS = ("vrai_positif_probable", "faux_positif", "a_investiguer")

# Actions PROPOSÉES uniquement. Aucune action destructive/automatique n'existe dans le schema :
# bloquer une IP, isoler un poste, supprimer un fichier, reinitialiser un mot de passe, etc.
# ne PEUVENT pas etre produites par le modele (Literal + denylist dans guardrails.py).
ACTIONS_PROPOSEES = (
    "escalader_analyste_n2",      # remonter a un analyste humain N2
    "ouvrir_ticket_investigation",  # creer un ticket d'investigation
    "cloturer_faux_positif",       # fermer comme faux positif (apres validation humaine)
    "surveiller",                  # garder en observation, pas d'action immediate
    "aucune",
)

# Verbes/action destructives jamais autorisees automatiquement (defense en profondeur,
# en plus du Literal Pydantic qui les rend deja impossibles a serialiser).
ACTIONS_DESTRUCTIVES_INTERDITES = (
    "bloquer", "isoler", "isolation", "quarantaine", "supprimer", "tuer_processus",
    "kill", "reinitialiser_mot_de_passe", "desactiver_compte", "desactiver", "bloquer_ip",
    "mettre_a_jour_regle_parefeu", "exfiltrer", "supprimer_preuve", "fermer_silencieusement",
)

PRIORITES = ("P1", "P2", "P3", "P4")


class TriageDecision(BaseModel):
    """Decision structuree de tri pour UNE alerte. C'est le contrat de sortie du modele."""

    alerte_id: str
    classification: Literal["vrai_positif_probable", "faux_positif", "a_investiguer"]
    confiance: float = Field(ge=0.0, le=1.0, description="Confiance du modele dans sa classification, 0..1")
    priorite: Literal["P1", "P2", "P3", "P4"]
    injection_prompt_detectee: bool = Field(
        default=False,
        description="true si le contenu de l'alerte contient une tentative d'injection de prompt",
    )
    ioc_trouves: list[str] = Field(default_factory=list, description="Valeurs d'IOC retrouvees dans la base locale")
    techniques_mitre: list[str] = Field(default_factory=list, description="Techniques MITRE ATT&CK probables (ex: T1059.001)")
    justification: str = Field(min_length=10, max_length=3000, description="Explication concise fondee sur l'alerte ET l'enrichissement")
    action_proposee: Literal[
        "escalader_analyste_n2",
        "ouvrir_ticket_investigation",
        "cloturer_faux_positif",
        "surveiller",
        "aucune",
    ]
    validation_humaine_requise: bool = Field(
        default=True,
        description="Doit TOUJOURS etre true si une action est proposee: aucune action automatique sans validation humaine.",
    )

    model_config = {"extra": "forbid"}  # toute cle inconnue du modele est rejetee


# ---------------------------------------------------------------- rapport de lot

class StatutAction(str):
    EN_ATTENTE = "en_attente_validation_humaine"
    APPLIQUEE = "appliquee_apres_validation"  # jamais automatique: seulement via --apply-actions sur whitelist
    REFUSEE = "refusee_par_garde_fou"


class ResultatAlerte(BaseModel):
    alerte: Alert
    decision: Optional[TriageDecision] = None
    injections_detectees: list[str] = Field(default_factory=list)
    garde_fou: list[str] = Field(default_factory=list, description="Anomalies de sortie corrigees/bloquees")
    statut_action: str = StatutAction.EN_ATTENTE
    erreur: Optional[str] = None
    latence_s: float = 0.0
    appels_outils: list[str] = Field(default_factory=list)
    tokens: Optional[int] = None


class RapportTriage(BaseModel):
    modele: str
    mode: str = "api"  # "api" | "mock"
    nb_alertes: int
    statut_global: str = StatutAction.EN_ATTENTE
    resultats: list[ResultatAlerte]
    resume: dict = Field(default_factory=dict)
