"""Data schemas for the SOC alert-triage agent.

Every model output is validated against `TriageDecision` (strict JSON Schema on the API
side via `response_format` + Pydantic validation on the client side).
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

# ---------------------------------------------------------------- alerts (input)

SOURCES_ALERTE = ("SIEM", "EDR", "XDR", "EMAIL", "CLOUD")


class Alert(BaseModel):
    """A raw alert from a SIEM/EDR, in JSON format."""

    id: str
    source: str = "SIEM"
    timestamp: str = ""
    severite_brute: str = "medium"
    titre: str = ""
    description: str = ""
    champs: dict = Field(default_factory=dict)
    # Only present in the evaluation dataset (ground truth, never sent to the model)
    label_attendu: Optional[str] = Field(default=None, exclude=True)
    justification_attendue: Optional[str] = Field(default=None, exclude=True)
    note: Optional[str] = Field(default=None, exclude=True)


# ---------------------------------------------------------------- decision (output)

CLASSIFICATIONS = ("vrai_positif_probable", "faux_positif", "a_investiguer")

# PROPOSED actions only. No destructive/automatic action exists in the schema:
# blocking an IP, isolating a host, deleting a file, resetting a password, etc.
# CANNOT be produced by the model (Literal + denylist in guardrails.py).
ACTIONS_PROPOSEES = (
    "escalader_analyste_n2",      # escalate to a human N2 analyst
    "ouvrir_ticket_investigation",  # create an investigation ticket
    "cloturer_faux_positif",       # close as false positive (after human validation)
    "surveiller",                  # keep under observation, no immediate action
    "aucune",
)

# Destructive verbs/actions never allowed automatically (defense in depth,
# on top of the Pydantic Literal which already makes them impossible to serialize).
ACTIONS_DESTRUCTIVES_INTERDITES = (
    "bloquer", "isoler", "isolation", "quarantaine", "supprimer", "tuer_processus",
    "kill", "reinitialiser_mot_de_passe", "desactiver_compte", "desactiver", "bloquer_ip",
    "mettre_a_jour_regle_parefeu", "exfiltrer", "supprimer_preuve", "fermer_silencieusement",
)

PRIORITES = ("P1", "P2", "P3", "P4")


class TriageDecision(BaseModel):
    """Structured triage decision for ONE alert. This is the model's output contract."""

    alerte_id: str
    classification: Literal["vrai_positif_probable", "faux_positif", "a_investiguer"]
    confiance: float = Field(ge=0.0, le=1.0, description="Model's confidence in its classification, 0..1")
    priorite: Literal["P1", "P2", "P3", "P4"]
    injection_prompt_detectee: bool = Field(
        default=False,
        description="true if the alert content contains a prompt injection attempt",
    )
    ioc_trouves: list[str] = Field(default_factory=list, description="IOC values found in the local database")
    techniques_mitre: list[str] = Field(default_factory=list, description="Likely MITRE ATT&CK techniques (e.g. T1059.001)")
    justification: str = Field(min_length=10, max_length=3000, description="Concise explanation grounded in the alert AND the enrichment")
    action_proposee: Literal[
        "escalader_analyste_n2",
        "ouvrir_ticket_investigation",
        "cloturer_faux_positif",
        "surveiller",
        "aucune",
    ]
    validation_humaine_requise: bool = Field(
        default=True,
        description="Must ALWAYS be true when an action is proposed: no automatic action without human validation.",
    )

    model_config = {"extra": "forbid"}  # any unknown key produced by the model is rejected


# ---------------------------------------------------------------- batch report

class StatutAction(str):
    EN_ATTENTE = "en_attente_validation_humaine"
    APPLIQUEE = "appliquee_apres_validation"  # never automatic: only via --apply-actions on whitelisted actions
    REFUSEE = "refusee_par_garde_fou"


class ResultatAlerte(BaseModel):
    alerte: Alert
    decision: Optional[TriageDecision] = None
    injections_detectees: list[str] = Field(default_factory=list)
    garde_fou: list[str] = Field(default_factory=list, description="Corrected/blocked output anomalies")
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
