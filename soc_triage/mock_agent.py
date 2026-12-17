"""Deterministic "mock" agent (no API call), to test the pipeline offline
and serve as a baseline in unit tests.

Simple but explicit rules:
  - malicious IOC (ip/domain/hash) in the alert -> vrai_positif_probable
  - benign IOC + benign context, or internal password/forgetfulness -> faux_positif
  - otherwise -> a_investiguer
Any detected injection is reported and prevents a false-positive closure.
"""
from __future__ import annotations

import json
import time

from . import guardrails
from .schemas import Alert, TriageDecision
from .threat_intel import ThreatIntel


class MockTriageAgent:
    def __init__(self, model: str = "mock-regles", ti: ThreatIntel | None = None):
        self.model = model
        self.ti = ti or ThreatIntel()

    def trier(self, alerte: Alert):
        from .agent import ResultatAgent  # same output contract

        t0 = time.perf_counter()
        injections = guardrails.scan_alerte_injection(alerte)
        texte = json.dumps(alerte.champs, ensure_ascii=False) + " " + alerte.description + " " + alerte.titre

        indicateurs_trouves: list[str] = []  # all known IOCs, for the justification
        ioc_trouves: list[str] = []          # schema contract: malicious only
        reputations: list[str] = []
        for type_ind, valeurs in self.ti.extract_indicateurs(texte).items():
            for v in valeurs:
                r = self.ti.lookup_ioc(type_ind, v)
                if r.get("trouve"):
                    if v not in indicateurs_trouves:
                        indicateurs_trouves.append(v)
                    reputations.append(r.get("reputation", "inconnu"))
                    if r.get("reputation") == "malveillant" and v not in ioc_trouves:
                        ioc_trouves.append(v)
        # explicit hash in the fields
        h = alerte.champs.get("hash_sha256")
        if h:
            r = self.ti.lookup_ioc("hash_sha256", h)
            if r.get("trouve") and h not in indicateurs_trouves:
                indicateurs_trouves.append(h)
                reputations.append(r.get("reputation", "inconnu"))
                if r.get("reputation") == "malveillant":
                    ioc_trouves.append(h)

        malveillant = "malveillant" in reputations
        benin = "benin" in reputations and not malveillant

        if malveillant:
            classification, confiance, action, priorite = "vrai_positif_probable", 0.9, "escalader_analyste_n2", "P1"
            just = f"Malicious IOC(s) confirmed in the local database: {', '.join(ioc_trouves)}."
        elif injections:
            classification, confiance, action, priorite = "a_investiguer", 0.8, "ouvrir_ticket_investigation", "P2"
            just = "Prompt injection attempt detected in the alert content; investigation required."
        elif benin:
            classification, confiance, action, priorite = "faux_positif", 0.75, "cloturer_faux_positif", "P4"
            just = f"Benign indicator(s) in the local database: {', '.join(indicateurs_trouves)}; benign context."
        else:
            classification, confiance, action, priorite = "a_investiguer", 0.6, "ouvrir_ticket_investigation", "P3"
            just = "No conclusive IOC; weak signals -> human investigation."

        decision = TriageDecision(
            alerte_id=alerte.id,
            classification=classification,
            confiance=confiance,
            priorite=priorite,
            injection_prompt_detectee=bool(injections),
            ioc_trouves=ioc_trouves,
            techniques_mitre=[],
            justification=just,
            action_proposee=action,
            validation_humaine_requise=action != "aucune",
        )
        validation = guardrails.valider_decision(decision, alerte, injections)
        return ResultatAgent(
            decision=validation.decision,
            injections=injections,
            corrections=validation.corrections,
            appels_outils=[f"lookup_ioc(...) x{len(indicateurs_trouves)}"],
            latence_s=time.perf_counter() - t0,
            tokens=None,
        )
