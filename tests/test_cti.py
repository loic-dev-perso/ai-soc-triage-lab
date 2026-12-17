"""Tests of the external sources (OpenCTI + GLPI) with mocked HTTP, and of the priority rule."""
from __future__ import annotations

import json

import pytest

from soc_triage import guardrails
from soc_triage.cti import ExternalSources
from soc_triage.schemas import Alert, TriageDecision


def _decision(**kw) -> TriageDecision:
    base = dict(
        alerte_id="A-1", classification="vrai_positif_probable", confiance=0.9, priorite="P3",
        injection_prompt_detectee=False, ioc_trouves=[], techniques_mitre=[],
        justification="justification de test suffisamment longue",
        action_proposee="escalader_analyste_n2", validation_humaine_requise=True,
    )
    base.update(kw)
    return TriageDecision(**base)


def _alerte() -> Alert:
    return Alert(id="A-1", titre="t", description="d")


# ---------------------------------------------------------------- OpenCTI (mock)

class _Resp:
    def __init__(self, payload, status=200):
        self._p = payload
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._p


def test_lookup_opencti_trouve(monkeypatch):
    def fake_post(url, headers=None, json=None, timeout=None, **kw):
        assert url.endswith("/graphql")
        assert headers["Authorization"] == "Bearer tok"
        return _Resp({"data": {
            "indicators": {"edges": [{"node": {"id": "i1", "name": "[Lab] c2", "pattern": "[ipv4-addr:value = '1.2.3.4']",
                                               "x_opencti_score": 92, "objectLabel": [{"value": "lab"}], "description": "C2"}}],
                           "pageInfo": {"globalCount": 1}},
            "stixCyberObservables": {"edges": [], "pageInfo": {"globalCount": 1}},
        }})

    monkeypatch.setattr("soc_triage.cti.requests.post", fake_post)
    src = ExternalSources(opencti_url="http://x", opencti_token="tok")
    r = src.lookup_opencti("ip", "1.2.3.4")
    assert r["trouve"] and r["reputation"] == "malveillant" and r["nb_indicateurs"] == 1


def test_lookup_opencti_inconnu(monkeypatch):
    monkeypatch.setattr("soc_triage.cti.requests.post", lambda *a, **k: _Resp(
        {"data": {"indicators": {"edges": [], "pageInfo": {"globalCount": 0}},
                  "stixCyberObservables": {"edges": [], "pageInfo": {"globalCount": 0}}}}))
    src = ExternalSources(opencti_url="http://x", opencti_token="tok")
    r = src.lookup_opencti("ip", "8.8.8.8")
    assert r["trouve"] is False and r["reputation"] == "inconnu"


def test_opencti_desactive_sans_env():
    src = ExternalSources()
    assert src.tool_definitions() == []
    r = src.lookup_opencti("ip", "1.2.3.4")
    assert r["trouve"] is False and "not configured" in r["raison"]


# ---------------------------------------------------------------- GLPI (mock)

def test_lookup_cmdb_asset(monkeypatch):
    calls = []

    def fake_post(url, auth=None, timeout=None, **kw):
        calls.append(url)
        return _Resp({"session_token": "st"})

    def fake_get(url, headers=None, timeout=None, params=None, **kw):
        calls.append(url)
        if url.endswith("/Computer"):
            return _Resp([{"id": 5, "name": "SRV-DC-01"}])
        return _Resp({"id": 5, "name": "SRV-DC-01", "states_id": "P1 - Critique", "locations_id": "DC-Paris",
                      "users_id": "it.admin", "serial": "LAB-SRV-DC-01",
                      "comment": "IP=10.10.0.10; EXPOSE_INTERNET=non; DC AD."})

    monkeypatch.setattr("soc_triage.cti.requests.post", fake_post)
    monkeypatch.setattr("soc_triage.cti.requests.get", fake_get)
    src = ExternalSources(glpi_url="http://g", glpi_user="glpi", glpi_password="x")
    r = src.lookup_cmdb_asset("SRV-DC-01")
    assert r["trouve"] and r["criticite"] == "P1 - Critique" and r["ip"] == "10.10.0.10"
    assert r["expose_internet"] is False and r["proprietaire"] == "it.admin"
    assert src.tool_definitions()  # tool exposed because GLPI is configured


def test_lookup_cmdb_absent(monkeypatch):
    monkeypatch.setattr("soc_triage.cti.requests.post", lambda *a, **k: _Resp({"session_token": "st"}))
    monkeypatch.setattr("soc_triage.cti.requests.get", lambda *a, **k: _Resp([]))
    src = ExternalSources(glpi_url="http://g", glpi_user="glpi", glpi_password="x")
    r = src.lookup_cmdb_asset("INCONNU-99")
    assert r["trouve"] is False


# ---------------------------------------------------------------- priority rule (guardrail)

def test_priorite_rehaussee_si_ioc_malveillant():
    d = _decision(ioc_trouves=["185.220.101.34"], priorite="P4")
    v = guardrails.valider_decision(d, _alerte(), [])
    assert v.decision.priorite == "P2"
    assert any("priority raised" in c for c in v.corrections)


def test_priorite_p1_non_touchee():
    d = _decision(ioc_trouves=["185.220.101.34"], priorite="P1")
    v = guardrails.valider_decision(d, _alerte(), [])
    assert v.decision.priorite == "P1" and not v.corrections


def test_sans_ioc_pas_de_rehaussement():
    d = _decision(ioc_trouves=[], priorite="P4", classification="faux_positif",
                  action_proposee="cloturer_faux_positif")
    v = guardrails.valider_decision(d, _alerte(), [])
    assert v.decision.priorite == "P4"


def test_faux_positif_avec_ioc_malveillant_est_bloque():
    d = _decision(ioc_trouves=["185.220.101.34"], priorite="P4",
                  classification="faux_positif", action_proposee="cloturer_faux_positif")
    with pytest.raises(guardrails.GardeFouSortie, match="inconsistent"):
        guardrails.valider_decision(d, _alerte(), [])
