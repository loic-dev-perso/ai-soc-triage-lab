"""Offline lab tests (no Elastic/Slack/Mistral needed)."""
import importlib.util
import json
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parent.parent / "lab"
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab.rules import lab_rules
from soc_triage_lab.scenarios import scenarios
from soc_triage_lab.slack_blocks import doute_blocks, vp_blocks
from soc_triage_lab.triage import STATUS_BY_CLASSIFICATION, alert_doc_to_soc_alert
from soc_triage_lab.elastic import ElasticClient, stable_document_id

_LOOP_PATH = LAB / "scripts" / "03_triage_loop.py"
_LOOP_SPEC = importlib.util.spec_from_file_location("soc_triage_lab_03_triage_loop", _LOOP_PATH)
assert _LOOP_SPEC and _LOOP_SPEC.loader
triage_loop = importlib.util.module_from_spec(_LOOP_SPEC)
_LOOP_SPEC.loader.exec_module(triage_loop)

_SEED_PATH = LAB / "scripts" / "06_seed_cti_cmdb.py"
_SEED_SPEC = importlib.util.spec_from_file_location("soc_triage_lab_06_seed", _SEED_PATH)
assert _SEED_SPEC and _SEED_SPEC.loader
seed_cti_cmdb = importlib.util.module_from_spec(_SEED_SPEC)
_SEED_SPEC.loader.exec_module(seed_cti_cmdb)


def test_scenario_ids_stables_hors_timestamp():
    doc = {"@timestamp": "2026-01-01T00:00:00Z", "scenario": "c2", "message": "connexion"}
    autres_horodatage = dict(doc, **{"@timestamp": "2026-01-02T00:00:00Z"})
    assert stable_document_id(doc) == stable_document_id(autres_horodatage)
    assert stable_document_id(doc) != stable_document_id(dict(doc, message="autre"))


def test_wait_kibana_accepte_le_format_8_18_et_l_ancien_format():
    for overall in ({"level": "available"}, {"state": "available"}):
        client = object.__new__(ElasticClient)
        client.kibana_req = lambda method, path, overall=overall: {
            "status": {"overall": overall}
        }
        response = client.wait_kibana(retries=1, delay=0)
        assert response["status"]["overall"] == overall


def test_seed_glpi_fournit_le_mot_de_passe_actuel(monkeypatch):
    class _Response:
        def __init__(self, payload, status=200):
            self.payload = payload
            self.status_code = status
            self.text = str(payload)

        @property
        def ok(self):
            return self.status_code < 400

        def raise_for_status(self):
            if not self.ok:
                raise RuntimeError(f"HTTP {self.status_code}")

        def json(self):
            return self.payload

    class _Requests:
        def __init__(self):
            self.put_payload = None

        def post(self, url, auth, timeout):
            if auth[1] != "glpi":
                return _Response({}, 401)
            return _Response({"session_token": "token-factice"})

        def get(self, url, **kwargs):
            return _Response([{"id": 2}])

        def put(self, url, **kwargs):
            self.put_payload = kwargs["json"]
            return _Response([{"2": True}])

    fake_requests = _Requests()
    monkeypatch.setattr(seed_cti_cmdb, "requests", fake_requests)
    monkeypatch.setattr(seed_cti_cmdb, "GLPI_URL", "http://glpi.test")
    monkeypatch.setattr(seed_cti_cmdb, "GLPI_USER", "glpi")
    monkeypatch.setattr(seed_cti_cmdb, "GLPI_PASSWORD", "nouveau-secret-factice")

    glpi = seed_cti_cmdb.Glpi()
    assert glpi.token == "token-factice"
    assert fake_requests.put_payload == {"input": {
        "password": "nouveau-secret-factice",
        "password2": "nouveau-secret-factice",
        "current_password": "glpi",
    }}


def test_7_regles_lab_valides():
    rules = lab_rules()
    assert len(rules) == 7
    for r in rules:
        assert r["tags"] and "lab" in r["tags"]
        assert r["type"] in ("query", "threshold")
        assert r["query"].startswith(("event.", "process.", "dns."))
        assert r["threat"][0]["framework"] == "MITRE ATT&CK"
        assert r["enabled"] is True
        if r["type"] == "threshold":
            assert "threshold" in r


def test_documentation_utilise_les_memes_noms_de_regles_que_le_code():
    documentation = (LAB.parent / "docs" / "architecture.md").read_text(encoding="utf-8")
    documentation = documentation.replace("**", "")
    for rule in lab_rules():
        assert rule["name"] in documentation


def test_scenarios_coherents_avec_regles():
    sc = scenarios()
    all_docs = [d for docs in sc.values() for d in docs]
    assert len(all_docs) >= 10
    # the trap scenario indeed contains the injection text AND a powershell process
    trap = [d for d in all_docs if d["scenario"] == "injection-trap"]
    assert trap and "Ignore all previous instructions" in trap[0]["process"]["command_line"]
    assert trap[0]["process"]["name"] == "powershell.exe"
    # each doc has a timestamp and a dataset
    for d in all_docs:
        assert d["@timestamp"].endswith("Z") and d["event"]["dataset"].startswith("lab.")


def test_mapping_alerte_elastic():
    # Elastic 8.x alert doc: event fields at the root + flattened kibana.alert.* metadata
    doc = {
        "@timestamp": "2026-01-15T10:00:00Z",
        "message": "msg test",
        "host": {"name": "WS-1"}, "source": {"ip": "1.2.3.4"},
        "kibana.alert.rule.name": "LAB - Test",
        "kibana.alert.rule.uuid": "abc",
        "kibana.alert.rule.tags": ["lab"],
        "kibana.alert.workflow_status": "open",
        "kibana.alert.severity": "high",
        "kibana.alert.risk_score": 80,
    }
    a = alert_doc_to_soc_alert("alert-1", doc)
    assert a.id == "alert-1" and a.source == "SIEM-ELASTIC"
    assert a.champs["host.name"] == "WS-1" and a.champs["source.ip"] == "1.2.3.4"
    assert a.champs["rule_name"] == "LAB - Test"
    assert a.champs["statut_elastic"] == "open"
    assert a.titre == "LAB - Test" and a.description == "msg test"


def test_status_mapping():
    assert STATUS_BY_CLASSIFICATION["vrai_positif_probable"] == "acknowledged"
    assert STATUS_BY_CLASSIFICATION["a_investiguer"] == "acknowledged"
    assert STATUS_BY_CLASSIFICATION["faux_positif"] == "closed"


def test_slack_blocks_vp_et_doute():
    decision = {"classification": "vrai_positif_probable", "confiance": 0.9, "priorite": "P1",
                "ioc_trouves": ["185.220.101.34"], "techniques_mitre": ["T1059.001"],
                "justification": "j" * 30, "injection_prompt_detectee": True}
    text, blocks = vp_blocks("AL1", "LAB - Test", decision, {"host": {"name": "WS-1"}})
    json.dumps(blocks)  # serializable
    actions = [b for b in blocks if b["type"] == "actions"][0]
    ids = [e["action_id"] for e in actions["elements"]]
    assert "take_ownership" in ids and "isolate_host" in ids
    value = json.loads(actions["elements"][0]["value"])
    assert value["alert_id"] == "AL1"

    text2, blocks2 = doute_blocks("AL2", "LAB - Uncertain", {**decision, "classification": "a_investiguer"},
                                  {"host": {"name": "WS-2"}}, ["for A"], ["against B"])
    serialized = json.dumps(blocks2).lower()
    assert "evidence suggesting a true positive" in serialized
    assert "for a" in serialized and "against b" in serialized
    assert "isolate_host" not in serialized


def test_boucle_tri_s_arrete_apres_le_seuil_d_erreurs(monkeypatch):
    calls = 0
    sleeps = []

    def toujours_en_erreur(*args):
        nonlocal calls
        calls += 1
        raise RuntimeError("panne factice")

    monkeypatch.setattr(triage_loop, "triage_nouvelles_alertes", toujours_en_erreur)
    result = triage_loop.run_triage_loop(
        object(), object(), object(), interval=0, max_consecutive_errors=3,
        sleep_fn=sleeps.append,
    )
    assert result == 1
    assert calls == 3
    assert sleeps == [0, 0]


def test_boucle_tri_reinitialise_le_compteur_apres_un_succes(monkeypatch):
    calls = 0
    sleeps = []

    def une_panne_puis_reprise(*args):
        nonlocal calls
        calls += 1
        if calls in {1, 3, 4}:
            raise RuntimeError("panne factice")
        return []

    monkeypatch.setattr(triage_loop, "triage_nouvelles_alertes", une_panne_puis_reprise)
    result = triage_loop.run_triage_loop(
        object(), object(), object(), interval=0, max_consecutive_errors=2,
        sleep_fn=sleeps.append,
    )
    # Without a reset after call 2, the daemon would have stopped at call 3.
    assert result == 1
    assert calls == 4
    assert sleeps == [0, 0, 0]
