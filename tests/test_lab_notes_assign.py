"""Tests des améliorations: notes d'alerte (PATCH /api/note) et assignation (signals/assignees)."""
import sys
from pathlib import Path

import pytest

LAB = Path(__file__).resolve().parent.parent / "lab"
sys.path.insert(0, str(LAB))
sys.path.insert(0, str(LAB.parent))

from soc_triage_lab.elastic import ElasticClient


class _Fake(ElasticClient):
    def __init__(self):
        self.calls = []
        # ne pas toucher au réseau

    def kibana_req(self, method, path, body=None, params=None, version=None):
        self.calls.append((method, path, body, params, version))
        if path == "/api/note" and method == "PATCH":
            return {"data": {"persistNote": {"code": 200, "note": {"noteId": "n1"}}}}
        if path == "/api/note" and method == "GET":
            return {"notes": [{"noteId": "n1", "note": "x"}]}
        if path == "/api/detection_engine/signals/assignees":
            return {"updated": 1}
        return {}

    def es_req(self, method, path, body=None, params=None):
        if "_doc/" in path:
            return {"_source": {"kibana.alert.workflow_assignee_ids": ["slack:loic"]}}
        return {}


def test_add_alert_note_forme_api():
    es = _Fake()
    es.add_alert_note("ALERT123", "justification de l'agent…")
    method, path, body, params, version = es.calls[-1]
    assert method == "PATCH" and path == "/api/note"
    assert version == "2023-10-31"
    note = body["note"]
    assert note["note"] == "justification de l'agent…"
    assert note["eventId"] == "ALERT123" and note["timelineId"] == "ALERT123"


def test_get_alert_notes():
    es = _Fake()
    assert es.get_alert_notes("ALERT123") == [{"noteId": "n1", "note": "x"}]


def test_assign_alert_forme_api():
    es = _Fake()
    es.assign_alert("ALERT123", "slack:loic")
    method, path, body, params, version = es.calls[-1]
    assert method == "POST" and path == "/api/detection_engine/signals/assignees"
    assert body == {"assignees": {"add": ["slack:loic"], "remove": []}, "ids": ["ALERT123"]}


def test_get_alert_assignees():
    es = _Fake()
    assert es.get_alert_assignees("ALERT123") == ["slack:loic"]


def test_take_ownership_assigne_le_user_slack():
    """Le handler 'Prendre en charge' doit passer in-progress + assigner l'alerte au user Slack."""
    from soc_triage_lab.slack_app import handle_action
    from soc_triage_lab.slack_client import SlackPoster

    class _ES(_Fake):
        def update_alert_status(self, alert_id, status):
            self.calls.append(("STATUS", alert_id, status, None, None))

    es = _ES()
    slack = SlackPoster(dry_run=True)
    msg = handle_action("take_ownership", {"alert_id": "ALERT123", "host": "SRV-DC-01"}, es,
                        slack, slack_user={"id": "U123", "username": "loic"})
    assert ("STATUS", "ALERT123", "in-progress", None, None) in es.calls
    assert any(c[1] == "/api/detection_engine/signals/assignees" and
               c[2]["assignees"]["add"] == ["slack:loic"] for c in es.calls)
    assert "slack:loic" in msg and "in-progress" in msg
