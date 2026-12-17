"""Client REST minimal Elasticsearch + Kibana (détection engine) pour le lab."""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

import requests

from . import config


class ElasticLabError(Exception):
    pass


def stable_document_id(doc: dict) -> str:
    """ID déterministe hors timestamp : rejouer un scénario fait un upsert, pas un doublon."""
    core = {key: value for key, value in doc.items() if key != "@timestamp"}
    serialized = json.dumps(core, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:32]


class ElasticClient:
    def __init__(self, es_url: str = config.ES_URL, es_user: str = config.ES_USER,
                 es_password: str = config.ES_PASSWORD,
                 kibana_url: str = config.KIBANA_URL, kibana_user: str = config.KIBANA_USER,
                 kibana_password: str = config.KIBANA_PASSWORD, timeout: int = 30):
        if not es_password:
            raise ElasticLabError("ES_PASSWORD manquant (lab/.env.lab ou env ES_PASSWORD)")
        self.es = es_url.rstrip("/")
        self.kibana = kibana_url.rstrip("/")
        self.es_auth = (es_user, es_password)
        self.kibana_auth = (kibana_user, kibana_password)
        self.timeout = timeout
        self.s = requests.Session()

    # ------------------------------------------------------------ ES brut
    def es_req(self, method: str, path: str, body: Any = None, params: dict | None = None) -> Any:
        r = self.s.request(method, f"{self.es}{path}", auth=self.es_auth, json=body,
                           params=params, timeout=self.timeout)
        if r.status_code >= 400:
            raise ElasticLabError(f"ES {method} {path} -> {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else {}

    # ------------------------------------------------------------ Kibana API (avec kbn-xsrf)
    def kibana_req(self, method: str, path: str, body: Any = None, params: dict | None = None,
                   version: str | None = None) -> Any:
        headers = {"kbn-xsrf": "true", "Content-Type": "application/json"}
        if version:
            headers["version"] = version  # certaines API (notes) exigent l'en-tête de version
        r = self.s.request(method, f"{self.kibana}{path}", auth=self.kibana_auth, json=body,
                           params=params, headers=headers, timeout=self.timeout)
        if r.status_code >= 400:
            raise ElasticLabError(f"Kibana {method} {path} -> {r.status_code}: {r.text[:500]}")
        return r.json() if r.content else {}

    # ------------------------------------------------------------ attente stack
    def wait_es(self, retries: int = 60, delay: float = 5.0) -> dict:
        for _ in range(retries):
            try:
                h = self.es_req("GET", "/_cluster/health")
                if h.get("status") in ("green", "yellow"):
                    return h
            except Exception:
                pass
            time.sleep(delay)
        raise ElasticLabError("Elasticsearch ne répond pas (voir docker compose logs)")

    def create_kibana_user(self) -> None:
        """Crée/met à jour l'utilisateur Kibana dédié (idempotent)."""
        body = {"password": self.kibana_auth[1], "roles": ["kibana_admin"], "enabled": True}
        self.es_req("PUT", f"/_security/user/{self.kibana_auth[0]}", body=body)

    def wait_kibana(self, retries: int = 60, delay: float = 5.0) -> dict:
        for _ in range(retries):
            try:
                st = self.kibana_req("GET", "/api/status")
                overall = st.get("status", {}).get("overall", {})
                # Kibana 8.18 expose "level" ; "state" est conservé pour compatibilité.
                if overall.get("level", overall.get("state")) == "available":
                    return st
            except Exception:
                pass
            time.sleep(delay)
        raise ElasticLabError("Kibana ne répond pas sur /api/status")

    # ------------------------------------------------------------ index logs-lab-*
    def ensure_logs_template(self) -> None:
        """Template de mapping pour logs-lab-* (champs requêtés en keyword)."""
        body = {
            "index_patterns": ["logs-lab-*"],
            # priorité > template built-in 'logs-*-*' (data stream) pour garder des index classiques
            "priority": 500,
            "template": {
                "mappings": {
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "scenario": {"type": "keyword"},
                        "message": {"type": "text"},
                        "event": {"properties": {
                            "dataset": {"type": "keyword"}, "category": {"type": "keyword"},
                            "action": {"type": "keyword"}, "outcome": {"type": "keyword"},
                            "type": {"type": "keyword"}, "severity": {"type": "long"},
                        }},
                        "source": {"properties": {"ip": {"type": "ip"}}},
                        "destination": {"properties": {"ip": {"type": "ip"}, "domain": {"type": "keyword"}}},
                        "dns": {"properties": {"question": {"properties": {"name": {"type": "keyword"}}}}},
                        "process": {"properties": {
                            "name": {"type": "keyword"}, "command_line": {"type": "keyword"},
                            "parent": {"properties": {"name": {"type": "keyword"}}},
                        }},
                        "TargetProcess": {"properties": {"name": {"type": "keyword"}}},
                        "user": {"properties": {"name": {"type": "keyword"}}},
                        "host": {"properties": {"name": {"type": "keyword"}}},
                        "geo": {"properties": {"country_iso_code": {"type": "keyword"}, "country_name": {"type": "keyword"}}},
                        "hash": {"properties": {"sha256": {"type": "keyword"}}},
                    }
                },
            },
        }
        self.es_req("PUT", "/_index_template/logs-lab-template", body=body)

    def ensure_decisions_index(self) -> None:
        body = {"mappings": {"properties": {
            "@timestamp": {"type": "date"},
            "alert_id": {"type": "keyword"},
            "rule_name": {"type": "keyword"},
            "classification": {"type": "keyword"},
            "confiance": {"type": "float"},
            "action_proposee": {"type": "keyword"},
            "nouveau_statut": {"type": "keyword"},
            "injection_prompt_detectee": {"type": "boolean"},
            "ioc_trouves": {"type": "keyword"},
            "techniques_mitre": {"type": "keyword"},
            "justification": {"type": "text"},
            "slack_ts": {"type": "keyword"},
            "slack_channel": {"type": "keyword"},
            "modele": {"type": "keyword"},
            "decision_complete": {"type": "object", "enabled": False},
        }}}
        try:
            self.es_req("PUT", f"/{config.DECISIONS_INDEX}", body=body)
        except ElasticLabError:
            pass  # existe déjà

    # ------------------------------------------------------------ règles de détection
    def list_lab_rules(self) -> list[dict]:
        """Liste les règles taguées 'lab' (via recherche ES dans .kibana? non: via API Kibana _find)."""
        out = self.kibana_req("GET", "/api/detection_engine/rules/_find",
                              params={"page": 1, "per_page": 100, "query": f"tags:{config.RULE_TAG}"})
        return out.get("data", [])

    def delete_rule(self, rule_id: str) -> None:
        # API 2023-10-31: l'id passe en query string, pas dans le path
        self.kibana_req("DELETE", "/api/detection_engine/rules", params={"id": rule_id})

    def create_rule(self, payload: dict) -> dict:
        return self.kibana_req("POST", "/api/detection_engine/rules", body=payload)

    # ------------------------------------------------------------ scénarios: bulk index
    def bulk_index(self, index: str, docs: list[dict]) -> int:
        if not docs:
            return 0
        lines = []
        for d in docs:
            lines.append(json.dumps({"index": {"_index": index, "_id": stable_document_id(d)}}))
            lines.append(json.dumps(d, ensure_ascii=False))
        r = self.s.post(f"{self.es}/_bulk", auth=self.es_auth,
                        data=("\n".join(lines) + "\n").encode("utf-8"),
                        headers={"Content-Type": "application/x-ndjson"}, timeout=self.timeout)
        if r.status_code >= 400:
            raise ElasticLabError(f"bulk -> {r.status_code}: {r.text[:300]}")
        body = r.json()
        self.es_req("POST", f"/{index}/_refresh")
        return len(docs)

    def count_scenario_docs(self) -> int:
        """Nombre de documents de scénario déjà présents (0 si les index n'existent pas)."""
        try:
            result = self.es_req("POST", f"/{config.LOGS_INDEX_PATTERN}/_count",
                                 body={"query": {"match_all": {}}})
            return int(result.get("count", 0))
        except ElasticLabError as exc:
            if "404" in str(exc):
                return 0
            raise

    # ------------------------------------------------------------ alertes (lecture directe ES)
    def find_lab_alerts(self, size: int = 100, statuses: list[str] | None = None) -> list[dict]:
        """Alertes de détection taguées lab. Doc = champs event à la racine + métadonnées aplaties kibana.alert.*."""
        must = [{"term": {"kibana.alert.rule.tags": config.RULE_TAG}}]
        if statuses:
            must.append({"terms": {"kibana.alert.workflow_status": statuses}})
        body = {
            "size": size,
            "sort": [{"@timestamp": "desc"}],
            "query": {"bool": {"must": must}},
        }
        res = self.es_req("POST", f"/{config.ALERTS_INDEX_PATTERN}/_search", body=body)
        return [{"_id": h["_id"], "doc": h["_source"]} for h in res.get("hits", {}).get("hits", [])]

    def count_lab_alerts(self) -> int:
        res = self.es_req("POST", f"/{config.ALERTS_INDEX_PATTERN}/_count",
                          body={"query": {"term": {"kibana.alert.rule.tags": config.RULE_TAG}}})
        return res.get("count", 0)

    # ------------------------------------------------------------ maj statut alerte (API Kibana officielle 8.18)
    def update_alert_status(self, alert_id: str, status: str) -> None:
        """POST /api/detection_engine/signals/status — signal_ids = _id des docs alerte.

        Statuts: open | in_progress | acknowledged | closed.
        """
        self.kibana_req("POST", "/api/detection_engine/signals/status",
                        body={"status": status, "signal_ids": [alert_id]})

    def get_alert_status(self, alert_id: str) -> str | None:
        res = self.es_req("GET", f"/{config.ALERTS_INDEX_ALIAS}/_doc/{alert_id}")
        return res.get("_source", {}).get("kibana.alert.workflow_status")

    # ------------------------------------------------------------ notes de l'alerte (PATCH /api/note, version 2023-10-31)
    def add_alert_note(self, alert_id: str, text: str) -> dict:
        """Ajoute une note à l'alerte de détection (visible dans l'onglet Notes du flyout Kibana)."""
        out = self.kibana_req(
            "PATCH", "/api/note", version="2023-10-31",
            body={"note": {"note": text, "eventId": alert_id, "timelineId": alert_id}},
        )
        persist = out.get("data", {}).get("persistNote", {})
        if persist.get("code") not in (200, None):
            raise ElasticLabError(f"note non persistée: {persist}")
        return persist.get("note", {})

    def get_alert_notes(self, alert_id: str) -> list[dict]:
        out = self.kibana_req("GET", "/api/note", version="2023-10-31",
                              params={"documentIds": alert_id})
        return out.get("notes", [])

    def delete_all_notes(self) -> int:
        """Supprime toutes les notes (reset démo) via l'API Kibana (l'index .kibana_security_solution est restreint)."""
        out = self.kibana_req("GET", "/api/note", version="2023-10-31", params={"perPage": 10000})
        ids = [n["noteId"] for n in out.get("notes", []) if n.get("noteId")]
        if not ids:
            return 0
        self.kibana_req("DELETE", "/api/note", version="2023-10-31", body={"noteIds": ids})
        return len(ids)

    # ------------------------------------------------------------ assignation de l'alerte (signals/assignees)
    def assign_alert(self, alert_id: str, assignee_id: str) -> None:
        """Assigne l'alerte à un utilisateur (ex: 'slack:loic'). Stocké dans kibana.alert.workflow_assignee_ids."""
        self.kibana_req("POST", "/api/detection_engine/signals/assignees",
                        body={"assignees": {"add": [assignee_id], "remove": []}, "ids": [alert_id]})

    def get_alert_assignees(self, alert_id: str) -> list[str]:
        res = self.es_req("GET", f"/{config.ALERTS_INDEX_ALIAS}/_doc/{alert_id}")
        return res.get("_source", {}).get("kibana.alert.workflow_assignee_ids", [])

    # ------------------------------------------------------------ décisions
    def index_decision(self, alert_id: str, payload: dict) -> None:
        self.es_req("PUT", f"/{config.DECISIONS_INDEX}/_doc/{alert_id}", body=payload, params={"refresh": "true"})

    # ------------------------------------------------------------ reset (clean démo)
    def reset_lab_data(self, delete_rules: bool = False) -> dict:
        out = {}
        # 1. alertes de détection (delete-by-query direct sur l'index système du lab)
        res = self.es_req("POST", f"/{config.ALERTS_INDEX_PATTERN}/_delete_by_query",
                          body={"query": {"term": {"kibana.alert.rule.tags": config.RULE_TAG}}},
                          params={"refresh": "true", "conflicts": "proceed"})
        out["alertes_supprimees"] = res.get("deleted", 0)
        # 1b. notes des alertes (via API Kibana: DELETE /api/note — l'index .kibana_security_solution est restreint)
        try:
            out["notes_supprimees"] = self.delete_all_notes()
        except ElasticLabError as e:
            out["notes_supprimees"] = f"err ({str(e)[:60]})"
        # 2. logs scénarios + décisions (noms concrets: ES interdit DELETE wildcard par défaut)
        for pattern in (config.LOGS_INDEX_PATTERN, config.DECISIONS_INDEX):
            try:
                resolved = self.es_req("GET", f"/_resolve/index/{pattern}")
                names = [i["name"] for i in resolved.get("indices", [])]
                if not names:
                    out[f"index_supprime:{pattern}"] = "absent"
                for name in names:
                    self.es_req("DELETE", f"/{name}")
                out[f"index_supprime:{pattern}"] = names or "absent"
            except ElasticLabError as e:
                out[f"index_supprime:{pattern}"] = f"absent ({str(e)[:60]})"
        # 3. règles
        if delete_rules:
            for r in self.list_lab_rules():
                self.delete_rule(r["id"])
            out["regles_supprimees"] = True
        return out
