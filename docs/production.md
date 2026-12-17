# Moving to production (on-premise)

This document distinguishes **what the lab demonstrates** from **what would need to be built** for an on-premise production deployment. Nothing in the “production” section is implemented in this repository: it is a roadmap, not documentation of existing features.

Guiding principle: the lab proves the **bounded triage chain** (detection → enrichment → strict JSON decision → proposal → human validation). Production adds operational guarantees: confidentiality, integrity, availability, auditability.

## Lab → production comparison

| Domain | Lab (current state) | On-premise production (to be built) |
|---|---|---|
| **TLS / encryption** | TLS disabled on Elasticsearch and between containers; plain HTTP on 127.0.0.1 | TLS everywhere (ES, Kibana, OpenCTI, GLPI, RabbitMQ), internal certificates (corporate PKI), mTLS between services, HSTS on UIs |
| **Secrets** | `.env` / `.env.lab` / `.env.slack` files in plaintext, chmod 600, generated locally | **secrets manager** (Vault or equivalent) with automated rotation, runtime injection, and no plaintext secrets on disk; scheduled Mistral/Slack token rotation |
| **RBAC / identities** | `elastic` superuser account in scripts, overly broad `lab_kibana` role, single OpenCTI admin, unrestricted GLPI API client | dedicated **least-privilege** roles per service and use case (alert reading, status writing, notes), SSO/LDAP/SAML, named service accounts, periodic access reviews, admin access logging |
| **CTI feeds** | fictitious local database `data/threat_intel/*.json` + manual OpenCTI seeding | **real** connectors: STIX/TAXII feeds, MISP, corporate OpenCTI, ThreatFox/etc., scheduled synchronization, scoring and lifetimes (TLP, valid_until), replacement of the simplified local MITRE subset with the official STIX bundle |
| **CMDB** | GLPI seeded with 10 fictitious assets; IP and `EXPOSE_INTERNET` parsed **from the asset comment** | organization's real CMDB, **normalized** fields (no free-text parsing), continuous synchronization, business criticality validated by asset owners |
| **EDR / actions with side effects** | `edr_stub.isolate_host()` called with forced `dry_run=True` = **always simulated** in the lab; Slack “Isolate” button with no real effect | real EDR connector (CrowdStrike/SentinelOne/Defender…) behind a **human approval queue** (dual validation for any destructive action), immutable audit log, rollback capability |
| **Queue / reliability** | polling every 15 s + deduplication in `lab/state/state.json` (local file) | **durable queue** (Kafka/RabbitMQ) between detection and triage, idempotent consumer, retry with backoff, dead-letter queue, incident recovery without loss or duplicates |
| **Observability** | log files `lab/state/*.log`, `bash scripts/compose.sh logs` | centralized metrics + traces (OpenTelemetry/Prometheus/Grafana), alerting **on the agent itself** (latency, error rate, classification drift, token cost), operational dashboards |
| **High availability** | single-node Elasticsearch, `docker compose` on one machine, no failover | multi-node ES cluster, replicated Kibana/OpenCTI/GLPI behind a reverse proxy, backed-up and tested databases (restore drills), disaster recovery plan |
| **Human review** | Slack buttons + `--apply-actions` gate; forced `validation_humaine_requise` | **formal** validation workflow (analyst/lead roles, 4-eyes principle for actions with side effects), traceability of who approved what and when, triage quality metrics (precision/recall tracked over time, error review) |
| **Model / confidentiality** | Mistral cloud API (`https://api.mistral.ai`), fictitious data | internal gateway via `MISTRAL_BASE_URL` (the code already supports this), or an on-premise hosted model; data policy: minimization, alert pseudonymization before sending, non-retention agreement |
| **Network** | everything bound to 127.0.0.1, default ports | segmentation (SOC VLAN), east-west filtering, egress allowlist for the agent, no direct UI exposure |
| **Data** | fictitious events/assets; some public IOCs cited as test data, never contacted | classified real data; comply with GDPR and internal policies on security logs |

## What can be reused as is

- the **output contract** `TriageDecision` and guardrails (`soc_triage/guardrails.py`, `schemas.py`): strict schema, action denylist, human gate — to be preserved and extended (e.g., organization-specific priority policy);
- the **tools** `lookup_ioc` / `lookup_mitre` / `lookup_opencti` / `lookup_cmdb_asset`: their signatures are stable; only the underlying implementation changes (real feeds, real CMDB);
- the **decision loop**: enrich → decide with strict JSON → propose → obtain validation;
- the **tests** as a regression safety net (to be supplemented with integration tests on the production stack).

## What must not be reused as is

- secrets in local files and superuser accounts in scripts;
- parsing the GLPI comment for `EXPOSE_INTERNET`;
- the EDR stub connected directly to a production EDR without an approval gate;
- sending real alert content to a cloud API without legal and technical review;
- the absence of a durable queue, observability, and HA.

## Recommended approach

1. **Read-only pilot**: connect the agent to real alerts **without any actions with side effects** (statuses, notes, and Slack messages only), measure precision/recall and injection detection on an in-house labeled dataset (method in [evaluation.md](evaluation.md)).
2. **Harden the platform**: TLS, secrets manager, RBAC, logging — before any real data.
3. **Add actions with side effects one by one**, each behind human approval and auditing, starting with the least risky.
4. **Industrialize**: durable queue, observability, HA, disaster recovery, and documented formal human review.
