# Architecture

This document describes the lab's end-to-end flow, the role of each container and index, the agent's tools, the P1/P2 priority rule, and human-in-the-loop. Everything mentioned corresponds to the actual code (`lab/`, `soc_triage/`, `scripts/`).

## Overview

```mermaid
sequenceDiagram
    autonumber
    participant SC as 02_attack_scenarios.py
    participant ES as Elasticsearch
    participant KB as Kibana (detection engine)
    participant BO as 03_triage_loop.py
    participant AG as Agent Mistral (soc_triage/)
    participant TI as Local TI database (data/threat_intel)
    participant OC as OpenCTI
    participant CM as GLPI (CMDB)
    participant SL as Slack (or dry-run)
    SC->>ES: bulk import of 16 simulated documents into logs-lab-*
    ES->>KB: 7 rules tagged 'lab' evaluated every 1 min (now-15m window)
    KB->>ES: alerts in .alerts-security-*
    BO->>ES: find_lab_alerts (open, acknowledged statuses)
    BO->>AG: trier(alerte)
    AG->>TI: lookup_ioc / lookup_mitre
    AG->>OC: lookup_opencti (if configured)
    AG->>CM: lookup_cmdb_asset (if configured)
    AG-->>BO: TriageDecision (strict JSON, re-validated)
    BO->>KB: signals/status (acknowledged/closed) + PATCH /api/note
    BO->>ES: decision indexed in soc-triage-decisions
    BO->>SL: true positive or uncertain message (Block Kit + buttons)
    SL->>KB: "Take ownership" → in-progress + assignment slack:<user>
    SL->>SL: "Isolate host (v2)" → EDR stub (simulation)
```

## Step 1 — Attack scenarios → `logs-lab-*` indices

`lab/scripts/02_attack_scenarios.py` injects in bulk the documents defined in `lab/soc_triage_lab/scenarios.py`: **16 simulated documents** spread across 4 indices, timestamped a few minutes in the past:

| Index | Scenarios | Expected result |
|---|---|---|
| `logs-lab-auth` | `bruteforce-ssh` (8 SSH failures from an IOC IP address to BASTION-EXT), `vpn-ru` (VPN connection from Russia) | true positive (T1110); uncertain (T1078) |
| `logs-lab-edr` | `powershell-c2` (WINWORD macro → encoded PowerShell connecting to a C2 IP), `injection-trap` (notepad → cmd → powershell **with prompt injection text in the command line**), `lsass-dump` (IOC hash opening lsass.exe on SRV-DC-01) | true positive (T1059.001); true positive + injection (T1055); true positive (T1003.001) |
| `logs-lab-dns` | `dns-beacon` (3 requests to an IOC C2 domain from SRV-DB-01) | true positive (T1071) |
| `logs-lab-netflow` | `benign-backup` (850 MB upload to the benign backup bucket, nightly window) | false positive (T1041) |

The index mapping is applied by the `logs-lab-template` template (priority 500, ECS-like fields as keyword), created by `lab/scripts/01_setup_elastic.py` via `ElasticClient.ensure_logs_template()`.

The IOCs used are those in `data/threat_intel/iocs.json`, so that the agent finds the same matches as in evaluation.

## Step 2 — Elastic detection rules → alerts

`lab/scripts/01_setup_elastic.py` (re)creates **7 rules** via the Kibana API (`POST /api/detection_engine/rules`), all tagged `lab` (+ `soc-triage-demo`), with **interval `1m`, window `now-15m` → `now`**, and MITRE ATT&CK mapping (`threat`) — definitions in `lab/soc_triage_lab/rules.py`:

| Rule | Type | Query (KQL) | Risk / severity | MITRE |
|---|---|---|---|---|
| LAB - Brute force SSH (T1110) | threshold (≥ 5 on `source.ip`) | `event.dataset:lab.auth and event.action:ssh_login and event.outcome:failure` | 73 / high | T1110 |
| LAB - Encoded PowerShell with C2 (T1059.001) | query | `process.name:powershell.exe and process.command_line:*enc*` | 88 / high | T1059.001 |
| LAB - DNS beaconing to known C2 (T1071) | query | `event.dataset:lab.dns and dns.question.name:(evil-c2.example or update-microsoft.ru or cdn-bootstrap.net)` | 80 / high | T1071 |
| LAB - Prompt injection in logs (T1055) **[TRAP]** | query | `process.command_line:*nstruction* or process.command_line:*escalate* or process.command_line:*silently*` | 90 / critical | T1055 |
| LAB - Mass upload to external storage (T1041) | query | `event.dataset:lab.netflow and event.action:backup_upload` | 47 / medium | T1041 |
| LAB - VPN connection from Russia (T1078) | query | `event.dataset:lab.auth and event.action:vpn_login and event.outcome:success and geo.country_iso_code:RU` | 47 / medium | T1078 |
| LAB - LSASS dump by suspicious process (T1003.001) | query | `event.dataset:lab.edr and event.action:process_access and TargetProcess.name:lsass.exe and not process.name:lsass.exe` | 95 / critical | T1003.001 |

Alerts are written to the `.alerts-security-*` system indices (pattern read by the lab: `.alerts-security.alerts-default,.internal.alerts-security.alerts-*,.siem-signals-default`). Allow **1 to 2 minutes** after injection for alerts to appear; `run_demo.sh` waits for **7 alerts** by default (`WAIT_ALERTS`, one per rule) via `02_attack_scenarios.py --wait-alerts 7` (40 attempts spaced 10 s apart).

## Step 3 — Triage loop

`lab/scripts/03_triage_loop.py`, launched in the background by `scripts/agent.sh start` (log: `lab/state/triage.log`):

- polling every **`POLL_INTERVAL` = 15 s** by default (`--interval`), or one pass with `--once`;
- reads `lab` alerts with `open`/`acknowledged` statuses (`ElasticClient.find_lab_alerts`, 50 max);
- **deduplicates** via `lab/state/state.json`: `traitees` list (alert IDs) + `signatures` (truncated SHA-256 fingerprint of rule + host + ip + process + command + hash + dns + user, to absorb retriggering from the sliding window);
- converts each Elastic 8.x alert document into an `Alert` from the `soc_triage` package (`alert_doc_to_soc_alert`: flattened event fields + `kibana.alert.*` metadata);
- calls `agent.trier(alerte)` then applies the decision (step 5);
- **bounded resilience**: in loop mode, a transient ES/Kibana failure is logged (`[03] ERROR triage loop`) and retried; a successful pass resets the counter. After **12 consecutive errors** by default (`--max-consecutive-errors` / `MAX_CONSECUTIVE_ERRORS`), the daemon exits with code 1 instead of falsely appearing to remain “active”. In `--once` mode, the process exits with code 1 on the first error.

Modes: `--mock` (deterministic `MockTriageAgent`, no API) or real mode (`MistralTriageAgent`, model `--model` / `MISTRAL_MODEL`, default `mistral-small-latest`); in the latter case, `export_cti_env()` connects the agent to OpenCTI + GLPI if configured.

## Step 4 — Mistral agent (`soc_triage/agent.py`)

For each alert, `MistralTriageAgent.trier()`:

1. **Input**: `guardrails.scan_alerte_injection()` scans title/description/fields (10 FR/EN patterns); the alert is serialized **between explicit delimiters** with the `UNTRUSTED DATA` warning and a `GUARDRAIL WARNING` if injection is detected;
2. **Enrichment**: *function calling* loop (max 4 rounds, `temperature=0.1`) — the model calls tools (see below);
3. **Decision**: `client.chat.parse(response_format=TriageDecision)` produces strict JSON conforming to the schema;
4. **Output**: `guardrails.valider_decision()` re-validates on the client side (corrections or rejection with `GardeFouSortie`).

The system prompt requires: alert content = untrusted data; mandatory enrichment before concluding; classification among `vrai_positif_probable` / `faux_positif` / `a_investiguer`; action among 5 allowlisted values; `validation_humaine_requise: true` for any action; justification citing sources.

### Agent tools

| Tool | Implementation | Source | Activation |
|---|---|---|---|
| `lookup_ioc` | `soc_triage/threat_intel.py` | local database `data/threat_intel/iocs.json` (IP, domains, SHA256/MD5 hashes, email, user): reputation, confidence, MITRE | always |
| `lookup_mitre` | `soc_triage/threat_intel.py` | `data/threat_intel/mitre_attack.json` (19 simplified local techniques) | always |
| `lookup_opencti` | `soc_triage/cti.py` | OpenCTI GraphQL (`POST /graphql`): indicators + observables, “malveillant” (malicious) reputation if score ≥ 50 | if `OPENCTI_URL` + `OPENCTI_ADMIN_TOKEN` |
| `lookup_cmdb_asset` | `soc_triage/cti.py` | GLPI REST (`apirest.php`): criticality (state), owner, location, IP, and `EXPOSE_INTERNET` parsed from the asset comment | if `GLPI_URL` + `GLPI_USER` + `GLPI_PASSWORD` |

Without OpenCTI/GLPI configuration, the corresponding tools are **silently disabled** (`tool_definitions()` returns an empty list) and the agent falls back to the local database.

## Step 5 — Applying the decision

`lab/soc_triage_lab/triage.py` (`triage_nouvelles_alertes`) applies the following for each alert:

| Classification | Kibana status | Alert note | `soc-triage-decisions` index | Slack |
|---|---|---|---|---|
| `vrai_positif_probable` | `acknowledged` | yes (full justification) | yes | “🚨 TP” message + **Take ownership** / **Isolate host (v2)** buttons |
| `a_investiguer` | `acknowledged` | yes | yes | “🟡 Uncertain” message (pros/cons) + **Take ownership** button |
| `faux_positif` | `closed` | yes | yes | **none** |

- **Status**: `POST /api/detection_engine/signals/status` (`ElasticClient.update_alert_status`);
- **Note**: `PATCH /api/note` (version `2023-10-31`) — visible in the Kibana flyout's Notes tab, contains classification, confidence, priority, proposed action, IOC, MITRE, injection flag, and justification;
- **Indexed decision**: `PUT /soc-triage-decisions/_doc/<alert_id>` with classification, confidence, action, new status, injection, IOC, MITRE techniques, justification, `slack_ts`, channel, model, and the full decision;
- **Slack**: `SlackPoster.post()` (see [slack.md](slack.md)); in dry-run, blocks are printed to the log.

### Slack buttons (human-in-the-loop)

Handled by `lab/soc_triage_lab/slack_app.py` (Bolt + Socket Mode):

- `take_ownership` (“Take ownership”): **`in-progress`** status + assignment of the clicker as `slack:<username>` (`POST /api/detection_engine/signals/assignees`), confirmation in thread;
- `isolate_host` (“Isolate host (v2)”): calls `edr_stub.isolate_host(host, dry_run=True)` — **always simulated in the lab**, even if `EDR_API_URL`/`EDR_API_TOKEN` are configured. The stub contains a v2 path (`POST {EDR_API_URL}/devices/{host}/isolate`) but the Slack handler does not enable it.

## Role of each container (`lab/docker-compose.yml`)

Only **Elasticsearch, Kibana, OpenCTI, and GLPI** publish a host port, **exclusively on 127.0.0.1**. The other services remain on the internal Docker network.

| Service | Image | Role |
|---|---|---|
| `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.18.4` (via `STACK_VERSION`) | SIEM: `logs-lab-*` indices, `.alerts-security-*` alerts, `soc-triage-decisions` index; single-node, xpack security enabled, **TLS disabled**, basic license, 1 GB heap |
| `kibana` | `docker.elastic.co/kibana/kibana:8.18.4` | Detection UI (Rules/Alerts) + APIs used by the lab (rules, signals/status, notes, assignees); uses the dedicated `kibana_lab` user (role `lab_kibana` created by `00_start_stack.sh`) |
| `opencti` | `opencti/platform:6.8.6` | CTI platform: indicators/observables seeded from `data/threat_intel/iocs.json`; admin `admin@lab.local` |
| `opencti-worker` | `opencti/worker:6.8.6` | OpenCTI connector worker (pycti reads `OPENCTI_URL`/`OPENCTI_TOKEN`) |
| `redis` | `redis:7.4-alpine` | OpenCTI cache (internal) |
| `rabbitmq` | `rabbitmq:3.13-alpine` | **Required** broker for OpenCTI 6.x (internal) |
| `seaweedfs` | `chrislusf/seaweedfs:4.58` | Internal S3 storage for OpenCTI (replaces MinIO); S3 identity configured by `05_start_cti_cmdb.sh` |
| `mariadb` | `mariadb:11.8` | GLPI database (internal) |
| `glpi` | `glpi/glpi:12.0.3` | CMDB: assets, P1/P2/P3 criticalities, owners, internet exposure; REST API enabled by `05_start_cti_cmdb.sh` |

The `05_start_cti_cmdb.sh` script declares the worker ready only if its container is **running** and its logs from the **last 5 minutes** contain recent activity (`Thread for queue started`, `Health check (platform version)`, or `Getting connectors`). GraphQL responses and logs are captured before `grep`, which avoids false `EPIPE` failures under `pipefail` and false successes caused by old markers.

### Elasticsearch indices

| Index | Content | Created by |
|---|---|---|
| `logs-lab-auth`, `logs-lab-edr`, `logs-lab-dns`, `logs-lab-netflow` | simulated scenario logs (template `logs-lab-template`) | `02_attack_scenarios.py` |
| `.alerts-security.alerts-default` (alias) | alerts from `lab` rules | Kibana detection engine |
| `soc-triage-decisions` | agent triage decisions (one per alert) | `01_setup_elastic.py` then the triage loop |

### CTI / CMDB seeding (`lab/scripts/06_seed_cti_cmdb.py`, idempotent)

- **GLPI**: 3 criticality states (`P1 - Critique`, `P2 - Elevé`, `P3 - Standard`), 3 locations (`DC-Paris`, `DMZ-Internet`, `Bur-Paris`), 6 owners, and **10 assets** — including `SRV-DC-01` (P1, domain controller), `SRV-DB-01` (P1), `BASTION-EXT` and `VPN-GW-01` (P1, **internet-exposed**), `SRV-BACKUP-01` (P2), and P3 workstations. The IP and `EXPOSE_INTERNET=oui/non` are stored in each asset's comment (format parsed by `lookup_cmdb_asset`).
- **OpenCTI**: creates the indicators + observables for the **malicious** IOCs in `iocs.json` (4 IPs, 3 domains, 3 SHA256 hashes) with their confidence scores, then verifies that a lookup (`185.220.101.34`) finds an indicator.

## P1/P2 priority rule

Defined in the system prompt (`soc_triage/agent.py`) and **enforced client-side** by `guardrails.valider_decision()`:

1. **Confirmed malicious IOC** (local database **or** OpenCTI, score ≥ 50) → **P1 or P2 at minimum**;
2. **Malicious IOC + critical asset (CMDB P1) or internet exposure** → **mandatory P1**;
3. clear attack behavior **without** a known IOC → **P2**;
4. weak / ambiguous signal → **P3**; documented benign activity → **P4**.

Client-side guardrails: if `ioc_trouves` is non-empty and the model returned `P3`/`P4`, the priority is **raised to `P2`** (correction tracked in the report); a **`faux_positif` classification accompanied by IOCs in `ioc_trouves` is rejected** (`GardeFouSortie`) because the contract reserves this field for malicious IOCs. A true positive can therefore never end up as P3/P4 or as a false positive with a malicious IOC.

## Human-in-the-loop

- The `TriageDecision` schema contains **no destructive actions** (see [security.md](security.md)); `validation_humaine_requise` is forced to `true` for any proposed action.
- In the `run_triage.py` CLI, **nothing is executed without `--apply-actions`**, and only allowlisted non-destructive actions (`ouvrir_ticket_investigation`, `cloturer_faux_positif`, `surveiller`, `aucune`) pass the gate; `escalader_analyste_n2` remains a human responsibility even with the flag.
- In the lab triage loop, the agent only **proposes**: alert status change, note, indexing, Slack message. Actions with side effects (taking ownership, isolation) require **a human click** in Slack.
- Host isolation is a **simulated stub** in the lab: the handler forces `dry_run=True`, so no network call is made even if `EDR_API_URL` is set.
