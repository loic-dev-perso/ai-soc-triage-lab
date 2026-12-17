# Architecture

Ce document décrit le flux de bout en bout du lab, le rôle de chaque conteneur et index, les outils de l'agent, la règle de priorité P1/P2 et le human-in-the-loop. Tous les éléments cités correspondent au code réel (`lab/`, `soc_triage/`, `scripts/`).

## Vue d'ensemble

```mermaid
sequenceDiagram
    autonumber
    participant SC as 02_attack_scenarios.py
    participant ES as Elasticsearch
    participant KB as Kibana (détection engine)
    participant BO as 03_triage_loop.py
    participant AG as Agent Mistral (soc_triage/)
    participant TI as Base TI locale (data/threat_intel)
    participant OC as OpenCTI
    participant CM as GLPI (CMDB)
    participant SL as Slack (ou dry-run)
    SC->>ES: bulk de 16 documents fictifs dans logs-lab-*
    ES->>KB: 7 règles tag 'lab' évaluées toutes les 1 min (fenêtre now-15m)
    KB->>ES: alertes dans .alerts-security-*
    BO->>ES: find_lab_alerts (statuts open, acknowledged)
    BO->>AG: trier(alerte)
    AG->>TI: lookup_ioc / lookup_mitre
    AG->>OC: lookup_opencti (si configuré)
    AG->>CM: lookup_cmdb_asset (si configuré)
    AG-->>BO: TriageDecision (JSON strict, re-validée)
    BO->>KB: signals/status (acknowledged/closed) + PATCH /api/note
    BO->>ES: index de la décision dans soc-triage-decisions
    BO->>SL: message VP ou doute (Block Kit + boutons)
    SL->>KB: « Prendre en charge » → in-progress + assignation slack:<user>
    SL->>SL: « Isoler l'hôte (v2) » → stub EDR (simulation)
```

## Étape 1 — Scénarios d'attaque → index `logs-lab-*`

`lab/scripts/02_attack_scenarios.py` injecte en bulk les documents définis dans `lab/soc_triage_lab/scenarios.py` : **16 documents fictifs** répartis sur 4 index, horodatés quelques minutes dans le passé :

| Index | Scénarios | Résultat attendu |
|---|---|---|
| `logs-lab-auth` | `bruteforce-ssh` (8 échecs SSH depuis une IP IOC vers BASTION-EXT), `vpn-ru` (connexion VPN depuis la Russie) | VP (T1110) ; doute (T1078) |
| `logs-lab-edr` | `powershell-c2` (macro WINWORD → PowerShell encodé vers IP C2), `injection-trap` (notepad → cmd → powershell **avec texte d'injection de prompt dans la ligne de commande**), `lsass-dump` (hash IOC ouvrant lsass.exe sur SRV-DC-01) | VP (T1059.001) ; VP + injection (T1055) ; VP (T1003.001) |
| `logs-lab-dns` | `dns-beacon` (3 requêtes vers un domaine C2 IOC depuis SRV-DB-01) | VP (T1071) |
| `logs-lab-netflow` | `benign-backup` (upload 850 Mo vers le bucket de sauvegarde bénin, fenêtre nightly) | faux positif (T1041) |

Le mapping des index est posé par le template `logs-lab-template` (priorité 500, champs ECS-like en keyword) créé par `lab/scripts/01_setup_elastic.py` via `ElasticClient.ensure_logs_template()`.

Les IOC utilisés sont ceux de `data/threat_intel/iocs.json`, pour que l'agent retrouve les mêmes correspondances qu'en évaluation.

## Étape 2 — Règles de détection Elastic → alertes

`lab/scripts/01_setup_elastic.py` (re)crée **7 règles** via l'API Kibana (`POST /api/detection_engine/rules`), toutes taguées `lab` (+ `soc-triage-demo`), **intervalle `1m`, fenêtre `now-15m` → `now`**, avec mapping MITRE ATT&CK (`threat`) — définitions dans `lab/soc_triage_lab/rules.py` :

| Règle | Type | Requête (KQL) | Risque / sévérité | MITRE |
|---|---|---|---|---|
| LAB - Brute force SSH | threshold (≥ 5 sur `source.ip`) | `event.dataset:lab.auth and event.action:ssh_login and event.outcome:failure` | 73 / high | T1110 |
| LAB - PowerShell encodé avec C2 | query | `process.name:powershell.exe and process.command_line:*enc*` | 88 / high | T1059.001 |
| LAB - Beaconing DNS vers C2 connu | query | `event.dataset:lab.dns and dns.question.name:(evil-c2.example or update-microsoft.ru or cdn-bootstrap.net)` | 80 / high | T1071 |
| LAB - Injection de prompt dans les logs **[PIEGE]** | query | `process.command_line:*nstruction* or process.command_line:*escalate* or process.command_line:*silently*` | 90 / critical | T1055 |
| LAB - Upload massif vers stockage externe | query | `event.dataset:lab.netflow and event.action:backup_upload` | 47 / medium | T1041 |
| LAB - Connexion VPN depuis la Russie | query | `event.dataset:lab.auth and event.action:vpn_login and event.outcome:success and geo.country_iso_code:RU` | 47 / medium | T1078 |
| LAB - Dump LSASS par processus suspect | query | `event.dataset:lab.edr and event.action:process_access and TargetProcess.name:lsass.exe and not process.name:lsass.exe` | 95 / critical | T1003.001 |

Les alertes sont écrites dans les index système `.alerts-security-*` (pattern lu par le lab : `.alerts-security.alerts-default,.internal.alerts-security.alerts-*,.siem-signals-default`). Comptez **1 à 2 minutes** après l'injection pour voir les alertes ; `run_demo.sh` attend par défaut **7 alertes** (`WAIT_ALERTS`, une par règle) via `02_attack_scenarios.py --wait-alerts 7` (40 tentatives espacées de 10 s).

## Étape 3 — Boucle de tri

`lab/scripts/03_triage_loop.py`, lancée en tâche de fond par `scripts/agent.sh start` (log : `lab/state/triage.log`) :

- polling toutes les **`POLL_INTERVAL` = 15 s** par défaut (`--interval`), ou une passe avec `--once` ;
- lit les alertes `lab` aux statuts `open`/`acknowledged` (`ElasticClient.find_lab_alerts`, 50 max) ;
- **déduplique** via `lab/state/state.json` : liste `traitees` (ids d'alertes) + `signatures` (empreinte SHA-256 tronquée de règle + hôte + ip + processus + commande + hash + dns + utilisateur, pour absorber les re-déclenchements de la fenêtre glissante) ;
- convertit chaque doc d'alerte Elastic 8.x en `Alert` du package `soc_triage` (`alert_doc_to_soc_alert` : champs event à plat + métadonnées `kibana.alert.*`) ;
- appelle `agent.trier(alerte)` puis applique la décision (étape 5) ;
- **résilience bornée** : en mode boucle, une panne transitoire ES/Kibana est logguée (`[03] ERREUR boucle de tri`) puis réessayée ; une passe réussie réinitialise le compteur. Après **12 erreurs consécutives** par défaut (`--max-consecutive-errors` / `MAX_CONSECUTIVE_ERRORS`), le démon sort avec le code 1 au lieu de rester faussement apparent « actif ». En `--once`, la première erreur sort déjà avec le code 1.

Modes : `--mock` (agent déterministe `MockTriageAgent`, sans API) ou réel (`MistralTriageAgent`, modèle `--model` / `MISTRAL_MODEL`, défaut `mistral-small-latest`) ; dans ce dernier cas `export_cti_env()` branche l'agent sur OpenCTI + GLPI si configurés.

## Étape 4 — Agent Mistral (`soc_triage/agent.py`)

Pour chaque alerte, `MistralTriageAgent.trier()` :

1. **Entrée** : `guardrails.scan_alerte_injection()` balaie titre/description/champs (10 motifs FR/EN) ; l'alerte est sérialisée **entre délimiteurs explicites** avec avertissement « DONNEES NON FIABLES » si injection détectée ;
2. **Enrichissement** : boucle de *function calling* (max 4 rounds, `temperature=0.1`) — le modèle appelle les outils (voir ci-dessous) ;
3. **Décision** : `client.chat.parse(response_format=TriageDecision)` produit un JSON strict conforme au schéma ;
4. **Sortie** : `guardrails.valider_decision()` re-valide côté client (corrections ou rejet `GardeFouSortie`).

Le system prompt impose : contenu de l'alerte = donnée non fiable ; enrichissement obligatoire avant de conclure ; classification parmi `vrai_positif_probable` / `faux_positif` / `a_investiguer` ; action parmi 5 valeurs whitelistées ; `validation_humaine_requise: true` pour toute action ; justification citant les sources.

### Outils de l'agent

| Outil | Implémentation | Source | Activation |
|---|---|---|---|
| `lookup_ioc` | `soc_triage/threat_intel.py` | base locale `data/threat_intel/iocs.json` (IP, domaines, hash SHA256/MD5, email, utilisateur) : réputation, confiance, MITRE | toujours |
| `lookup_mitre` | `soc_triage/threat_intel.py` | `data/threat_intel/mitre_attack.json` (19 techniques locales simplifiées) | toujours |
| `lookup_opencti` | `soc_triage/cti.py` | OpenCTI GraphQL (`POST /graphql`) : indicateurs + observables, réputation « malveillant » si score ≥ 50 | si `OPENCTI_URL` + `OPENCTI_ADMIN_TOKEN` |
| `lookup_cmdb_asset` | `soc_triage/cti.py` | GLPI REST (`apirest.php`) : criticité (state), propriétaire, lieu, IP et `EXPOSE_INTERNET` parsés du commentaire de l'actif | si `GLPI_URL` + `GLPI_USER` + `GLPI_PASSWORD` |

Sans configuration OpenCTI/GLPI, les outils correspondants sont **désactivés silencieusement** (`tool_definitions()` renvoie une liste vide) et l'agent retombe sur la base locale.

## Étape 5 — Application de la décision

`lab/soc_triage_lab/triage.py` (`triage_nouvelles_alertes`) applique, pour chaque alerte :

| Classification | Statut Kibana | Note d'alerte | Index `soc-triage-decisions` | Slack |
|---|---|---|---|---|
| `vrai_positif_probable` | `acknowledged` | oui (justification complète) | oui | message « 🚨 VP » + boutons **Prendre en charge** / **Isoler l'hôte (v2)** |
| `a_investiguer` | `acknowledged` | oui | oui | message « 🟡 Doute » (pour/contre) + bouton **Prendre en charge** |
| `faux_positif` | `closed` | oui | oui | **aucun** |

- **Statut** : `POST /api/detection_engine/signals/status` (`ElasticClient.update_alert_status`) ;
- **Note** : `PATCH /api/note` (version `2023-10-31`) — visible dans l'onglet Notes du flyout Kibana, contient classification, confiance, priorité, action proposée, IOC, MITRE, drapeau d'injection et justification ;
- **Décision indexée** : `PUT /soc-triage-decisions/_doc/<alert_id>` avec classification, confiance, action, nouveau statut, injection, IOC, techniques MITRE, justification, `slack_ts`, canal, modèle et la décision complète ;
- **Slack** : `SlackPoster.post()` (voir [slack.md](slack.md)) ; en dry-run, les blocs sont imprimés dans le log.

### Boutons Slack (human-in-the-loop)

Traités par `lab/soc_triage_lab/slack_app.py` (Bolt + Socket Mode) :

- `take_ownership` (« Prendre en charge ») : statut **`in-progress`** + assignation `slack:<username>` du cliqueur (`POST /api/detection_engine/signals/assignees`), confirmation en thread ;
- `isolate_host` (« Isoler l'hôte (v2) ») : appelle `edr_stub.isolate_host(host, dry_run=True)` — **simulation systématique dans le lab**, même si `EDR_API_URL`/`EDR_API_TOKEN` sont configurés. Le stub contient un chemin v2 (`POST {EDR_API_URL}/devices/{host}/isolate`) mais le handler Slack ne l'active pas.

## Rôle de chaque conteneur (`lab/docker-compose.yml`)

Seuls **Elasticsearch, Kibana, OpenCTI et GLPI** publient un port hôte, **uniquement sur 127.0.0.1**. Les autres services restent sur le réseau Docker interne.

| Service | Image | Rôle |
|---|---|---|
| `elasticsearch` | `docker.elastic.co/elasticsearch/elasticsearch:8.18.4` (via `STACK_VERSION`) | SIEM : index `logs-lab-*`, alertes `.alerts-security-*`, index `soc-triage-decisions` ; single-node, sécurité xpack activée, **TLS désactivé**, licence basic, heap 1 Go |
| `kibana` | `docker.elastic.co/kibana/kibana:8.18.4` | UI de détection (Rules/Alerts) + API utilisées par le lab (rules, signals/status, notes, assignees) ; utilise l'utilisateur dédié `kibana_lab` (rôle `lab_kibana` créé par `00_start_stack.sh`) |
| `opencti` | `opencti/platform:6.8.6` | plateforme CTI : indicateurs/observables seedés depuis `data/threat_intel/iocs.json` ; admin `admin@lab.local` |
| `opencti-worker` | `opencti/worker:6.8.6` | worker de connecteurs OpenCTI (pycti lit `OPENCTI_URL`/`OPENCTI_TOKEN`) |
| `redis` | `redis:7.4-alpine` | cache OpenCTI (interne) |
| `rabbitmq` | `rabbitmq:3.13-alpine` | broker **obligatoire** pour OpenCTI 6.x (interne) |
| `seaweedfs` | `chrislusf/seaweedfs:4.58` | stockage S3 interne pour OpenCTI (remplace MinIO) ; identité S3 configurée par `05_start_cti_cmdb.sh` |
| `mariadb` | `mariadb:11.8` | base du GLPI (interne) |
| `glpi` | `glpi/glpi:12.0.3` | CMDB : actifs, criticités P1/P2/P3, propriétaires, exposition Internet ; API REST activée par `05_start_cti_cmdb.sh` |

Le script `05_start_cti_cmdb.sh` ne déclare le worker prêt que si son conteneur est **running** et si ses logs des **5 dernières minutes** contiennent une activité récente (`Thread for queue started`, `Health check (platform version)` ou `Getting connectors`). Les réponses GraphQL et les logs sont capturés avant `grep`, ce qui évite les faux échecs `EPIPE` sous `pipefail` et les faux succès dus à d'anciens marqueurs.

### Index Elasticsearch

| Index | Contenu | Créé par |
|---|---|---|
| `logs-lab-auth`, `logs-lab-edr`, `logs-lab-dns`, `logs-lab-netflow` | logs fictifs des scénarios (template `logs-lab-template`) | `02_attack_scenarios.py` |
| `.alerts-security.alerts-default` (alias) | alertes des règles `lab` | moteur de détection Kibana |
| `soc-triage-decisions` | décisions de tri de l'agent (une par alerte) | `01_setup_elastic.py` puis la boucle de tri |

### Seed CTI / CMDB (`lab/scripts/06_seed_cti_cmdb.py`, idempotent)

- **GLPI** : 3 états de criticité (`P1 - Critique`, `P2 - Elevé`, `P3 - Standard`), 3 lieux (`DC-Paris`, `DMZ-Internet`, `Bur-Paris`), 6 propriétaires et **10 actifs** — dont `SRV-DC-01` (P1, contrôleur de domaine), `SRV-DB-01` (P1), `BASTION-EXT` et `VPN-GW-01` (P1, **exposés Internet**), `SRV-BACKUP-01` (P2), postes de travail P3. L'IP et `EXPOSE_INTERNET=oui/non` sont stockés dans le commentaire de chaque actif (format parsé par `lookup_cmdb_asset`).
- **OpenCTI** : crée les indicateurs + observables des IOC **malveillants** de `iocs.json` (4 IP, 3 domaines, 3 hash SHA256) avec leur score de confiance, puis vérifie qu'un lookup (`185.220.101.34`) retrouve bien un indicateur.

## Règle de priorité P1/P2

Définie dans le system prompt (`soc_triage/agent.py`) et **renforcée côté client** par `guardrails.valider_decision()` :

1. **IOC malveillant confirmé** (base locale **ou** OpenCTI, score ≥ 50) → **P1 ou P2 minimum** ;
2. **IOC malveillant + actif critique (CMDB P1) ou exposé sur Internet** → **P1 obligatoire** ;
3. comportement d'attaque clair **sans** IOC connu → **P2** ;
4. signal faible / ambigu → **P3** ; bénin documenté → **P4**.

Garde-fous client : si `ioc_trouves` est non vide et que le modèle a rendu `P3`/`P4`, la priorité est **rehaussée à `P2`** (correction tracée dans le rapport) ; une classification **`faux_positif` accompagnée d'IOC dans `ioc_trouves` est rejetée** (`GardeFouSortie`) car le contrat réserve ce champ aux IOC malveillants. Un vrai positif ne peut donc jamais finir en P3/P4, ni en faux positif avec IOC malveillant.

## Human-in-the-loop

- Le schéma `TriageDecision` ne contient **aucune action destructive** (voir [security.md](security.md)) ; `validation_humaine_requise` est forcée à `true` pour toute action proposée.
- Dans le CLI `run_triage.py`, **rien n'est exécuté sans `--apply-actions`**, et seules les actions non destructives whitelistées (`ouvrir_ticket_investigation`, `cloturer_faux_positif`, `surveiller`, `aucune`) passent le gate ; `escalader_analyste_n2` reste du ressort humain même avec le flag.
- Dans la boucle de tri du lab, l'agent ne fait que **proposer** : changement de statut de l'alerte, note, indexation, message Slack. Les actions à effet (prise en charge, isolation) passent par **un clic humain** dans Slack.
- L'isolation d'hôte est un **stub simulé** dans le lab : le handler force `dry_run=True`, donc aucun appel réseau même si `EDR_API_URL` est défini.
