# Dépannage

Pannes fréquentes du lab, liées aux scripts réels du dépôt, avec leurs corrections. En cas de doute, commencez par :

```bash
bash scripts/status.sh        # processus, conteneurs, URLs (sans afficher les secrets)
bash scripts/agent.sh check   # vérifie processus + marqueurs de readiness
tail -f lab/state/triage.log  # journal de la boucle de tri
tail -f lab/state/slack.log   # journal de l'app Slack Socket Mode
bash scripts/compose.sh ps   # état des conteneurs du projet isolé
bash scripts/compose.sh logs --tail=100 <service>
```

## Docker, RAM, ports

| Symptôme | Cause | Correction |
|---|---|---|
| `[install] ERREUR: Le daemon Docker n'est pas accessible. Démarrez Docker Desktop.` | daemon arrêté | démarrer Docker Desktop (ou `sudo systemctl start docker` sous Linux), relancer |
| `[install] ERREUR: Docker Compose v2 est requis.` | compose v1 ou absent | installer le plugin Compose v2 (`docker compose version` doit répondre) |
| `[install] ERREUR: Docker dispose de moins de 6 Gio de RAM. Allouez au moins 8 Gio dans Docker Desktop.` | mémoire allouée < 6 Gio | Docker Desktop → Settings → Resources → mémoire ≥ 8 Gio, appliquer (redémarrage), relancer |
| `[install] Attention : moins de 8 Gio de RAM pour Docker ; la stack complète peut être lente.` | 6–8 Gio alloués | avertissement seulement ; augmenter si les conteneurs sont lents ou OOM |
| `[compose] ERREUR: le port … est déjà utilisé par une autre installation` | conflit détecté avant démarrage | changer `ES_PORT` / `KIBANA_PORT` / `OPENCTI_PORT` / `GLPI_PORT` dans `lab/.env.lab` ou arrêter l'autre stack, puis relancer. Le projet `soc-triage-<hash>` isole conteneurs et volumes ; utiliser `bash scripts/compose.sh …` |
| `port is already allocated` au démarrage d'un conteneur | course entre le pré-contrôle et le bind, ou configuration modifiée à la main | relire le message de port, arrêter la stack concernée et relancer |
| `uv reste introuvable après installation` | `~/.local/bin` pas dans le PATH du shell courant | rouvrir le shell ou `export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"`, relancer |
| `Environnement Python absent. Lancez d'abord scripts/install.sh ou uv sync --group lab.` (agent.sh) | `.venv` absent | `uv sync --group lab --group dev` à la racine |
| `[env] ERREUR: impossible de parser …` | `.env` non UTF-8 ou illisible | convertir le fichier en UTF-8 et vérifier ses permissions ; aucun couple n'est exporté après cette erreur, puis relancer |

## Elasticsearch / Kibana (script `lab/scripts/00_start_stack.sh`)

Le script attend `_cluster/health` en `green`/`yellow` (60 essais × 5 s), crée le rôle `lab_kibana` et l'utilisateur `kibana_lab`, puis attend Kibana `available` sur `/api/status` via `status.overall.level` (**120 essais × 5 s, soit 10 minutes**), avec repli sur l’ancien champ `state`. Le code HTTP et le corps de la réponse sont capturés séparément : en cas d'échec, le message indique le dernier code HTTP et le dernier état reçus, puis affiche `bash scripts/compose.sh logs --tail=50 <service>` avant de sortir en erreur.

| Symptôme | Cause | Correction |
|---|---|---|
| `[00] Elasticsearch n'est pas prêt` | image non téléchargée, RAM insuffisante, port occupé | lire les logs affichés ; vérifier RAM/ports ; relancer `bash run_demo.sh` |
| `[00] Kibana n'est pas prêt après 10 minutes (dernier HTTP …, état …)` | premier démarrage long, authentification refusée (401/403) ou service indisponible (503) | lire le code/état indiqués puis `bash scripts/compose.sh logs --tail=100 kibana` ; vérifier les identifiants dans `lab/.env.lab` et relancer |
| Erreurs 401 dans la boucle de tri ou `01_setup_elastic.py` | identifiants Elastic/Kibana incorrects | ils sont lus dans `lab/.env.lab` (`ELASTIC_PASSWORD`, `KIBANA_USER`, `KIBANA_PASSWORD`) ; ne pas les modifier à la main sans raison, `_env.py` conserve les valeurs |
| Règles absentes dans Kibana | `01_setup_elastic.py` pas joué ou en erreur | `uv run python lab/scripts/01_setup_elastic.py` (recrée les 7 règles `lab`, idempotent) |

## OpenCTI / SeaweedFS / RabbitMQ / Redis (script `lab/scripts/05_start_cti_cmdb.sh`)

Ordre de démarrage : Redis, SeaweedFS, RabbitMQ, MariaDB → attente SeaweedFS (`GET /cluster/status` avec `"IsLeader":true`) → configuration de l'identité S3 → OpenCTI + worker → attente OpenCTI via GraphQL `{ about { version } }` (80 × 5 s) → contrôle du worker → GLPI. Le worker doit être `running` **et** présenter dans ses logs des 5 dernières minutes l'un des marqueurs `Thread for queue started`, `Health check (platform version)` ou `Getting connectors` (30 essais × 3 s). Les réponses et logs sont capturés avant `grep` pour éviter les faux échecs `EPIPE` sous `pipefail`. En cas d'échec, `fail_with_logs` affiche `bash scripts/compose.sh logs --tail=60 <service>`.

| Symptôme | Cause | Correction |
|---|---|---|
| `[05] Échec: seaweedfs n'est pas prêt` | SeaweedFS long à initialiser ou image indisponible sur votre registry/miroir | lire les logs affichés ; relancer (idempotent) |
| `[05] Échec: opencti n'est pas prêt` | OpenCTI 6.x exige RabbitMQ et Elasticsearch sains ; premier démarrage long (indexation) | vérifier que `elasticsearch`, `rabbitmq`, `redis`, `seaweedfs` sont `healthy` (`bash scripts/compose.sh ps`) ; attendre puis relancer |
| `[05] Échec: opencti-worker n'est pas prêt` | conteneur arrêté/redémarrant ou aucune activité récente dans les logs | lire `bash scripts/compose.sh logs --tail=100 opencti-worker` ; vérifier OpenCTI/RabbitMQ/Redis, attendre un health check récent puis relancer `05` |
| OpenCTI injoignable sur http://127.0.0.1:8080 | port modifié ou conteneur arrêté | vérifier `OPENCTI_PORT` dans `lab/.env.lab` et `bash scripts/compose.sh ps opencti` |
| Erreurs GraphQL 401 dans `06_seed_cti_cmdb.py` | `OPENCTI_ADMIN_TOKEN` incorrect | valeur dans `lab/.env.lab` ; elle est générée au premier lancement et conservée ensuite |

## GLPI / API (scripts `05_start_cti_cmdb.sh` et `06_seed_cti_cmdb.py`)

`05` installe le schéma si `glpi_users` est vide (`php bin/console database:install`), active `enable_api`, `enable_api_login_credentials`, `enable_api_login_external_token` et crée le client API `soc-triage-lab`. `06` ouvre une session GLPI en essayant `GLPI_ADMIN_PASSWORD` (de `.env.lab`) puis le mot de passe par défaut de l'image (`glpi`), et **bascule le mot de passe admin** sur celui de `.env.lab` si nécessaire, en fournissant `current_password` — champ obligatoire dans GLPI 12 pour un changement sur son propre compte.

| Symptôme | Cause | Correction |
|---|---|---|
| `[05] Échec: glpi n'est pas prêt` | MariaDB pas initialisée ou GLPI long au premier boot | vérifier `bash scripts/compose.sh ps mariadb glpi` et les logs ; relancer |
| Sessions API GLPI refusées (401) dans `06` ou `lookup_cmdb_asset` | `GLPI_USER` / `GLPI_ADMIN_PASSWORD` incorrects dans `lab/.env.lab` | vérifier ces valeurs ; `06_seed_cti_cmdb.py` réessaie avec le défaut `glpi` puis aligne le mot de passe |
| Actifs absents de la CMDB | seed non joué | `uv run python lab/scripts/06_seed_cti_cmdb.py` (idempotent : ne recrée pas les actifs existants) |
| `lookup_cmdb_asset` renvoie « actif absent de la CMDB GLPI » | nom d'hôte de l'alerte différent de celui de la CMDB | les scénarios utilisent les noms seedés (`SRV-DC-01`, `WS-DEV-07`, etc.) ; en usage réel, aligner le nommage |

## Slack Socket Mode

Voir aussi [slack.md](slack.md#dépannage).

| Symptôme | Cause | Correction |
|---|---|---|
| `[agent] Slack non configuré ou SLACK_DRY_RUN=1 : app Socket Mode non lancée.` | config incomplète ou dry-run | renseigner les 4 variables dans `lab/.env.slack` et `SLACK_DRY_RUN=0` dans `.env`, puis `bash scripts/agent.sh start` |
| `[install] ERREUR: Token Slack refusé par auth.test.` | token bot invalide/révoqué | régénérer le token (OAuth & Permissions → Reinstall), mettre à jour `lab/.env.slack` ; ou `SKIP_SLACK_CHECK=1` pour ignorer le contrôle |
| `[agent] ERREUR: l'app Slack attendue n'est pas active et prête.` (agent.sh check) | app Bolt crashée au démarrage | `tail -n 50 lab/state/slack.log` ; vérifier `SLACK_APP_TOKEN` (scope `connections:write`) et le signing secret |
| Messages postés mais boutons sans effet | app Socket Mode non connectée | `bash scripts/agent.sh status`, logs `slack.log` ; une seule app Socket Mode doit tourner |
| Bouton « Isoler l'hôte » ne fait « rien » | comportement **normal** en lab | c'est un stub : le handler force `dry_run=True`, donc simulation même si `EDR_API_URL` est défini (voir [architecture.md](architecture.md)) |

## Mistral

| Symptôme | Cause | Correction |
|---|---|---|
| `[install] ERREUR: Clé Mistral refusée ou API inaccessible.` | clé invalide, réseau, ou proxy | vérifier la clé sur console.mistral.ai ; tester avec `printf 'header = "Authorization: Bearer %s"\n' "$MISTRAL_API_KEY" \| curl -fsS -o /dev/null --config - https://api.mistral.ai/v1/models` (secret hors de `ps`) ; `SKIP_API_CHECK=1` ignore ce contrôle |
| `RuntimeError: MISTRAL_API_KEY introuvable (env, MISTRAL_API_KEY_FILE ou .env à la racine)` | clé absente de l'environnement | renseigner `.env` (racine), `MISTRAL_API_KEY` ou `MISTRAL_API_KEY_FILE` ; ou utiliser `--mock` / `SOC_TRIAGE_MOCK=1` |
| Erreurs 429 / latence élevée dans `triage.log` | rate limit de l'API | augmenter `POLL_INTERVAL` (ex. `POLL_INTERVAL=60 bash scripts/agent.sh start`), ou passer en `--mock` |
| `[agent] Mode mock deterministe (aucun appel API Mistral).` alors que vous attendiez l'API | `SOC_TRIAGE_MOCK=1` dans `.env` (choisi à l'install ou via `--mock`) | mettre `SOC_TRIAGE_MOCK=0` et une clé valide dans `.env`, relancer `bash scripts/agent.sh start` |

## Boucle de tri et alertes

| Symptôme | Cause | Correction |
|---|---|---|
| `[03] aucune nouvelle alerte (HH:MM:SS)` en boucle | normal si tout est traité ; sinon règles pas encore exécutées | les règles tournent toutes les **1 min** sur `now-15m` : attendre 1–2 min après l'injection ; vérifier que les 7 règles sont `enabled` dans Kibana |
| `[02] Seulement X/7 alertes après 400 s` | une règle ne matche pas ou est désactivée | vérifier dans Kibana (Detect → Rules) que les règles `lab` sont actives ; rejouer `uv run python lab/scripts/01_setup_elastic.py` |
| Alertes déjà vues non re-traitées après reset partiel | dédup dans `lab/state/state.json` (`traitees` + `signatures`) | `bash scripts/reset.sh` supprime ce fichier ; sinon arrêter la boucle, supprimer `lab/state/state.json`, relancer |
| Une alerte en erreur dans le log (`[triage] ERREUR alerte …`) | erreur isolée (réseau, API) | la boucle continue sur les autres alertes ; lire le message d'erreur dans `triage.log` |
| `[03] Arrêt après N erreurs consécutives` | panne de polling persistante (ES/Kibana/configuration) ; seuil par défaut 12 | lire les erreurs dans `triage.log`, corriger la cause puis relancer `bash scripts/agent.sh start` ; ajuster avec `MAX_CONSECUTIVE_ERRORS` ou `--max-consecutive-errors` |
| Diagnostic manuel | — | `uv run python lab/scripts/03_triage_loop.py --once` (une passe) ou `--once --mock` (sans API) ; `SLACK_DRY_RUN=1` devant la commande pour voir les blocs Slack sans les poster |

## Logs et reset

- **Logs applicatifs** : `lab/state/triage.log` (boucle de tri, y compris les blocs Slack en dry-run) et `lab/state/slack.log` (app Bolt). PIDs dans `lab/state/*.pid`.
- **Logs conteneurs** : `bash scripts/compose.sh logs -f <service>` (services : `elasticsearch`, `kibana`, `opencti`, `opencti-worker`, `redis`, `rabbitmq`, `seaweedfs`, `mariadb`, `glpi`).
- **Reset de la démo** :
  ```bash
  bash scripts/reset.sh           # alertes 'lab', notes, index logs-lab-* et soc-triage-decisions, state.json
  bash scripts/reset.sh --rules   # + suppression des 7 règles (recréées par 01_setup_elastic.py)
  bash run_demo.sh                # rejoue tout (OpenCTI/GLPI conservés, seed idempotent)
  ```
  `reset.sh` vérifie d'abord qu'Elasticsearch répond (échec immédiat sinon), puis arrête la boucle de tri et l'app Slack (`agent.sh stop`). OpenCTI et GLPI sont **volontairement conservés** : leur seed est idempotent. Ne supprimez pas `lab/.env.lab` sans effacer les volumes : les secrets doivent correspondre à l'initialisation.
- **Réinstallation propre** : voir « Désinstallation complète » dans [installation.md](installation.md#arrêt-reprise-reset-désinstallation).

## Vérifier que tout va bien

```bash
bash scripts/agent.sh check     # « [agent] Processus de démo actifs et prêts. » attendu
bash scripts/status.sh          # triage + slack actifs, conteneurs up, URLs affichées
uv run pytest -q                # toute la suite hors ligne doit passer
```
