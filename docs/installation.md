# Installation

Ce document décrit les deux façons d'installer le lab, les options de l'installateur, les variables non interactives, la personnalisation des ports, puis l'arrêt, la reprise et la désinstallation. Toutes les commandes ci-dessous sont celles des scripts réels du dépôt (`install.sh`, `scripts/install.sh`, `run_demo.sh`, `scripts/*.sh`).

## Prérequis

Vérifiés par `scripts/install.sh` au démarrage (échec explicite sinon) :

- **Docker** avec daemon accessible (`docker info`) — sous macOS, Docker Desktop doit être démarré ;
- **Docker Compose v2** (`docker compose version`) ;
- **RAM allouée à Docker** : sous macOS, l'installation **échoue en dessous de 6 Gio** et avertit entre 6 et 8 Gio. **Allouez au moins 8 Gio** dans Docker Desktop (Settings → Resources). Sous Linux, `MemTotal` décrit l’hôte : vérifiez manuellement les ressources disponibles pour les conteneurs ;
- `bash` (les scripts refusent explicitement `sh`), `curl`, `python3`, et `git` (ce dernier uniquement pour le clonage) ;
- **uv** : si absent, l'installateur propose de l'installer avec le script officiel Astral (`curl -LsSf https://astral.sh/uv/install.sh | sh`) ; refusez et il s'arrête avec un message renvoyant vers https://docs.astral.sh/uv/ ;
- Python >= 3.10 (exigé par `pyproject.toml`).

Une **clé API Mistral** est nécessaire pour le tri réel ; sans clé, l'installateur propose de continuer en **mode mock** (aucun appel API). La configuration **Slack** est optionnelle : sans elle, les messages sont affichés en dry-run dans la console.

## Option A — une ligne (curl | bash)

Commande exacte, avec `SOC_TRIAGE_REPO` pointant sur l'URL de clone du dépôt :

```bash
curl -fsSL https://raw.githubusercontent.com/loic-dev-perso/ai-soc-triage-lab/main/install.sh | SOC_TRIAGE_REPO=https://github.com/loic-dev-perso/ai-soc-triage-lab.git bash
```

Les URLs ci-dessous ciblent le compte GitHub personnel `loic-dev-perso` et le dépôt `ai-soc-triage-lab`. Pour épingler une version avec `SOC_TRIAGE_REF`, utilisez le même tag dans l'URL raw (à la place de `main`) et dans le clone.

Comportement du bootstrap `install.sh` hors clone :

1. `SOC_TRIAGE_REPO` est **obligatoire** ; sans elle, le script affiche un exemple et sort avec le code 2 ;
2. le dépôt est cloné (`git clone --depth 1`) dans `$HOME/soc-triage-lab` — modifiable via `SOC_TRIAGE_INSTALL_DIR` ;
3. si le dossier existe déjà et contient `scripts/install.sh`, il est **réutilisé tel quel** après vérification de l’URL du remote (aucun pull, aucun reset de vos modifications) ;
4. la présence de `pyproject.toml`, `lab/docker-compose.yml`, `scripts/install.sh` et `run_demo.sh` est vérifiée, puis `scripts/install.sh` est exécuté avec les mêmes arguments.

Pour passer des options à travers le pipe, utilisez la syntaxe standard `bash -s --` :

```bash
curl -fsSL https://raw.githubusercontent.com/loic-dev-perso/ai-soc-triage-lab/main/install.sh \
  | SOC_TRIAGE_REPO=https://github.com/loic-dev-perso/ai-soc-triage-lab.git bash -s -- --configure-only
```

## Option B — depuis un clone

```bash
git clone https://github.com/loic-dev-perso/ai-soc-triage-lab.git
cd ai-soc-triage-lab
./install.sh                 # ou : bash scripts/install.sh
```

Détecté comme clone valide (présence de `pyproject.toml`, `lab/docker-compose.yml`, `scripts/install.sh`), `./install.sh` enchaîne directement sur `scripts/install.sh` dans le dossier courant — aucun second clonage.

## Ce que fait l'installateur (`scripts/install.sh`)

1. vérifie Docker, Compose v2, le daemon et la RAM ;
2. installe `uv` si absent (avec votre confirmation) ;
3. demande la **clé API Mistral** sur `/dev/tty` (saisie masquée, jamais affichée à l'écran) ; valide la clé par un `GET https://api.mistral.ai/v1/models` sans afficher le secret ; à défaut, bascule en mode mock après confirmation ;
4. demande les **quatre identifiants Slack** sur `/dev/tty` (saisie masquée pour les trois secrets) et valide le token bot par `auth.test` ;
5. écrit `.env` (racine) et `lab/.env.slack` en **permissions 600** ;
6. installe les dépendances Python : `uv sync --group lab --group dev` ;
7. sauf `--configure-only`, lance `run_demo.sh` : démarrage des conteneurs, création des règles Elastic, seed OpenCTI/GLPI, lancement de l'app Slack et de la boucle de tri, injection des scénarios, affichage des URLs.

`lab/.env.lab` (ports + secrets aléatoires des conteneurs : mots de passe Elastic/Kibana/OpenCTI/GLPI/MariaDB/RabbitMQ/SeaweedFS, token admin OpenCTI, clé de chiffrement Kibana) n'est **pas** écrit par l'installateur : il est généré au premier lancement de la stack par `lab/scripts/_env.py`, appelé dans `lab/scripts/00_start_stack.sh` et `lab/scripts/05_start_cti_cmdb.sh`. Le générateur **conserve les valeurs existantes** (idempotent) et applique `chmod 600`.

Fichiers écrits (tous gitignorés, permissions 600) :

| Fichier | Contenu |
|---|---|
| `.env` (racine) | `MISTRAL_API_KEY`, `MISTRAL_MODEL`, `SLACK_DRY_RUN`, `SOC_TRIAGE_MOCK` |
| `lab/.env.slack` | `SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_CHANNEL_ID` |
| `lab/.env.lab` | ports (`ES_PORT`, `KIBANA_PORT`, `OPENCTI_PORT`, `GLPI_PORT`, `STACK_VERSION`) + secrets générés aléatoirement |

Les fichiers `.env` sont lus comme des données **UTF-8** par `scripts/env_parser.py`, sans exécution shell. Un fichier illisible ou non UTF-8 provoque une erreur explicite avant l'export de toute variable ; corrigez son encodage UTF-8 puis relancez la commande.

## Options de l'installateur

```
Usage : bash scripts/install.sh [--dry-run] [--mock] [--configure-only] [--yes]
```

| Option | Effet |
|---|---|
| `--dry-run` | n'effectue **aucune modification** et ne lance aucun conteneur ; affiche la liste des étapes réelles et des variables non interactives, puis sort (code 0) |
| `--mock` | force `SOC_TRIAGE_MOCK=1` : agent déterministe local, **aucun appel à l'API Mistral**, aucune clé requise |
| `--configure-only` | écrit la configuration et installe les dépendances, mais **ne démarre aucun conteneur** ; indique de lancer ensuite `bash run_demo.sh` |
| `--yes` | équivaut à `ASSUME_YES=1` : répond « oui » à toutes les confirmations (installation de uv, mode mock, configuration Slack) |

`bash scripts/install.sh --help` affiche ce résumé.

## Variables d'environnement (mode non interactif)

Toutes lues par `scripts/install.sh` ; renseignées, elles court-circuitent les questions interactives :

| Variable | Rôle |
|---|---|
| `MISTRAL_API_KEY` | clé API Mistral (évite la saisie interactive) |
| `MISTRAL_MODEL` | modèle utilisé (défaut `mistral-small-latest`) |
| `SKIP_API_CHECK=1` | ignore la validation de la clé Mistral (`GET /v1/models`) |
| `SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`, `SLACK_SIGNING_SECRET`, `SLACK_CHANNEL_ID` | les quatre identifiants Slack (voir [slack.md](slack.md)) |
| `SLACK_DRY_RUN=1` | Slack en dry-run : blocs affichés en console, app Socket Mode non lancée |
| `SKIP_SLACK_CHECK=1` | ignore le contrôle `auth.test` lors de la configuration Slack |
| `SOC_TRIAGE_MOCK=1` | mode mock (équivalent `--mock`) |
| `ASSUME_YES=1` | équivalent `--yes` |
| `SOC_TRIAGE_REPO` | URL de clone pour le bootstrap hors clone (option A) |
| `SOC_TRIAGE_INSTALL_DIR` | dossier d'installation (défaut `$HOME/soc-triage-lab`) |
| `SOC_TRIAGE_REF` | branche ou tag à cloner (défaut : branche par défaut du dépôt) |

Variables lues au **lancement** (pas à l'installation) :

| Variable | Rôle | Défaut |
|---|---|---|
| `WAIT_ALERTS` | nombre d'alertes attendues par `run_demo.sh` (`02_attack_scenarios.py --wait-alerts`) | `7` |
| `POLL_INTERVAL` | intervalle de polling de la boucle de tri (secondes) | `15` |
| `MAX_CONSECUTIVE_ERRORS` | nombre d'erreurs de polling consécutives avant arrêt du démon (≥ 1) | `12` |
| `MISTRAL_API_KEY_FILE` | chemin d'un fichier contenant la clé API (priorité : env > fichier > `.env`) | — |
| `MISTRAL_BASE_URL` | URL de l'API Mistral (défaut `https://api.mistral.ai`) — utile pour une gateway interne | — |

Exemple non interactif complet :

```bash
MISTRAL_API_KEY=... SLACK_DRY_RUN=1 SOC_TRIAGE_MOCK=0 \
  bash scripts/install.sh --yes
```

## Ports personnalisables

Les ports hôtes sont définis dans `lab/.env.lab` (généré au premier lancement, valeurs conservées ensuite) et utilisés par `lab/docker-compose.yml`, tous **bindés sur 127.0.0.1** :

| Variable | Défaut | Service |
|---|---|---|
| `ES_PORT` | `9200` | Elasticsearch |
| `KIBANA_PORT` | `5601` | Kibana |
| `OPENCTI_PORT` | `8080` | OpenCTI |
| `GLPI_PORT` | `8081` | GLPI |
| `STACK_VERSION` | `8.18.4` | version des images Elastic/Kibana |

Pour changer un port : arrêtez la stack (`bash scripts/stop.sh`), éditez `lab/.env.lab`, relancez (`bash run_demo.sh`). `scripts/status.sh` réaffiche les URLs avec les ports réellement configurés. Redis, SeaweedFS (S3), RabbitMQ et MariaDB n'exposent **aucun port hôte** (réseau Docker interne uniquement).

**Isolation des installations.** Le projet Compose est `soc-triage-<hash du chemin du clone>` : conteneurs, volumes et réseau sont propres à chaque installation. Avant chaque démarrage, les scripts refusent un port déjà utilisé par **une autre** installation, sans modifier cette dernière. Un port utilisé par le même projet est réutilisé (re-run idempotent). Utilisez `bash scripts/compose.sh …` plutôt que `docker compose` directement, pour cibler le bon projet.

## Arrêt, reprise, reset, désinstallation

```bash
bash scripts/stop.sh     # arrête la boucle de tri, l'app Slack et les conteneurs.
                         # Les volumes Docker et les données sont CONSERVÉS.

bash run_demo.sh         # reprise : règles/seeds idempotents ; les scénarios déjà présents
                         # ne sont pas réinjectés (--if-empty). FORCE_SCENARIOS=1 force un upsert.

bash scripts/reset.sh           # nécessite Elasticsearch accessible ; purge alertes 'lab', notes, index logs-lab-*
                                # et soc-triage-decisions, et lab/state/state.json.
                                # OpenCTI et GLPI sont volontairement conservés (seed idempotent).
bash scripts/reset.sh --rules   # idem + supprime les 7 règles 'lab' (recréées au prochain run)
```

Désinstallation complète (supprime définitivement les données des conteneurs) :

```bash
bash scripts/stop.sh
bash scripts/compose.sh down -v --remove-orphans  # supprime conteneurs, réseau et volumes
cd .. && rm -rf .env lab/.env.lab lab/.env.slack lab/state .venv
# puis supprimez le dossier d'installation lui-même (~/soc-triage-lab par défaut)
```

`bash scripts/compose.sh down -v` utilise le projet isolé de cette installation : elle efface les volumes `esdata`, `openctidata`, `dbdata`, etc. — **les données du lab sont perdues**. Ne supprimez pas `lab/.env.lab` sans effacer aussi les volumes : ES/OpenCTI/GLPI ont été initialisés avec les anciens secrets. En cas de perte du fichier, restaurez-le ou faites un `down -v` complet avant de régénérer. Les tokens Mistral/Slack restent révoquables côté provider.
