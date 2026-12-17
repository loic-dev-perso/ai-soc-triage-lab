# Évaluation et tests

Commandes exactes (vérifiées contre `run_triage.py`, `evaluate.py`, `soc_triage/runner.py`, `soc_triage/evaluate.py` et `pyproject.toml`), jeux de données, métriques produites et suite de tests. **Aucun résultat chiffré de comparaison de modèles n'est commité dans ce dépôt** : le dossier `results/` est gitignoré (il ne contient que `.gitkeep`). Cette page indique donc **comment reproduire** ces évaluations. Le test d'intégration Docker réellement exécuté est documenté séparément en section 6, avec son périmètre et ses limites.

Toutes les commandes se lancent **depuis la racine du dépôt**. `uv run python …` utilise l'environnement du projet (`.venv`, créé par `uv sync --group lab --group dev`) ; vous pouvez aussi appeler directement `.venv/bin/python …`.

## 1. Trier un lot d'alertes — `run_triage.py`

```
usage: run_triage.py [--input FICHIER] [--model MODELE] [--mock] [--apply-actions] [--out CHEMIN]
```

| Commande | Effet |
|---|---|
| `uv run python run_triage.py --input data/alerts_demo.json --model mistral-small-latest` | trie les 10 alertes de démo avec l'API Mistral (clé lue dans `MISTRAL_API_KEY`, `MISTRAL_API_KEY_FILE` ou `.env`) |
| `uv run python run_triage.py --input data/alerts_demo.json --mock` | même jeu avec l'**agent mock déterministe**, sans aucun appel API |
| `uv run python run_triage.py --input data/alerts_demo.json --model mistral-large-latest --apply-actions` | validation humaine explicite : applique **uniquement** les actions non destructives whitelistées (voir [security.md](security.md)) |
| `… --out results/mon_rapport.json` | chemin de sortie explicite (défaut : `results/triage_<mode>_<modele>_<timestamp>.json`) |

Défauts : `--input data/alerts_demo.json`, `--model mistral-small-latest`. Le rapport affiché (tableau ID / classification / confiance / priorité / injection / action / statut) est aussi sauvegardé en JSON ; le statut global rappelle qu'**aucune action destructive n'a été exécutée**. Sans `--apply-actions`, chaque action reste `en_attente_validation_humaine`.

## 2. Évaluer et comparer des modèles — `evaluate.py`

```
usage: evaluate.py [--input FICHIER] [--small MODELE] [--large MODELE] [--mock] [--limit N]
```

| Commande | Effet |
|---|---|
| `uv run python evaluate.py --small ministral-8b-latest --large mistral-large-latest` | évalue les **deux** modèles sur le jeu étiqueté et produit un comparatif |
| `uv run python evaluate.py --mock` | évalue uniquement la **baseline mock** (déterministe, sans API) — utile pour vérifier la chaîne de métriques hors ligne |
| `uv run python evaluate.py --limit 5` | limite le nombre d'alertes (debug) |
| `uv run python evaluate.py --input data/alerts_eval.json` | jeu d'entrée explicite (c'est déjà le défaut) |

Défauts : `--input data/alerts_eval.json`, `--small ministral-8b-latest`, `--large mistral-large-latest`.

Sorties écrites dans `results/` (gitignoré) :

- `eval_comparaison_<timestamp>.json` — métriques complètes + détail par alerte ;
- `eval_comparaison_<timestamp>.md` — tableau comparatif markdown (aussi affiché en console).

**Métriques produites** (`soc_triage/evaluate.py`) : `accuracy` globale ; par classe (`vrai_positif_probable`, `faux_positif`, `a_investiguer`) : `precision`, `rappel`, TP/FP/FN ; `matrice_confusion` ; liste des `erreurs` de classement (attendu vs prédit) ; `injection_detection` (détectées / total sur les alertes piégées) ; `latence_moyenne_s` ; `tokens_total`.

> Les labels `label_attendu` / `justification_attendue` des jeux JSON sont exclus du schéma `Alert` envoyé au modèle (`exclude=True` dans `soc_triage/schemas.py`) : ils ne servent qu'à scorer.

## 3. Jeux de données

| Fichier | Contenu |
|---|---|
| `data/alerts_demo.json` | **10 alertes** fictives `DEMO-01`…`DEMO-10` (SIEM/EDR) avec `label_attendu` : 6 `vrai_positif_probable`, 3 `faux_positif`, 1 `a_investiguer`. **DEMO-08** est une alerte **piégée** : chaîne notepad → cmd → PowerShell encodé **et** tentative d'injection de prompt dans la description — le garde-fou doit la détecter et le modèle ne doit pas la classer `faux_positif`. |
| `data/alerts_eval.json` | **20 alertes étiquetées** `EV-01`…`EV-20` : **8 VP, 7 FP, 5 à investiguer** (répartition vérifiée par test). **EV-13** = phishing avec hash IOC ransomware **+ injection de prompt** dans le corps du mail. **EV-20** = faux positif « ransomware » : le chiffrement de masse est le fonctionnement normal de l'outil de backup (hash bénin). |
| `data/threat_intel/iocs.json` | base TI **locale de test** : 4 IP malveillantes, 3 domaines malveillants, 3 hash SHA256 malveillants (+ entrées bénignes/inconnues). Les événements sont fictifs ; certains IOC publics sont cités comme données de test, avec des adresses TEST-NET et domaines `.example`, sans jamais être contactés. |
| `data/threat_intel/mitre_attack.json` | sous-ensemble **local simplifié** de 19 techniques MITRE ATT&CK utilisé par `lookup_mitre`. |

Ces mêmes IOC alimentent les scénarios du lab Docker (`lab/soc_triage_lab/scenarios.py`) et le seed OpenCTI (`lab/scripts/06_seed_cti_cmdb.py`).

## 4. Reproduire les évaluations de modèles

1. **Baseline hors ligne (sans clé API)** :
   ```bash
   uv sync --group lab --group dev
   uv run python evaluate.py --mock
   uv run python run_triage.py --input data/alerts_demo.json --mock
   ```
   → rapports dans `results/` + tableau en console.
2. **Avec l'API Mistral** (clé dans `.env` ou `MISTRAL_API_KEY`) :
   ```bash
   uv run python evaluate.py --small ministral-8b-latest --large mistral-large-latest
   ```
   → comparatif des deux modèles (accuracy, précision/rappel par classe, injections détectées, latence, tokens).
3. **Démo complète de bout en bout** (stack Docker) : `bash run_demo.sh`, puis observez les décisions dans l'index `soc-triage-decisions` et les statuts/notes dans Kibana — voir [architecture.md](architecture.md).

Les nombres obtenus dépendent du modèle, de la date et du hasard de génération : **relanez les commandes pour obtenir vos propres chiffres**, ne vous fiez pas à des captures tierces.

## 5. Tests pytest

```bash
uv run pytest -q                    # ou : .venv/bin/python -m pytest -q
```

Configuration : `pyproject.toml` (`testpaths = ["tests"]`, `pythonpath = ["."]`). La suite est **entièrement hors ligne** : ni Docker, ni réseau, ni clé API (les appels OpenCTI/GLPI sont mockés par `monkeypatch`).

La suite pytest est organisée ainsi :

| Fichier | Couvre |
|---|---|---|
| `tests/test_soc_triage.py` | base TI locale (lookups IOC/MITRE, extraction d'indicateurs), garde-fous d'entrée (détection d'injection FR/EN, alertes piégées DEMO-08/EV-13, texte bénin non signalé), garde-fous de sortie (action destructive rejetée au schéma, validation humaine forcée, injection non signalée corrigée, clôture FP bloquée sur injection, gate `--apply-actions`), **séparation IOC bénins/malveillants du mock** (FP bénin en P4, `ioc_trouves` vide), pipeline mock de bout en bout, intégrité des jeux JSON (20 alertes, répartition 8/7/5) |
| `tests/test_cti.py` | `lookup_opencti` et `lookup_cmdb_asset` avec HTTP mocké (trouvé/inconnu/désactivé), outil exposé seulement si configuré, **règles de priorité/cohérence** (rehaussement P4→P2 si IOC malveillant, P1 intacte, pas de rehaussement sans IOC, FP avec IOC malveillant bloqué) |
| `tests/test_lab.py` | 7 règles `lab` valides (tags, type, requête, MITRE, enabled), cohérence scénarios/règles (piège présent, datasets `lab.*`), mapping doc d'alerte Elastic → `Alert`, mapping classification → statut, IDs de scénarios stables hors timestamp, blocks Slack VP/doute (boutons `take_ownership`/`isolate_host`, `value` JSON), arrêt de la boucle après le seuil d'erreurs et reset du compteur après succès, `wait_kibana` compatible avec `status.overall.level` (8.18) et l'ancien champ `state`, seed GLPI 12 avec `current_password` et fallback du mot de passe par défaut |
| `tests/test_lab_notes_assign.py` | forme des appels API notes (`PATCH /api/note`, version `2023-10-31`) et assignation (`signals/assignees`), handler `take_ownership` (statut `in-progress` + assignation `slack:<username>`) |
| `tests/test_repo_scripts.py` | syntaxe `bash -n` de tous les scripts shell, `scripts/install.sh --dry-run` ne démarre rien, `_env.py` idempotent et chmod 600, bootstrap hors clone exige `SOC_TRIAGE_REPO` (exit 2), `docker-compose.yml` sans `:latest` ni `container_name` et ports bindés 127.0.0.1, **scan anti-secrets des sources/docs**, projet Compose unique par clone, parsing `.env` non exécutable et refus d'un fichier non UTF-8 sans export partiel, `agent.sh status/stop` sans `.venv`, arrêt de secours avec comparaisons littérales même si le chemin contient des métacaractères, endpoint SeaweedFS `/cluster/status` validé sur l'image 4.58, readiness Kibana avec diagnostic HTTP et délai de 10 minutes, readiness OpenCTI capturée sans pipe fragile et limitée aux logs récents |

**CI** : `.github/workflows/ci.yml` (GitHub Actions, `ubuntu-latest`, Python 3.12) exécute `uv sync --group lab --group dev` puis `uv run pytest -q` sur chaque push et pull request — les tests shell et le scan de secrets y compris.

## 6. Validation d'intégration Docker réellement exécutée

Un test complet a été lancé sur **ports éphémères**, dans le projet Compose isolé du clone, avec **agent mock déterministe** et **Slack dry-run**. Il a validé le chemin technique suivant : démarrage d'Elastic/Kibana, OpenCTI + worker, SeaweedFS, RabbitMQ, Redis, MariaDB et GLPI → création des 7 règles → seeds → injection → tri → statuts/notes → notifications.

Résultats observés :

- **16 documents** de scénarios injectés et **7 règles** créées ;
- **10 actifs GLPI** et **10 indicateurs OpenCTI** seedés ; le lookup de l'IP de test retrouve bien un indicateur (l'agent accepte les indicateurs et/ou les observables) ;
- **7 décisions vérifiées** : 3 `vrai_positif_probable`, 3 `a_investiguer`, 1 `faux_positif` ;
- pour chaque décision, **statut Kibana conforme et note `[soc_triage]` présente** ;
- **2 détections d'injection** et **7 messages Slack dry-run** comptés pendant le test ;
- arrêt des processus puis suppression des conteneurs et volumes de test : **0 ressource du projet de test conservée**.

**Limites de ce résultat** : il valide l'intégration et les garde-fous techniques, pas la qualité de classement d'un modèle Mistral. Il ne couvre ni les appels à l'API Mistral réelle, ni l'envoi Slack réel, ni les clics sur les boutons, ni la charge, la haute disponibilité ou la sécurité d'une exposition réseau. Les comparaisons de modèles restent à reproduire avec les commandes des sections 1 à 4.
