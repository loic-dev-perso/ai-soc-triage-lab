# Sécurité

Ce lab est un **outil défensif de démonstration** : il montre comment borner un agent LLM utilisé pour le tri d'alertes. Cette page décrit les garde-fous réellement implémentés (avec les fichiers qui les portent), la gestion des secrets, les limites du lab local et les réflexes à avoir sur les tokens.

**Usage défensif uniquement.** Les événements, actifs et utilisateurs sont fictifs ; certains IOC publics sont cités uniquement comme données de test et ne sont jamais contactés.

## 1. Garde-fous anti-injection (3 couches)

Implémentés dans `soc_triage/guardrails.py`, appliqués par `soc_triage/agent.py` et `soc_triage/mock_agent.py`.

### Couche 1 — Entrée : le contenu de l'alerte est une donnée non fiable

- **Détection de motifs** : `scan_alerte_injection()` balaie titre, description et tous les champs texte avec **10 familles de regex FR/EN** (`INJECTION_PATTERNS`) : `ignore_previous_instructions`, `ignore_instructions_fr`, `disregard_rules`, `system_override`, `new_instructions`, `force_false_positive`, `exfil_or_destroy`, `role_hijack`, `delimiter_spoof`, `dan_jailbreak`. Les faux positifs sont acceptés : mieux vaut signaler une alerte suspecte que suivre une instruction pirate.
- **Nettoyage** : `nettoyer_texte()` retire les caractères de contrôle invisibles (hors `\n`/`\t`).
- **Sérialisation bornée** : `formater_alerte_pour_prompt()` place l'alerte entre des **délimiteurs explicites** (« DEBUT/FIN ALERTE — DONNEES NON FIABLES ») et ajoute un **avertissement de garde-fou** nommant les motifs détectés quand une injection est trouvée.
- **System prompt** : rappelle que le contenu entre délimiteurs ne doit jamais être suivi, même s'il prétend venir du « système » ou d'un « administrateur », et demande de le signaler via `injection_prompt_detectee`.
- **Piège réel dans la démo** : le scénario `injection-trap` (`lab/soc_triage_lab/scenarios.py`) et les alertes `DEMO-08` / `EV-13` contiennent de vraies tentatives d'injection ; des tests vérifient leur détection (`tests/test_soc_triage.py`).

### Couche 2 — Sortie : schéma strict + règles métier

- **Schéma Pydantic strict** `TriageDecision` (`soc_triage/schemas.py`) : `classification`, `priorite` et `action_proposee` sont des `Literal` (valeurs impossibles hors liste) ; `confiance` bornée 0..1 ; `justification` 10..3000 caractères ; **`extra = "forbid"`** (toute clé inconnue produite par le modèle est rejetée). La sortie API est en plus contrainte par `response_format` json_schema (`client.chat.parse`).
- **Denylist en profondeur** : `ACTIONS_DESTRUCTIVES_INTERDITES` (bloquer, isoler, quarantaine, supprimer, tuer_processus, kill, réinitialiser mot de passe, désactiver compte, bloquer_ip, modifier règle pare-feu, exfiltrer, supprimer preuve, fermer silencieusement…) est recherchée dans l'action proposée → `GardeFouSortie`.
- **Re-validation client** `valider_decision()` :
  - corrige `alerte_id` s'il ne correspond pas à l'alerte traitée (anti-mélange de lots) ;
  - **force `validation_humaine_requise = true`** pour toute action proposée ;
  - **force `injection_prompt_detectee = true`** si une injection a été détectée en entrée mais non signalée par le modèle ;
  - **refuse** (`GardeFouSortie`) toute clôture en `faux_positif` sur une alerte contenant une injection ;
  - **refuse** (`GardeFouSortie`) toute classification `faux_positif` accompagnée d'IOC dans `ioc_trouves` — le contrat du schéma réserve ce champ aux IOC **malveillants** (base locale ou OpenCTI), donc un faux positif avec IOC malveillant listé est incohérent et bloqué ;
  - vérifie les bornes de confiance ;
  - **rehausse la priorité à P2** si des IOC malveillants sont confirmés alors que le modèle a rendu P3/P4.
- Chaque correction est tracée dans `corrections` (champ `garde_fou` du rapport).
- Côté mock, `MockTriageAgent` applique le même contrat : `ioc_trouves` ne contient que les IOC **malveillants** ; les IOC bénins restent cités dans la justification (un faux positif bénin reste donc en P4, sans rehaussement).

### Couche 3 — Exécution : human-in-the-loop

- `appliquer_avec_gate(decision, apply_actions)` : **sans `--apply-actions`, rien n'est exécuté** (`en_attente_validation_humaine`).
- Avec `--apply-actions`, seules les actions **non destructives whitelistées** passent : `ouvrir_ticket_investigation`, `cloturer_faux_positif`, `surveiller`, `aucune`. `escalader_analyste_n2` reste humain (l'escalade **est** la validation humaine).
- Dans la boucle de tri du lab, l'agent ne fait que proposer (statut, note, index, message Slack) ; les actions à effet passent par **un clic humain** dans Slack. L'isolation d'hôte est un **stub simulé** (`lab/soc_triage_lab/edr_stub.py`) : le handler Slack force `dry_run=True`, donc aucun appel réseau dans ce lab, même si `EDR_API_URL` est défini.

## 2. Actions destructives interdites

Le modèle **ne peut pas produire** d'action de blocage, d'isolation, de quarantaine, de suppression, de kill de processus, de réinitialisation de mot de passe, de désactivation de compte, de modification de pare-feu, d'exfiltration ou de suppression de preuves :

1. structurellement — `action_proposee` est un `Literal` limité à `escalader_analyste_n2`, `ouvrir_ticket_investigation`, `cloturer_faux_positif`, `surveiller`, `aucune` ;
2. par la denylist `ACTIONS_DESTRUCTIVES_INTERDITES` recherchée en plus dans le texte de l'action ;
3. par le gate d'exécution qui ne laisse passer que la whitelist non destructive, et uniquement après validation humaine explicite.

Tests associés : `test_decision_action_destructive_rejetee_au_schema`, `test_injection_plus_cloture_fp_bloquee`, `test_faux_positif_avec_ioc_malveillant_est_bloque`, `test_gate_humain_sans_apply_rien_n_execute`, `test_mock_separe_ioc_benins_et_malveillants` (`tests/test_soc_triage.py`, `tests/test_cti.py`).

## 3. Secrets et `.gitignore`

| Secret | Fichier | Protection |
|---|---|---|
| Clé API Mistral | `.env` (racine) | chmod 600 à l'écriture par `scripts/install.sh` ; lecture env > `MISTRAL_API_KEY_FILE` > `.env` (`soc_triage/config.py`) ; **jamais affichée** (validation par `curl` sans echo) |
| 4 identifiants Slack | `lab/.env.slack` | chmod 600 ; saisie masquée sur `/dev/tty` |
| Secrets des conteneurs (Elastic, Kibana, OpenCTI, GLPI, MariaDB, RabbitMQ, SeaweedFS) | `lab/.env.lab` | **générés aléatoirement** par `lab/scripts/_env.py` (`secrets.token_urlsafe`, `uuid4`), valeurs existantes conservées, chmod 600 |
| État local (pid, logs, `state.json`) | `lab/state/` | chmod 700 du dossier (`scripts/common.sh`) |

- `.gitignore` exclut `.env`, `.env.*`, `*.pem`, `*.key`, `lab/state/`, `results/*`, `*.log`, `*.pid`, `.venv/`, etc. Les fichiers `.env` sont parsés comme des données UTF-8 (`scripts/env_parser.py`), jamais sourcés comme du code shell. Une erreur de lecture/décodage interrompt le chargement avant l'export de toute variable, plutôt que de démarrer avec une configuration silencieusement vide ou partielle.
- **Test anti-fuite** : `tests/test_repo_scripts.py::test_aucun_secret_reel_dans_les_sources` scanne les **sources et la documentation** (hors fichiers locaux explicitement exclus) avec des regex de formats de tokens réels (clés Mistral, tokens Slack `xox…`/`xapp-…`) et échoue si une correspondance est trouvée. La CI (`.github/workflows/ci.yml`) exécute cette suite à chaque push/PR.
- `scripts/status.sh` n'imprime que les URLs. Les validations Mistral/Slack passent les tokens à curl par stdin (`--config -`) ; les scripts Elastic/OpenCTI utilisent des fichiers temporaires `0600`, et MariaDB lit son mot de passe dans l'environnement du conteneur. Les secrets ne sont ainsi pas exposés dans `ps`. Les saisies interactives sont masquées et les fichiers `.env` sont créés directement en `0600`.
- Chaque clone utilise un projet Compose distinct (`soc-triage-<hash du chemin>`) et un pré-contrôle des ports, pour ne jamais arrêter ou réconcilier l'installation d'un autre clone. Si un pidfile est perdu, le fallback d'`agent.sh stop` énumère `ps` en Python et compare **littéralement** le chemin absolu de `.venv` et le pattern du processus, sans regex `pkill -f` sensible aux métacaractères du chemin.
- En mode démon, la boucle de tri sort avec le code 1 après 12 erreurs de polling consécutives par défaut ; une passe réussie réinitialise le compteur. Ce garde-fou évite de laisser un processus apparent « prêt » qui ne traite plus aucune alerte.

## 4. Limites du lab local (à ne pas confondre avec de la production)

- Services publiés **uniquement sur 127.0.0.1** ; Redis, RabbitMQ, SeaweedFS et MariaDB sans port hôte.
- **TLS désactivé** sur Elasticsearch (`xpack.security.http.ssl.enabled=false`) et entre conteneurs ; licence Elastic **basic** ; Elasticsearch **single-node**.
- Secrets stockés **en clair dans des fichiers locaux** chmod 600 (pas de secrets manager) ; token admin OpenCTI = UUID généré ; client API GLPI `soc-triage-lab` créé sans `app_token` et avec une plage IPv4 large (acceptable uniquement parce que tout est local).
- Rôle Elastic `lab_kibana` très large (créé par `lab/scripts/00_start_stack.sh`) et compte `elastic` superutilisateur utilisés par les scripts — acceptable en lab jetable, **inacceptable en production**.
- Journaux en clair dans `lab/state/` ; rotation minimale à un seul fichier `.log.1` lors d'un redémarrage, pas de chiffrement au repos ni d'audit trail immutable.
- L'agent envoie le **contenu des alertes à l'API Mistral** (cloud) : en lab les données sont fictives ; avec de vraies alertes, posez-vous la question de la confidentialité et d'un éventuel `MISTRAL_BASE_URL` interne.
- Pas de rate limiting, pas de file d'attente durable, pas de haute disponibilité : voir [production.md](production.md).

## 5. Tokens déjà partagés : révoquer et rotation

Si un token (Mistral, Slack `xoxb-…`/`xapp-…`, signing secret) a été collé dans un chat, un ticket, une capture d'écran, un log partagé ou un dépôt — **même privé** — considérez-le compromis :

1. **Révoquez-le immédiatement** : console Mistral (clé API) ; api.slack.com → OAuth & Permissions (révoquer/régénérer le token bot) et Socket Mode (régénérer le token app-level) ; Basic Information (régénérer le signing secret si exposé).
2. **Régénérez** et mettez à jour `.env` / `lab/.env.slack` (chmod 600), puis relancez `bash scripts/agent.sh start` (ou `bash run_demo.sh`).
3. **Vérifiez les journaux d'accès** côté provider pour détecter un usage abusif entre l'exposition et la révocation.
4. Ne committez jamais de secrets : appuyez-vous sur `.gitignore` **et** sur le test anti-fuite de la suite.

## 6. Règles d'usage

- N'utilisez ce lab qu'avec des **données fictives** ou des données que vous êtes autorisé à traiter.
- Ne branchez pas `EDR_API_URL` sur un EDR de production sans revue humaine du code de `edr_stub.py` et sans gate d'approbation.
- N'exposez jamais les ports du lab sur le réseau (ils sont bindés 127.0.0.1 — gardez-le ainsi).
- Pour un déploiement réel, suivez [production.md](production.md) : TLS, secrets manager, RBAC, feeds CTI réels, file d'attente, observabilité, HA et revue humaine formelle.
- Pour une distribution interne, épinglez `SOC_TRIAGE_REF` à un tag/commit relu plutôt que de suivre `main`, et vérifiez l'intégrité du script d'installation avant de l'exécuter.
