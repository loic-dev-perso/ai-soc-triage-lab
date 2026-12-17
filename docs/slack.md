# Configuration Slack

Le lab poste les alertes triées dans un canal Slack et reçoit les clics de boutons via **Socket Mode** (aucun port à ouvrir, aucune URL publique). Cette page décrit la création de l'app pas à pas, les fichiers de configuration, la validation, les boutons et le dépannage. Sans configuration Slack, le lab fonctionne en **dry-run** : les messages Block Kit exacts sont affichés dans la console (`lab/state/triage.log`).

Les quatre identifiants à collecter sont :

| Variable | Où la trouver | Format |
|---|---|---|
| `SLACK_BOT_TOKEN` | OAuth & Permissions → *Bot User OAuth Token* (après installation dans le workspace) | commence par `xoxb-...` |
| `SLACK_APP_TOKEN` | Socket Mode → token *app-level* généré avec le scope `connections:write` | commence par `xapp-...` |
| `SLACK_SIGNING_SECRET` | Basic Information → App Credentials → *Signing Secret* | chaîne hexadécimale |
| `SLACK_CHANNEL_ID` | détails du canal (colonne « Channel ID » en bas du panneau « About ») | commence par `C` |

## 1. Créer l'app Slack

1. Allez sur https://api.slack.com/apps → **Create New App** → **From scratch**.
2. Nommez l'app (ex. `soc-triage-lab`) et choisissez votre workspace de test.
3. Dans **Basic Information → App Credentials**, notez le **Signing Secret** → `SLACK_SIGNING_SECRET`.

## 2. Activer Socket Mode et créer le token app-level

1. Menu **Socket Mode** → activez **Enable Socket Mode**.
2. Slack demande de créer un token *app-level* : nommez-le (ex. `socket-mode`) et ajoutez le scope **`connections:write`**.
3. Copiez le token généré (il commence par `xapp-...`) → `SLACK_APP_TOKEN`.

Socket Mode étale une connexion WebSocket sortante depuis votre machine : l'app Bolt du lab (`lab/soc_triage_lab/slack_app.py`) reçoit les interactions (clics de boutons) sans endpoint HTTP public.

## 3. Scopes bot et installation dans le workspace

1. Menu **OAuth & Permissions → Scopes → Bot Token Scopes** : ajoutez **`chat:write`** (utilisé par `chat.postMessage` pour poster les alertes ; c'est le seul appel API sortant du code du lab).
2. Toujours dans **OAuth & Permissions**, cliquez **Install to Workspace** (ou **Reinstall to Workspace** après toute modification de scopes) et autorisez.
3. Copiez le **Bot User OAuth Token** (commence par `xoxb-...`) → `SLACK_BOT_TOKEN`.

Les clics de boutons sont reçus via Socket Mode (token app-level) : aucun scope bot supplémentaire n'est nécessaire pour les interactions dans le code du lab.

## 4. Créer le canal et inviter le bot

1. Dans Slack, créez un canal public, par exemple `#soc-triage`.
2. Invitez le bot dans le canal : `/invite @soc-triage-lab` (sinon `chat.postMessage` échouera avec `not_in_channel`).
3. Récupérez l'**ID du canal** : ouvrez le canal → nom du canal en haut → panneau « About » en bas → **Channel ID** (commence par `C`) → `SLACK_CHANNEL_ID`.

## 5. Renseigner les fichiers .env

L'installateur interactif (`bash scripts/install.sh`) demande ces quatre valeurs sur `/dev/tty` (saisie masquée) et les écrit pour vous. Pour les renseigner manuellement :

`lab/.env.slack` (gitignoré, **permissions 600**) :

```dotenv
SLACK_BOT_TOKEN=xoxb-...
SLACK_APP_TOKEN=xapp-...
SLACK_SIGNING_SECRET=...
SLACK_CHANNEL_ID=C...
```

`.env` à la racine (gitignoré, permissions 600) — écrit par l'installateur :

```dotenv
SLACK_DRY_RUN=0
```

Permissions : `chmod 600 lab/.env.slack .env`.

Variante avancée : `lab/soc_triage_lab/config.py` lit `SLACK_ENV_FILE` (définissable dans `lab/.env.lab`) pour charger les secrets Slack depuis un autre chemin que `lab/.env.slack`. Les variables d'environnement du shell priment toujours sur les fichiers.

## 6. Valider la configuration (auth.test)

L'installateur effectue ce contrôle automatiquement (ignorable avec `SKIP_SLACK_CHECK=1`, y compris lorsque la configuration Slack existait déjà). En manuel, en passant le token par stdin pour qu'il n'apparaisse pas dans la liste des processus :

```bash
printf 'header = "Authorization: Bearer %s"\n' "$SLACK_BOT_TOKEN" \
  | curl -fsS --config - https://slack.com/api/auth.test
```

Réponse attendue : un JSON avec `"ok": true` (et les champs `url`, `team`, `user`, `bot_id`). Si `"ok": false` avec `error: "invalid_auth"`, le token est révoqué ou invalide — régénérez-le (voir dépannage).

Puis lancez la démo : `bash run_demo.sh`. L'installateur lance l'app Socket Mode via `bash scripts/agent.sh start` uniquement si les quatre valeurs sont présentes **et** `SLACK_DRY_RUN` n'est pas `1`.

## 7. Ce qui est posté, et les boutons

La boucle de tri (`lab/soc_triage_lab/triage.py`) poste un message selon la classification de l'agent :

- **`vrai_positif_probable`** → message « 🚨 Vrai positif probable » : règle, hôte, utilisateur, source/destination, IOC trouvés, techniques MITRE, confiance, justification de l'agent, bandeau de garde-fou si une injection de prompt a été détectée, et **deux boutons** ;
- **`a_investiguer`** → message « 🟡 Doute — investigation recommandée » : éléments **pour** / **contre** le vrai positif, raisonnement de l'agent, et le bouton **Prendre en charge** ;
- **`faux_positif`** → **aucun message Slack** (alerte passée à `closed`, décision indexée dans `soc-triage-decisions`).

Les boutons (définis dans `lab/soc_triage_lab/slack_blocks.py`, traités par `lab/soc_triage_lab/slack_app.py`) :

| Bouton | `action_id` | Effet réel |
|---|---|---|
| **Prendre en charge** | `take_ownership` | passe l'alerte Elastic au statut **`in-progress`** (`POST /api/detection_engine/signals/status`) et **l'assigne** à `slack:<votre-username>` (`POST /api/detection_engine/signals/assignees`) ; confirmation postée en thread |
| **🧪 Isoler l'hôte (v2)** | `isolate_host` | appelle le **stub EDR** `lab/soc_triage_lab/edr_stub.py` avec `dry_run=True` forcé par le handler : **simulation systématique dans ce lab**, même si `EDR_API_URL` est défini (aucun appel réseau) ; confirmation en thread |

Chaque bouton embarque un `value` JSON `{"alert_id": ..., "host": ...}` qui permet au handler de retrouver l'alerte.

### Tester les boutons sans Slack (simulation)

`slack_app.py` expose un mode `--simulate` qui rejoue la logique du handler sans workspace :

```bash
PYTHONPATH=lab:. uv run python -m soc_triage_lab.slack_app \
  --simulate take_ownership --value '{"alert_id":"<id_alerte>","host":"WS-DEV-07"}'
```

Options : `--slack-user` / `--slack-username` (identité du cliqueur simulé, utilisée pour l'assignation `slack:<username>`). La réponse qui serait postée en thread est affichée. Nécessite la stack Elastic joignable (le handler écrit le statut via l'API Kibana).

## 8. Mode dry-run

- `SLACK_DRY_RUN=1` dans `.env` (racine), **ou** configuration Slack incomplète/absente → `SlackPoster` (`lab/soc_triage_lab/slack_client.py`) **affiche le JSON Block Kit exact** qui serait posté (dans `lab/state/triage.log`) et ne contacte pas Slack ;
- dans ce mode, `scripts/agent.sh start` **ne lance pas** l'app Socket Mode (message « Slack non configuré ou SLACK_DRY_RUN=1 ») ;
- le dry-run est le comportement par défaut de l'installateur si vous refusez la configuration Slack.

## Dépannage

| Symptôme | Cause probable | Correction |
|---|---|---|
| `auth.test` renvoie `"ok": false`, `invalid_auth` | token bot révoqué/régénéré | régénérez le token dans OAuth & Permissions, réinstallez l'app, mettez à jour `lab/.env.slack` |
| Installateur : « Token Slack refusé par auth.test » | idem, ou secret mal copié (espaces) | ressaisir les quatre valeurs ; ou `SKIP_SLACK_CHECK=1` pour ignorer le contrôle |
| `chat.postMessage` échoue `not_in_channel` | bot pas invité dans le canal | `/invite @votre-bot` dans `#soc-triage` |
| `missing_scope` | scope `chat:write` absent | ajouter le scope puis **Reinstall to Workspace** (un nouveau token est émis) |
| L'app Socket Mode ne démarre pas | `SLACK_APP_TOKEN` absent/invalide ou scope `connections:write` manquant | vérifier le token app-level dans Socket Mode ; relancer `bash scripts/agent.sh start` |
| « Slack non configuré ou SLACK_DRY_RUN=1 » au démarrage | config incomplète ou dry-run volontaire | renseigner les 4 variables ou passer `SLACK_DRY_RUN=0` |
| Les boutons ne font rien | app Socket Mode arrêtée | `bash scripts/agent.sh status` / `check`, puis consulter `lab/state/slack.log` |
| `channel_not_found` | `SLACK_CHANNEL_ID` incorrect | récupérer l'ID exact dans les détails du canal |
| Messages en double après reconnexion | la boucle déduplique via `lab/state/state.json` | en cas de doute : `bash scripts/reset.sh` puis `bash run_demo.sh` |

Journaux : `tail -f lab/state/slack.log` (app Bolt/Socket Mode) et `tail -f lab/state/triage.log` (posts de la boucle de tri, y compris les blocs en dry-run).

Sécurité : ces tokens donnent accès à votre workspace. Ne les committez jamais (`.gitignore` exclut `.env*`), ne les collez pas dans des tickets ou chats ; s'ils ont fuité, **révoquez-les immédiatement** dans api.slack.com et régénérez-les — voir [security.md](security.md).
