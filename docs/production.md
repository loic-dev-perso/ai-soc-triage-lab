# Passage en production (on-premise)

Ce document distingue **ce que le lab démontre** de **ce qu'il faudrait construire** pour un déploiement de production on-premise. Rien de la section « production » n'est implémenté dans ce dépôt : c'est une feuille de route, pas de la documentation de fonctionnalités existantes.

Principe directeur : le lab prouve la **chaîne de tri bornée** (détection → enrichissement → décision JSON strict → proposition → validation humaine). La production ajoute les garanties d'exploitation : confidentialité, intégrité, disponibilité, auditabilité.

## Tableau lab → production

| Domaine | Lab (état actuel) | Production on-premise (à construire) |
|---|---|---|
| **TLS / chiffrement** | TLS désactivé sur Elasticsearch et entre conteneurs ; HTTP simple sur 127.0.0.1 | TLS partout (ES, Kibana, OpenCTI, GLPI, RabbitMQ), certificats internes (PKI d'entreprise), mTLS entre services, HSTS sur les UI |
| **Secrets** | fichiers `.env` / `.env.lab` / `.env.slack` en clair, chmod 600, générés localement | **secrets manager** (Vault, ou équivalent) avec rotation automatisée, injection au runtime, jamais de secret sur disque en clair ; rotation des tokens Mistral/Slack planifiée |
| **RBAC / identités** | compte `elastic` superutilisateur dans les scripts, rôle `lab_kibana` très large, admin OpenCTI unique, client API GLPI sans restriction | rôles **least privilege** dédiés par service et par usage (lecture alertes, écriture statut, notes), SSO/LDAP/SAML, comptes de service nominatifs, revue périodique des habilitations, journalisation des accès admin |
| **Feeds CTI** | base locale fictive `data/threat_intel/*.json` + seed OpenCTI manuel | connecteurs **réels** : feeds STIX/TAXII, MISP, OpenCTI d'entreprise, ThreatFox/etc., synchronisation planifiée, scoring et durées de vie (TLP, valid_until), remplacement du sous-ensemble MITRE local simplifié par le bundle STIX officiel |
| **CMDB** | GLPI seedé avec 10 actifs fictifs ; IP et `EXPOSE_INTERNET` parsés **dans le commentaire** de l'actif | CMDB réelle de l'organisation, champs **normalisés** (pas de parsing de texte libre), synchronisation continue, criticité métier validée par les propriétaires d'actifs |
| **EDR / actions à effet** | `edr_stub.isolate_host()` appelé avec `dry_run=True` forcé = **simulation systématique** dans le lab ; bouton Slack « Isoler » sans effet réel | connecteur EDR réel (CrowdStrike/SentinelOne/Defender…) derrière une **file d'approbation humaine** (double validation pour toute action destructive), journal d'audit immutable, possibilité de rollback |
| **File d'attente / fiabilité** | polling toutes les 15 s + dédup dans `lab/state/state.json` (fichier local) | **file durable** (Kafka/RabbitMQ) entre détection et tri, consumer idempotent, retry avec backoff, dead-letter queue, reprise sur incident sans perte ni doublon |
| **Observabilité** | logs fichiers `lab/state/*.log`, `bash scripts/compose.sh logs` | metrics + traces centralisés (OpenTelemetry/Prometheus/Grafana), alerting **sur l'agent lui-même** (latence, taux d'erreur, dérive de classification, coût tokens), tableaux de bord d'exploitation |
| **Haute disponibilité** | Elasticsearch single-node, `docker compose` sur une machine, pas de reprise | cluster ES multi-nœuds, Kibana/OpenCTI/GLPI répliqués derrière reverse proxy, bases sauvegardées et testées (restore drills), PRA |
| **Revue humaine** | boutons Slack + gate `--apply-actions` ; `validation_humaine_requise` forcée | workflow de validation **formel** (rôles analyste/lead, principe des 4 yeux pour les actions à effet), traçabilité qui a validé quoi et quand, mesures de qualité du tri (précision/rappel suivis dans le temps, revue des erreurs) |
| **Modèle / confidentialité** | API Mistral cloud (`https://api.mistral.ai`), données fictives | passerelle interne via `MISTRAL_BASE_URL` (le code le permet déjà), ou modèle hébergé on-premise ; politique de données : minimisation, pseudonymisation des alertes avant envoi, contrat de non-rétention |
| **Réseau** | tout bindé 127.0.0.1, ports par défaut | segmentation (VLAN SOC), filtrage east-west, allowlist de sorties pour l'agent, pas d'exposition directe des UI |
| **Données** | événements/actifs fictifs ; certains IOC publics cités comme données de test, jamais contactés | données réelles classifiées ; respecter le RGPD et les politiques internes sur les logs de sécurité |

## Ce qui est réutilisable tel quel

- le **contrat de sortie** `TriageDecision` et les garde-fous (`soc_triage/guardrails.py`, `schemas.py`) : schéma strict, denylist d'actions, gate humain — à conserver et à étendre (ex. politique de priorité propre à l'organisation) ;
- les **outils** `lookup_ioc` / `lookup_mitre` / `lookup_opencti` / `lookup_cmdb_asset` : leurs signatures sont stables, seule l'implémentation derrière change (feeds réels, CMDB réelle) ;
- la **boucle de décision** : enrichir → décider en JSON strict → proposer → faire valider ;
- les **tests** comme filet de non-régression (à compléter par des tests d'intégration sur la stack de production).

## Ce qui ne doit pas être repris tel quel

- les secrets en fichiers locaux et les comptes superutilisateur dans les scripts ;
- le parsing du commentaire GLPI pour `EXPOSE_INTERNET` ;
- le stub EDR branché directement sur un EDR de production sans gate d'approbation ;
- l'envoi de contenu d'alertes réelles à une API cloud sans revue juridique et technique ;
- l'absence de file durable, d'observabilité et de HA.

## Démarche recommandée

1. **Pilote en lecture seule** : brancher l'agent sur des alertes réelles **sans aucune action à effet** (statuts/note/Slack uniquement), mesurer précision/rappel et détection d'injection sur un jeu étiqueté maison (méthode de [evaluation.md](evaluation.md)).
2. **Durcir la plateforme** : TLS, secrets manager, RBAC, journalisation — avant toute donnée réelle.
3. **Ajouter les actions à effet une par une**, chacune derrière approbation humaine et audit, en commençant par les moins risquées.
4. **Industrialiser** : file durable, observabilité, HA, PRA, et revue humaine formelle documentée.
