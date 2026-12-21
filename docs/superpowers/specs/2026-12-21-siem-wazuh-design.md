# SIEM Wazuh — conception (2026-12-21)

## Intention
Voir les attaques et comportements anormaux sur tout le réseau (serveurs + postes), être prévenu sur le téléphone, et
pouvoir réagir : blocage automatique des attaques évidentes, actions manuelles (isoler un poste, tuer un processus,
débloquer une IP) depuis Tower.

## Périmètre
- Postes : 1 Mac, 2 Windows 11, 1 Ubuntu 26.04. Sur le LAN ou via le VPN WireGuard (OPNsense), jamais exposés autrement.
- Serveurs : les 3 nœuds Talos (talosmaster, talosnode1, talos-wvd-ehu chez OVH), OPNsense, TrueNAS.

## Objectifs / non-objectifs / anti-objectifs
- Objectifs : détection (règles Wazuh), intégrité des fichiers, vulnérabilités des postes, alertes push via Tower,
  réponse auto sur brute force, réponse manuelle depuis Tower, 7 j consultables + 90 j archivés sur le NAS + offsite.
- Non-objectifs : remplacer l'ELK existant (il garde les logs d'exploitation), agir sur le pare-feu des nœuds Talos,
  rendre les 90 jours consultables sans restauration.
- Anti-objectifs : se bloquer soi-même (LAN 192.168.10.0/24 et sous-réseau VPN en liste blanche de toute réponse auto) ;
  saturer le disque de talosmaster ; casser l'ELK ou Tower.

## Approches considérées
- A. Elastic Security (Elastic Agent + Defend sur l'ELK existant) : un seul outil, mais en licence Basic la réaction se
  limite à l'isolement d'hôte.
- **B. Wazuh (choisi par l'utilisateur)** : stack séparée, réponse active scriptable (blocage IP, processus, scripts),
  FIM et vulnérabilités inclus ; coût : un deuxième ensemble à faire tourner.
- Stockage SMB direct pour l'index : écarté, un moteur de recherche ne doit pas tourner sur un partage réseau.

## Décisions
- **Version** : Wazuh 5.0.0 (sortie 2026-12-15, installation neuve donc pas de migration 4→5 plus tard). Repli 4.14.x
  si les manifestes Kubernetes 5.0 ne sont pas utilisables.
- **Déploiement** : manifestes officiels `wazuh-kubernetes` adaptés en Kustomize dans `apps/wazuh/`, app Argo
  `infra/argocd-apps/wazuh.yaml`, namespace `wazuh` en `privileged` (DaemonSet d'agent en hostPath).
  Un seul manager (pas de worker), un seul nœud indexer, le dashboard. Tout épinglé sur talosmaster
  (talosnode1 est NotReady depuis le 2026-12-11).
- **Certificats internes** (indexer, dashboard, manager↔indexer) : générés une fois avec l'outil Wazuh, stockés en
  SealedSecrets. Mots de passe admin/API en SealedSecrets (récupération documentée dans CLAUDE.md).
- **Dashboard** : `https://wazuh.home.sachaguerin.fr` (Ingress Traefik, cert Let's Encrypt via cert-manager DNS-01
  comme `tower-tls`). Le nom résout déjà vers 192.168.10.121 (wildcard Unbound).
- **Connexion des agents** : entrypoints Traefik TCP `wazuh-agent` 1514 et `wazuh-enroll` 1515 (Traefik est en
  hostNetwork sur talosmaster) + `IngressRouteTCP` `HostSNI(*)` vers le Service du manager. Les postes visent
  `wazuh.home.sachaguerin.fr`. Inscription par mot de passe (authd), mot de passe en SealedSecret.
- **Stockage** :
  - Indexer : PVC Longhorn, nouvelle StorageClass `longhorn-single` (1 réplica, `dataLocality: strict-local`), 100 Gi.
    Politique ISM : suppression des index `wazuh-alerts-*` / `wazuh-archives-*` après 7 jours.
  - Archives 90 j : nouveau dataset/partage NFS TrueNAS `/mnt/Storage/wazuh-archive` (export pour les nœuds, SMB
    optionnel en lecture pour l'utilisateur).
    - Snapshot OpenSearch quotidien (Snapshot Management) vers un dépôt `fs` monté depuis ce partage, rétention 90 j.
    - Logs du manager (`/var/ossec/logs/alerts` et `archives`, rotation quotidienne gzip) écrits sur ce partage ;
      CronJob de ménage > 90 jours.
  - Offsite : ajout de `wazuh-archive` à la liste des partages de `apps/backup-restic/cronjob.yaml`.
- **Sources** :
  - Postes : agent Wazuh 5.0 natif. Windows : + Sysmon (config SwiftOnSecurity ou olafhartong) et collecte de
    son canal. macOS : unified logging. Ubuntu : journald/auth.
  - Nœuds Talos : DaemonSet d'agent (tolère le control plane, tourne aussi sur le nœud OVH), lit les logs des
    conteneurs et de l'hôte en hostPath. Détection seulement, pas de réponse sur ces nœuds.
  - OPNsense : plugin `os-wazuh-agent` (installé par l'API, comme os-node_exporter).
  - TrueNAS : syslog supplémentaire vers le manager (récepteur syslog `remote` du manager, port dédié exposé via Traefik
    UDP ou TCP) ; l'envoi existant vers Filebeat est conservé.
- **Alertes** : intégration Wazuh (script custom) qui pousse les alertes de niveau ≥ 10 vers l'API v2 d'Alertmanager
  (`alertname=WazuhAlert`, `severity` dérivée du niveau : ≥ 12 critical, sinon warning, `agent`, `rule`). La route
  existante les livre au webhook Tower → push. Aucun changement de Tower pour la notification.
- **Réponse automatique** : brute force (règles SSH, RDP/échecs d'ouverture de session Windows, macOS) → blocage de l'IP
  source 1 h sur le poste (`firewall-drop` / `netsh` / `pf`). Si l'IP est externe → blocage aussi sur OPNsense
  (réponse active du plugin OPNsense, alias de blocage). Liste blanche : 192.168.10.0/24, sous-réseau VPN WireGuard,
  IPs des nœuds.
- **Réponse manuelle depuis Tower** : nouvelle section « Sécurité » dans Tower (alertes Wazuh récentes par poste) et
  actions qui passent par l'API du manager (`PUT /active-response`) via le sidecar `api.js`, avec journal d'audit et
  CSRF comme les autres actions :
  - isoler / réintégrer un poste (scripts de réponse active custom par OS : ne laisse passer que le manager et le DNS) ;
  - tuer un processus (PID ou nom) ;
  - débloquer une IP (sur le poste et sur OPNsense).
  Les scripts custom sont installés avec l'agent (la config centralisée `agent.conf` ne distribue pas de binaires dans
  `active-response/bin`) ; la config centralisée porte le reste (localfile, Sysmon…).
- **Installation des postes** : script / commande d'installation documentés par OS (variables `WAZUH_MANAGER`,
  mot de passe d'inscription, groupe `windows|macos|linux`). L'utilisateur l'exécute sur chaque poste.

## Laissé au constructeur
- Ressources CPU/mémoire précises (point de départ : indexer 4 Gi de heap, manager 2 Gi).
- Choix exact des règles de brute force et seuils (partir des règles Wazuh par défaut).
- Disposition de la section Sécurité dans Tower (suivre le style existant).
- Configuration Sysmon retenue.

## Risques
- Wazuh 5.0 a 6 jours : manifestes k8s ou agents macOS/Ubuntu 26.04 possiblement immatures → repli 4.14.
- Les scripts d'isolement mal écrits peuvent couper un poste définitivement : chaque script prévoit le retour
  arrière (« réintégrer ») et un délai d'expiration.
- talosmaster porte tout (ELK, Wazuh, Traefik) : surveiller CPU/mémoire/disque (etcd déjà lent sur `sda`).
