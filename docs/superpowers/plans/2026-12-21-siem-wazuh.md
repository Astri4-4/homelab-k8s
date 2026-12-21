# SIEM Wazuh Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Déployer Wazuh dans le cluster Talos (GitOps) avec agents sur postes et serveurs, rétention 7 j / 90 j, alertes push via Tower et réponse active (auto + manuelle depuis Tower).

**Architecture:** App Argo `wazuh` (Kustomize, `apps/wazuh/`), manager + indexer + dashboard épinglés sur talosmaster. Agents joignent le manager via des entrypoints TCP Traefik. Archives 90 j sur un partage NFS TrueNAS sauvegardé offsite. Alertes → API Alertmanager → webhook Tower existant. Actions manuelles : sidecar Tower → API Wazuh / API OPNsense.

**Tech Stack:** Wazuh 5.0.0 (repli 4.14.x), OpenSearch ISM / Snapshot Management, Traefik 3 (IngressRouteTCP/UDP), Longhorn, SealedSecrets, Node (sidecar `api.js`, sans dépendance), Python 3 (intégration Wazuh), nftables/pf/netsh (scripts de réponse).

**Spec:** `docs/superpowers/specs/2026-12-21-siem-wazuh-design.md`

## Global Constraints

- Tout ce qui est poussé sur `master` est déployé par Argo : committer seulement des tâches vérifiées ; ne jamais committer de secret en clair (SealedSecrets, `kubeseal --controller-namespace sealed-secrets`, vérifier le nom du contrôleur existant).
- Commentaires des manifestes en français.
- Namespace `wazuh`, `pod-security.kubernetes.io/enforce: privileged` via `managedNamespaceMetadata`.
- Tous les pods Wazuh serveur : `nodeSelector: kubernetes.io/hostname: talosmaster`.
- Dashboard : `wazuh.home.sachaguerin.fr` (résout déjà vers 192.168.10.121), TLS Let's Encrypt via cert-manager DNS-01 (même ClusterIssuer que `tower-tls`).
- Ports agents : 1514/tcp (événements), 1515/tcp (inscription) ; syslog TrueNAS : 5516/udp → manager 514/udp.
- Rétention : index chauds 7 jours ; snapshots + logs bruts du manager 90 jours sur `/mnt/Storage/wazuh-archive` (TrueNAS 192.168.10.33).
- Alertes vers Alertmanager à partir du niveau 10 ; `severity=critical` si niveau ≥ 12, sinon `warning`.
- Réponse auto : brute force → blocage IP 3600 s ; liste blanche 192.168.10.0/24, sous-réseau VPN WireGuard (lire dans OPNsense), IPs des nœuds (192.168.10.120, .121, 54.38.69.139).
- Isolement d'un poste : expire seul après 8 h (28800 s) ; refusé pour les agents des groupes `servers` et `opnsense`.
- Tower : actions mutantes avec header `X-Tower-Request: 1`, journalisées via `audit()`, notification `actionMessage`.

## Review Focus

1. Disque de talosmaster plein (indexer qui grossit plus vite que prévu) → ISM supprime à 7 j et une alerte Prometheus prévient à 80 % du PVC (Task 4).
2. Poste éteint ou hors VPN au moment d'une action Tower → réponse claire « agent disconnected », pas de succès silencieux (Task 8, test `validateSecurityAction` + statut agent).
3. Se bloquer soi-même : un brute force depuis le LAN ou le VPN ne déclenche aucun blocage (Task 7, test sur `<white_list>`).
4. Isoler un serveur ou OPNsense par erreur → refusé côté Tower (Task 8, test) ; isolement qui ne se lève jamais → expiration 8 h + `tower-release` (Task 7, test).
5. NAS injoignable → snapshot SM en échec visible (alerte) et l'indexer continue de tourner (Task 4).

---

### Task 1: Prérequis — version, StorageClass, partage NAS

**Files:**
- Create: `apps/wazuh/storageclass.yaml` (StorageClass `longhorn-single` : `numberOfReplicas: "1"`, `dataLocality: strict-local`, `reclaimPolicy: Retain`)
- Create: `apps/wazuh/kustomization.yaml`, `infra/argocd-apps/wazuh.yaml` (path `apps/wazuh`, namespace `wazuh`, `CreateNamespace=true`, `ServerSideApply=true`, managedNamespaceMetadata privileged)

**Interfaces:**
- Produces: StorageClass `longhorn-single` ; export NFS `192.168.10.33:/mnt/Storage/wazuh-archive` (sous-dossiers `snapshots/`, `manager/`), inscriptible par uid 1000 et uid du user `wazuh` de l'image manager (lire `id wazuh` dans l'image) ; décision de version notée en tête de `apps/wazuh/kustomization.yaml`.

- [ ] **Step 1: Choisir la version.** Vérifier que `wazuh/wazuh-manager:5.0.0`, `wazuh/wazuh-indexer:5.0.0`, `wazuh/wazuh-dashboard:5.0.0` existent (`docker manifest inspect`) et que `wazuh-kubernetes` a une branche/tag 5.0.0. Sinon prendre la dernière 4.14.x pour les trois images et les agents. Noter le choix en commentaire.
- [ ] **Step 2: Créer le dataset et l'export NFS** via l'API TrueNAS (`pool/dataset` puis `sharing/nfs`, réseau 192.168.10.0/24), comme pour `minecraft-backups`. Si aucune clé API n'est disponible, demander à l'utilisateur de le faire et s'arrêter.
- [ ] **Step 3: Vérifier le montage** : pod jetable busybox sur talosmaster montant l'export, `touch /m/snapshots/x && rm /m/snapshots/x` en uid 1000. Attendu : pas d'erreur.
- [ ] **Step 4: Commit + push**, vérifier `kubectl get sc longhorn-single` et app `wazuh` Synced.

### Task 2: Stack Wazuh (indexer, manager, dashboard)

**Files:**
- Create: `apps/wazuh/indexer.yaml`, `apps/wazuh/manager.yaml`, `apps/wazuh/dashboard.yaml` (adaptés des manifestes officiels : un seul nœud indexer `discovery.type: single-node`, un seul manager sans worker), `apps/wazuh/manager-ossec.conf` (ConfigMap via `configMapGenerator`), `apps/wazuh/ingress.yaml`, `apps/wazuh/certs.sealed.yaml`, `apps/wazuh/credentials.sealed.yaml`
- Modify: `apps/wazuh/kustomization.yaml`

**Interfaces:**
- Consumes: `longhorn-single` (Task 1).
- Produces: Services `wazuh-indexer:9200`, `wazuh-manager` (1514, 1515, 55000/API, 514/udp), `wazuh-dashboard:5601` ; Secret `wazuh-credentials` (clés `indexer-admin-password`, `api-password`, `authd-pass`) ; ConfigMap de `ossec.conf` que les Tasks 4–7 complètent.

- [ ] **Step 1: Générer les certificats** avec `wazuh-certs-tool.sh` (nœuds `wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard`, admin) dans le scratchpad, les sceller dans `certs.sealed.yaml`, effacer les fichiers en clair.
- [ ] **Step 2: Écrire les manifestes.** Indexer : PVC 100Gi `longhorn-single`, heap 4g. Manager : PVC 20Gi `longhorn-single` pour `/var/ossec/{etc,queue,var,logs/...}` hors archives, mémoire 2Gi. `authd` avec mot de passe (`<use_password>yes`, `<force><enabled>yes</enabled>...` pour réinscription d'un agent du même nom). Dashboard + Ingress TLS.
- [ ] **Step 3: Push, attendre les pods Ready.** Vérifier :
  - `kubectl -n wazuh exec wazuh-indexer-0 -- curl -sk -u admin:$PW https://localhost:9200/_cluster/health` → `"status":"green"` ou `"yellow"`.
  - `curl -sk -u wazuh-wui:$API https://<pod manager>:55000/security/user/authenticate` → JSON avec `token`.
  - `https://wazuh.home.sachaguerin.fr` répond, connexion admin OK, cert valide (`curl -sI`).
- [ ] **Step 4: Si Argo reste « waiting for healthy state of Ingress »**, débloquer avec le patch `Terminating` de CLAUDE.md.

### Task 3: Accès des agents via Traefik + premier agent de test

**Files:**
- Modify: `infra/argocd-apps/traefik.yaml` (ports `wazuh-agent` 1514, `wazuh-enroll` 1515, `wazuh-syslog` 5516/udp, `expose` non requis en hostNetwork)
- Create: `apps/wazuh/ingressroutes.yaml` (`IngressRouteTCP` `HostSNI(\`*\`)` ×2 vers `wazuh-manager`, `IngressRouteUDP` vers 514)

**Interfaces:**
- Produces: `wazuh.home.sachaguerin.fr:1514/1515` joignables du LAN et du VPN.

- [ ] **Step 1: Push**, puis depuis WSL : `nc -zv wazuh.home.sachaguerin.fr 1514` et `1515` → `succeeded`.
- [ ] **Step 2: Agent jetable** : `docker run --rm -e WAZUH_MANAGER=wazuh.home.sachaguerin.fr -e WAZUH_REGISTRATION_PASSWORD=... -e WAZUH_AGENT_NAME=test-wsl wazuh/wazuh-agent:<version>` ; via l'API manager `GET /agents?name=test-wsl` → `status: active`. Supprimer l'agent ensuite (`DELETE /agents?agents_list=<id>&status=all&older_than=0s`).
- [ ] **Step 3: Commit.**

### Task 4: Rétention 7 j / 90 j + offsite

**Files:**
- Modify: `apps/wazuh/indexer.yaml` (`path.repo: /mnt/archive/snapshots`, volume NFS), `apps/wazuh/manager.yaml` (NFS monté sur `/var/ossec/logs/alerts` et `/var/ossec/logs/archives` via subPath `manager/alerts`, `manager/archives`)
- Create: `apps/wazuh/retention-job.yaml` (Job PostSync idempotent qui PUT la politique ISM, le dépôt `nas` et la politique SM via `curl` ; **ou** CronJob horaire si les hooks bloquent la sync — préférer le CronJob, cf. gotcha Ingress), `apps/wazuh/archive-cleanup.yaml` (CronJob quotidien busybox : `find /archive/manager -type f -mtime +90 -delete`), `apps/monitoring/wazuh-rules.yaml` (PrometheusRule)
- Modify: `apps/backup-restic/cronjob.yaml` (volume NFS `wazuh-archive` read-only monté sur `/data/wazuh-archive`)

**Interfaces:**
- Produces: politique ISM `wazuh-7d` (index `wazuh-alerts-*`, `wazuh-archives-*` : delete à `min_index_age: 7d`) ; dépôt `nas` (type `fs`) ; politique SM `nightly` (cron `0 2 * * *` Europe/Paris, `deletion.condition.max_age: 90d`) ; alertes `WazuhIndexerDiskFull` (PVC > 80 %, warning) et `WazuhSnapshotFailed`.

- [ ] **Step 1: Appliquer et vérifier** : `GET _plugins/_ism/explain/wazuh-alerts-*` → politique `wazuh-7d` attachée ; `POST _plugins/_sm/policies/nightly/_start` puis déclencher un snapshot manuel `PUT _snapshot/nas/test-1?wait_for_completion=true` → `"state":"SUCCESS"`, fichiers présents sur le NAS ; supprimer `test-1`.
- [ ] **Step 2: Review Focus 5** : `WazuhSnapshotFailed` = dernier snapshot SM en échec ou absent depuis 26 h. Si aucune métrique n'existe, le CronJob de rétention interroge `GET _plugins/_sm/policies/nightly/_explain` et pousse un échec dans Alertmanager (`curl` API v2, `alertname=WazuhSnapshotFailed`, `severity=warning`). Tester en pointant le dépôt vers un chemin inexistant : l'alerte arrive dans Tower ; remettre le bon chemin.
- [ ] **Step 3: Review Focus 1** : `WazuhIndexerDiskFull` sur `kubelet_volume_stats_used_bytes / capacity > 0.8` pour le PVC de l'indexer. Vérifier dans Prometheus que l'expression renvoie une série.
- [ ] **Step 4: Vérifier le CronJob de ménage** avec un fichier daté `touch -d '100 days ago'` → supprimé ; un fichier récent → conservé.
- [ ] **Step 5: Lancer `kubectl -n backup create job --from=cronjob/restic-truenas test-wazuh`** → logs montrent `/data/wazuh-archive` ; supprimer le job de test.
- [ ] **Step 6: Commit.**

### Task 5: Agents sur les nœuds Talos

**Files:**
- Create: `apps/wazuh/agent-daemonset.yaml`, `apps/wazuh/agent-ossec.conf` (ConfigMap)

**Interfaces:**
- Consumes: Service `wazuh-manager` (Task 2), `authd-pass`.
- Produces: agents `talosmaster`, `talosnode1`, `talos-wvd-ehu`, groupe `servers`.

- [ ] **Step 1: Écrire le DaemonSet** : image agent de la version choisie, tolère tous les taints, `WAZUH_AGENT_NAME` = `spec.nodeName`, groupe `servers`, manager = `wazuh-manager.wazuh.svc`, hostPath en lecture `/var/log` (pods, containers, `audit/kube` sur le control plane), hostPath `/var/lib/wazuh-agent` pour `client.keys` (pas de réinscription en boucle). `localfile` : `/var/log/pods/*/*/*.log` (format `syslog`), `/var/log/audit/kube/*.log` (format `json`). Pas de réponse active (`<active-response><disabled>yes`). Les logs des services Talos restent dans l'ELK seulement (écart assumé, noté dans CLAUDE.md).
- [ ] **Step 2: Vérifier** : API `GET /agents?group=servers` → 3 agents (talosnode1 `never_connected`/`disconnected` tant qu'il est NotReady, accepté) ; un `kubectl auth can-i --as=system:anonymous list pods` sur talosmaster produit une alerte d'audit visible dans le dashboard.
- [ ] **Step 3: Commit.**

### Task 6: OPNsense et TrueNAS

**Files:**
- Modify: `apps/wazuh/manager-ossec.conf` (`<remote><connection>syslog</connection><port>514</port><protocol>udp</protocol><allowed-ips>192.168.10.0/24</allowed-ips>`)

**Interfaces:**
- Produces: agent `opnsense` (groupe `opnsense`) avec la commande de réponse du plugin (blocage via alias `__wazuh_agent_drop`, vérifier le nom réel) ; événements syslog TrueNAS (`predecoder.hostname` = nom TrueNAS).

- [ ] **Step 1: OPNsense** : installer `os-wazuh-agent` (API firmware ou GUI), manager `wazuh.home.sachaguerin.fr`, mot de passe d'inscription, groupe `opnsense`, activer la réponse active. Si l'accès admin API manque, donner la marche à suivre GUI à l'utilisateur et attendre. Vérifier : agent `active`.
- [ ] **Step 2: TrueNAS** : ajouter `192.168.10.121:5516` (UDP) aux `syslogservers` en gardant 5515 vers Filebeat. Vérifier une connexion SSH ratée sur TrueNAS → événement visible (`archives` ou alerte `sshd`).
- [ ] **Step 3: Commit.**

### Task 7: Alertes push et réponse active

**Files:**
- Create: `apps/wazuh/integrations/custom-alertmanager` (wrapper shell Wazuh standard) + `apps/wazuh/integrations/custom-alertmanager.py`
- Test: `apps/wazuh/integrations/test_custom_alertmanager.py`
- Create: `apps/wazuh/endpoints/active-response/linux/tower-isolate.sh`, `tower-release.sh`, `tower-kill.sh`, `tower-unblock.sh` ; mêmes noms en `.sh` pour `macos/` (pf) et `.ps1` + wrapper `.cmd` pour `windows/` (netsh advfirewall)
- Test: `apps/wazuh/endpoints/active-response/linux/test.sh`
- Modify: `apps/wazuh/manager-ossec.conf`

**Interfaces:**
- Produces: `to_alertmanager(alert: dict, now: datetime) -> list[dict]` ; commandes de réponse active `tower-isolate` (stateful, timeout 28800), `tower-release`, `tower-kill` (arg : PID ou nom), `tower-unblock` (arg : IP) — noms utilisés par la Task 8.

- [ ] **Step 1: Test de l'intégration**

```python
a = {"rule": {"level": 12, "id": "5763", "description": "sshd: brute force"}, "agent": {"name": "laptop"},
     "data": {"srcip": "203.0.113.9"}, "timestamp": "2026-12-21T10:00:00.000+0000"}
out = to_alertmanager(a, NOW)
assert out[0]["labels"] == {"alertname": "WazuhAlert", "severity": "critical", "agent": "laptop", "rule_id": "5763", "category": "security"}
assert "203.0.113.9" in out[0]["annotations"]["summary"] and "sshd: brute force" in out[0]["annotations"]["summary"]
assert out[0]["endsAt"] == "2026-12-21T11:00:00Z"   # NOW + 1 h
assert to_alertmanager({**a, "rule": {**a["rule"], "level": 10}}, NOW)[0]["labels"]["severity"] == "warning"
```
Run: `python3 -I apps/wazuh/integrations/test_custom_alertmanager.py` → FAIL puis implémenter (POST JSON vers `hook_url`, stdlib `urllib`) → PASS.
- [ ] **Step 2: Config manager** : `<integration>` `custom-alertmanager`, `hook_url` `http://monitoring-kube-prometheus-alertmanager.monitoring.svc:9093/api/v2/alerts`, `level` 10, `alert_format` json ; scripts montés dans `/var/ossec/integrations` (mode 750, groupe wazuh).
- [ ] **Step 3: Réponse auto + liste blanche** : `<active-response>` `firewall-drop` (Linux/macOS) et `netsh` (Windows), `location local`, `timeout 3600`, règles brute force 5763 (sshd), 60204 (Windows échecs d'ouverture de session), 5551 (PAM), 5712 ; `<global><white_list>` pour chaque entrée de la liste blanche (Global Constraints). Commandes `tower-*` déclarées (`<command>`), sans `<active-response>` automatique.
- [ ] **Step 4: Test des scripts Linux (Review Focus 4)** dans `test.sh` : conteneur `ubuntu` `--cap-add NET_ADMIN` avec nftables ; envoyer sur stdin le JSON AR Wazuh (`{"version":1,"command":"add","parameters":{"extra_args":["<manager_ip>"],"alert":{}}}`) à `tower-isolate.sh` → `curl https://1.1.1.1` échoue, l'IP du manager et le DNS 192.168.10.1:53 restent autorisés ; `command":"delete"` (expiration) puis `tower-release.sh` → trafic rétabli, table `tower_isolate` absente. `tower-kill.sh` refuse PID ≤ 4 et le processus `wazuh-*`. `tower-unblock.sh` retire la règle posée par `firewall-drop`. Run: `bash apps/wazuh/endpoints/active-response/linux/test.sh` → `OK`.
- [ ] **Step 5: Vérifier de bout en bout** : `kubectl -n wazuh exec <manager> -- /var/ossec/bin/wazuh-logtest` avec une ligne brute force SSH depuis 203.0.113.9 → niveau ≥ 10 ; puis une vraie alerte de test (agent de test de la Task 3, 8 échecs SSH) → push reçu dans Tower ; même essai depuis 192.168.10.x → aucun blocage.
- [ ] **Step 6: Commit.**

### Task 8: Section Sécurité dans Tower

**Files:**
- Modify: `apps/tower/api.js` (fonctions pures + routes `security`), `apps/tower/api.test.js`, `apps/tower/index.html` (section « Security », style existant), `apps/tower/tower.yaml` (env `WAZUH_API_URL`=`https://wazuh-manager.wazuh.svc:55000`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_BASIC` depuis le secret `tower-wazuh`, tous `optional: true`)
- Create: `apps/tower/wazuh.sealed.yaml` (secret `tower-wazuh` : un utilisateur API Wazuh limité à `agent:read` + `active-response:command`, un utilisateur indexer en lecture sur `wazuh-alerts-*`)

**Interfaces:**
- Consumes: commandes `tower-isolate|tower-release|tower-kill|tower-unblock` (Task 7) ; `opnGet` et `OPN` existants (ajouter un `opnPost` sur le même modèle).
- Produces:
  - `securityView(agents: object[], alerts: object[], now: number) -> { agents: {id, name, os, group, status, lastSeen, counts: {critical, warning}}[], alerts: {time, agent, level, rule, description, srcip}[] }`
  - `validateSecurityAction(body: {action, agent, arg?}, agents: object[]) -> { error: string } | { command: string, agentId: string, args: string[] }`
  - `GET /api/tower/security` → `securityView(...)` ; `{ configured: false }` sans secret.
  - `POST /api/tower/security/action` → 200 `{}` ; erreurs 400/404/409.

- [ ] **Step 1: Tests (dans `api.test.js`)**

```js
const ag = [{ id: "003", name: "laptop", group: ["windows"], status: "active" }, { id: "001", name: "talosmaster", group: ["servers"], status: "active" },
            { id: "004", name: "mac", group: ["macos"], status: "disconnected" }, { id: "002", name: "opnsense", group: ["opnsense"], status: "active" }];
assert.deepStrictEqual(A.validateSecurityAction({ action: "isolate", agent: "003" }, ag), { command: "tower-isolate", agentId: "003", args: [] });
assert.ok(A.validateSecurityAction({ action: "isolate", agent: "001" }, ag).error, "servers cannot be isolated");
assert.ok(A.validateSecurityAction({ action: "isolate", agent: "002" }, ag).error, "opnsense cannot be isolated");
assert.match(A.validateSecurityAction({ action: "release", agent: "004" }, ag).error, /disconnected/);
assert.ok(A.validateSecurityAction({ action: "isolate", agent: "999" }, ag).error);
assert.deepStrictEqual(A.validateSecurityAction({ action: "kill", agent: "003", arg: "4242" }, ag).args, ["4242"]);
for (const bad of ["1", "4", "a;b", "../x", "", "x".repeat(65)]) assert.ok(A.validateSecurityAction({ action: "kill", agent: "003", arg: bad }, ag).error, bad);
assert.deepStrictEqual(A.validateSecurityAction({ action: "unblock", agent: "002", arg: "203.0.113.9" }, ag).args, ["203.0.113.9"]);
assert.ok(A.validateSecurityAction({ action: "unblock", agent: "003", arg: "203.0.113.999" }, ag).error);
assert.ok(A.validateSecurityAction({ action: "rm", agent: "003" }, ag).error);
const v = A.securityView(ag, [{ "@timestamp": "2026-12-21T10:00:00Z", agent: { name: "laptop" }, rule: { level: 12, id: "5763", description: "brute" }, data: { srcip: "203.0.113.9" } }], Date.parse("2026-12-21T11:00:00Z"));
assert.deepStrictEqual(v.agents.find(a => a.name === "laptop").counts, { critical: 1, warning: 0 });
```
Run: `node apps/tower/api.test.js` → FAIL (`validateSecurityAction is not a function`).
- [ ] **Step 2: Implémenter** `securityView` et `validateSecurityAction` (kill : PID entier > 4 ou nom `^[\w.-]{1,64}$` ; unblock : IPv4/IPv6 via `net.isIP`), les exporter. Run → PASS.
- [ ] **Step 3: Routes** : client `wazuhApi(method, path, body)` (JWT via `POST /security/user/authenticate`, cache du token 10 min, cert non vérifié avec commentaire `shortcut:` comme `opnGet`) ; `GET security` = `GET /agents?select=id,name,os.name,group,status,lastKeepAlive` + recherche indexer `wazuh-alerts-*` (24 h, `rule.level >= 7`, 50 plus récentes). `POST security/action` = `validateSecurityAction` puis `PUT /active-response?agents_list=<id>` `{command: "!<cmd>", arguments: args}`. Pour `unblock` : en plus, `opnPost('/api/firewall/alias_util/delete/<alias>', {address})` ; signaler à l'utilisateur qu'il faut ajouter le privilège alias à l'utilisateur OPNsense de Tower. `audit(who, "security-"+action, ...)` + `notify(actionMessage(...))`.
- [ ] **Step 4: UI** : section « Security » : tableau des agents (nom, OS, statut, vu il y a, compteurs) avec boutons Isolate/Release/Kill…, liste des alertes (heure, agent, niveau, règle, IP source) avec bouton « Unblock IP » ; confirmation avant toute action ; agents déconnectés grisés. Aperçu local (proxy Node de CLAUDE.md) + capture headless_shell.
- [ ] **Step 5: Run `node apps/tower/api.test.js`** → aucune assertion en échec ; push ; dans Tower, isoler l'agent de test de la Task 3 (relancé) → `tower-isolate` reçu (log agent), puis Release.
- [ ] **Step 6: Commit.**

### Task 9: Installation des postes et documentation

**Files:**
- Create: `apps/wazuh/endpoints/README.md` (procédure par OS : Windows 11 = MSI agent + Sysmon avec config olafhartong `sysmonconfig.xml` + `localfile` canal `Microsoft-Windows-Sysmon/Operational` dans le groupe `windows` ; macOS = pkg agent + autorisations Full Disk Access ; Ubuntu 26.04 = paquet apt Wazuh ; pour tous : `WAZUH_MANAGER=wazuh.home.sachaguerin.fr`, `WAZUH_REGISTRATION_PASSWORD`, groupe, copie des scripts `tower-*` dans `active-response/bin` avec droits du service, `remote_commands`/`wazuh_command` uniquement si requis par les scripts), `apps/wazuh/groups/{windows,macos,linux}/agent.conf` (config centralisée poussée via le manager)
- Modify: `CLAUDE.md` (section « SIEM Wazuh » : composants, URLs, ports, secrets et comment les lire, rétention, réponse auto/liste blanche, actions Tower, écarts : services Talos hors Wazuh, pas de réponse sur les nœuds Talos)

- [ ] **Step 1: Écrire README et groupes**, pousser ; vérifier `GET /groups/windows/files/agent.conf` via l'API.
- [ ] **Step 2: L'utilisateur installe les 4 postes** (étape utilisateur). Vérifier `GET /agents?status=active` → 4 postes + serveurs ; sur Windows, une alerte Sysmon de test (ex. `whoami /priv` via une règle Sysmon) visible.
- [ ] **Step 3: Test réel isolement/release sur l'Ubuntu** depuis Tower, puis sur un Windows (l'utilisateur confirme que seul le manager reste joignable, puis tout revient).
- [ ] **Step 4: Mettre à jour CLAUDE.md et la fiche réseau périmée (talosnode1 NotReady, Traefik sur talosmaster, DNS → .121)**, commit.
