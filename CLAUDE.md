# homelab-k8s

GitOps repo for the Talos homelab. ArgoCD (`root` app) syncs `infra/argocd-apps/` from `master`:
anything pushed to master gets deployed. Comments in manifests are in French.

## Cluster
- `talosmaster` 192.168.10.121: control plane, 16 CPU / 64 GB, GTX 1050 (GPU not labeled/used). talosctl endpoint.
- `talosnode1` 192.168.10.120: worker, 12 CPU / 32 GB, RTX 4060 (time-sliced x4). Traefik runs here (hostNetwork). NAS workloads are pinned here.
- `talos-wvd-ehu` 54.38.69.139: OVH remote worker. Longhorn has a disk there too, so 3-replica volumes replicate over the WAN.
- Storage: Longhorn (`longhorn` SC, 3 replicas; `longhorn-single` = 1 replica, strict-local, for Wazuh). talosmaster Longhorn disk = SSD `/var/mnt/longhorn` (see Open items). Ingress: Traefik, hosts `*.home.sachaguerin.fr`.
- DNS: no DNS server in the cluster (AdGuard removed 2026-12-04). The only local DNS is OPNsense Unbound (192.168.10.1):
  host override `*.home.sachaguerin.fr` → 192.168.10.120 (Traefik). The names are not in public DNS.
- Talos node patches: `talos/patches/`, applied with `talosctl -n <ip> [-e 192.168.10.121] patch mc --patch @file`.

## Conventions
- Helm charts: an Argo Application with `valuesObject` in `infra/argocd-apps/<name>.yaml`.
  Raw manifests: `apps/<name>/` plus an Application pointing at it.
- Namespaces that need hostPath/hostNetwork get `pod-security.kubernetes.io/enforce: privileged` through `managedNamespaceMetadata`.
- ArgoCD gotcha: Ingresses never report Healthy (Traefik has a ClusterIP service and doesn't publish an address).
  Plain syncs still finish. But a sync with hooks (PostSync jobs) or a failed resource sits in "waiting for healthy state of Ingress" forever.
  Unstick it: `kubectl -n argocd patch application <app> --type merge -p '{"status":{"operationState":{"phase":"Terminating"}}}'`.

## Control tower (observability), added 2026-12-03
- **Metrics**, `monitoring` app: kube-prometheus-stack 94.4.1, pinned on talosmaster. Admission webhooks and operator TLS are disabled
  (their hooks stalled the Argo sync). Extra pieces in `apps/monitoring/`: Grafana/Prometheus/Alertmanager ingresses, Longhorn ServiceMonitor,
  `nvidia-gpu-exporter` DaemonSet (NVML, runtimeClass nvidia, requests no GPU slice) + PodMonitor.
  Grafana dashboards in the "Homelab" folder: node-exporter-full (hardware), k8s global/nodes/pods, Longhorn, Traefik, NVIDIA GPU.
  Grafana admin comes from the `grafana-admin` secret (created by hand, not in git).
- **Logs (ELK)**: `eck-operator` app (ECK 3.5.0, ns elastic-system) + `logging` app (`apps/logging/elk.yaml`):
  Elasticsearch `logs` (single node, 50Gi, talosmaster), Kibana (kibana.home.sachaguerin.fr), Filebeat Beat DaemonSet on every node.
  No Logstash: Filebeat writes straight to ES. ILM `filebeat`: daily rollover, deleted after 7 days.
  Kibana login: user `elastic`, password from
  `kubectl -n logging get secret logs-es-elastic-user -o jsonpath='{.data.elastic}' | base64 -d`.
- Elastic version is 9.5.7. 9.5.8 appears in artifacts-api but has no published image. ECK refuses downgrades,
  so a wrong version bump means deleting the Elasticsearch/Kibana/Beat CRs (ES data is lost).
- **Talos logs**: `talos/patches/logging.yaml` sends service logs to tcp 127.0.0.1:12345 and kernel logs to :12346.
  Filebeat (hostNetwork) receives them, tagged `talos`; fields are under `talos.*`. Applied to .121 and .120, not to the OVH node.

## Tower Control (custom UI), added 2026-12-04
- http://tower.home.sachaguerin.fr: one page that aggregates node hardware (CPU/RAM/disk/temps/net/GPU), 1h–24h trends,
  a pod table (CPU, memory, restarts, problems), firing alerts, and a live log tail with filters plus a volume histogram.
  Clicking a pod jumps to its logs.
- Node detail drawer: click a node card, or a node name in the pod table (deep link `#node=<name>`, Esc closes). It shows machine/BIOS/OS facts,
  node conditions, capacity (real usage vs pod requests vs allocatable), per-node trends (CPU by mode, memory, network, disk I/O, top 6 sensors, GPU),
  the pods on that node with their requests, physical disks (Longhorn iSCSI volumes summarized), filesystems, active NICs, sensors with critical
  thresholds, and that node's logs with its noisiest error sources. The tower's nginx access log is off, because its own polling flooded the log views.
- Code: `apps/tower/index.html` (vanilla JS/SVG, no build step) + `default.conf.template` (nginx). Kustomize `configMapGenerator`
  is used so that any page change redeploys the pod. Argo app `tower`, deployed in ns `logging` (needed to mount the ECK CA `logs-es-http-certs-public`).
- nginx proxies whitelisted paths: `/api/prom/{query,query_range,alerts}` (GET), `/api/tower/` (sidecar) and `/api/es/search` (POST,
  fixed to `filebeat-*/_search`). ES access uses the `tower` user (file realm, role `tower_reader` = read on filebeat-*).
- Auth (since 2026-12-04): sidecar `api` (`apps/tower/api.js`, Node, no deps, 127.0.0.1:8081) behind nginx `auth_request`. Page `/login`
  signs in or creates an account; sign-up needs the invitation code (admin sees it in Tower › Account, or
  `kubectl -n logging get secret tower-users -o jsonpath='{.data.store\.json}' | base64 -d | jq -r .invite`).
  Sessions are HMAC cookies (30 days); accounts (scrypt hashes, role operator), session key and invite live in secret `tower-users`
  (created by the sidecar; deleting it logs everyone out and resets the code). Built-in `admin` keeps the `tower-auth` `ui-password`
  and can list/delete accounts. Basic auth headers are still accepted (scripts); mutating requests need header `X-Tower-Request: 1` (CSRF).
- Workload control (`/api/tower/…`, ServiceAccount `tower`, ClusterRole `tower-api`): restart/stop/start/scale Deployments and
  StatefulSets, restart DaemonSets, delete pods, create a Deployment (+ Service if a port) and delete only those created by Tower
  (label `app.kubernetes.io/managed-by: tower`). `kube-system` is read-only. Stop saves replicas in annotation `tower.sachaguerin.fr/replicas`.
  Every action is logged by the sidecar ("tower action …", field `tower_audit`). Self-check: `node apps/tower/api.test.js`.
  `argocd-cm` (live, not in git; patched 2026-12-04) has `resource.customizations.ignoreDifferences.apps_{Deployment,StatefulSet,DaemonSet}`
  for `.spec.replicas`, the `restartedAt` annotation and `.spec.template.spec.nodeSelector."kubernetes.io/hostname"` (not DaemonSet), so self-heal
  keeps Tower's stop/scale/restart/move. A sync from a git change re-applies replicas and the git node. If Argo CD is reinstalled, re-apply that patch.
- Storage section (`GET /api/tower/storage`, refreshed every 60 s): every PVC with its PV, Longhorn volume (state, robustness, attached node,
  replica nodes, unscheduled/failed replicas) or SMB share (`//192.168.10.33/<share>`), usage from `kubelet_volume_stats_*` (SMB = whole share),
  the pods using it; Longhorn disk per node (used, allocated vs usable, replicas) and SMB share cards. Also in the node drawer (volumes attached /
  replicated / mounted on that node; the TrueNAS drawer lists the shares it serves) and in the pod detail (Used, Health, Where).
- Notifications (since 2026-12-05), two channels with the same per-device choices:
  native APNs in the iOS app (paid Apple team: CI ad-hoc signs with `TowerControl.entitlements` aps-environment, SideStore keeps it; the app's
  `Sources/Push.swift` asks iOS, then hands {token, topic = installed bundle id, sandbox} to the page through the `tower` script message /
  `window.towerNativeUpdate`, and the page POSTs `/api/tower/push/apns` with the session; Account › Notifications › Enable inside the app).
  The sidecar sends over HTTP/2 to api(.sandbox).push.apple.com with the .p8 key from secret `tower-apns` (APNS_KEY, APNS_KEY_ID,
  APNS_TEAM_ID; created by hand, same key as spotifiak; optional env, restart the pod after creating it).
  Web Push for the home-screen web app: Safari › https://tower.home.sachaguerin.fr › Share › Add to Home Screen, open it, Account › Notifications › Enable.
  `manifest.webmanifest`, `sw.js`, icons are public in nginx. The sidecar keeps VAPID keys and subscriptions (per device: critical, warning,
  temperature, actions) in `tower-users` and encrypts (RFC 8291) itself. Alertmanager's only receiver is a webhook to
  `http://tower.logging.svc/hooks/alertmanager` (Bearer token: SealedSecrets `tower-auth/alert-hook-token` and `monitoring/tower-alert-hook`, same value);
  info alerts and Watchdog go to "null". Tower actions (move, stop, start, scale, restart, delete, create) notify too. PrometheusRule
  `apps/monitoring/temperature-rules.yaml`: `tower:temp_celsius` (label `host`), CPU/board > 85/95 °C, HDD > 55/60, NVMe > 75/82, GPU > 85/92,
  label `category: temperature`. Test a push from Account › Send a test, or fire an alert:
  `kubectl -n monitoring exec alertmanager-monitoring-kube-prometheus-alertmanager-0 -c alertmanager -- amtool alert add Test severity=warning --alertmanager.url=http://localhost:9093`.
- The `tower` Argo app uses ServerSideApply (the page + icons ConfigMap is over the 256 KB last-applied annotation limit).
- Pod detail (click a pod anywhere): node, IPs, controller, containers with ports and requests, Services with Ingress URLs, volumes with PVC
  (size, class, access, status), events. `GET /api/tower/pods/<ns>/<name>`. Move: `POST …/move {node}` pins the pod's Deployment/StatefulSet
  with nodeSelector `kubernetes.io/hostname` (all its replicas). Refused for DaemonSets, bare pods, hostPath volumes, required node affinity;
  nodes lacking a nodeSelector label or an extended resource (GPU), not Ready or cordoned are greyed out. A Deployment with a RWO PVC and a
  RollingUpdate strategy is scaled to 0, moved, then scaled back (otherwise the new pod waits forever for the volume).
  Secrets are SealedSecrets (`apps/tower/sealed-secret.yaml`, `apps/logging/tower-es-user.sealed.yaml`).
- Filebeat adds `tower.node` (the k8s node name) to every event, so Talos logs can be filtered by node.
- The colors follow the dataviz reference palette, dark mode only (slots 1–3, validated all-pairs against #191919). Node colors are fixed per name.
- Local preview: a small Node proxy that serves the working-copy index.html and forwards `/api/*` to Traefik with basic auth;
  screenshot with `~/.cache/ms-playwright/chromium_headless_shell-1155/chrome-linux/headless_shell --screenshot`.

## Appliances in Tower (OPNsense 192.168.10.1, TrueNAS SCALE 192.168.10.33), added 2026-12-04
- Metrics: Prometheus job `appliances` (`additionalScrapeConfigs` in `monitoring.yaml`) scrapes node_exporter on :9100, label
  `appliance` = name shown in Tower. Tower lists them after the k8s nodes (status from `up`, no pods/kubelet). FreeBSD node_exporter
  has no MemAvailable/hwmon: Tower uses `MEM_*`/`TEMP_MAX` fallbacks. The NAS card shows data-pool usage; the router card has no disk meter.
  OPNsense: plugin os-node_exporter (listen on LAN). TrueNAS: custom app `prom/node-exporter` (host network + pid, `/:/host:ro,rslave`, `--path.rootfs=/host`).
- Logs: Filebeat UDP syslog inputs on every node (hostNetwork). Devices send to 192.168.10.121 (talosmaster; was .120, off since 2026-12-11): OPNsense → udp 5514, TrueNAS → udp 5515.
  The port sets `tower.node` (the global add_fields skips events that already have it). Tag `syslog`; app name is in `log.syslog.appname`.
  RFC 3164 timestamps (TrueNAS) have no zone: the syslog processor reads them as Europe/Paris.
- Set up 2026-12-04 through the APIs: OPNsense 26.7.10p2, os-node_exporter listening on 192.168.10.1:9100 only, remote syslog destination.
  TrueNAS 25.10: custom app `node-exporter` (prom/node-exporter:v1.11.0, listens on 192.168.10.33:9100), `syslogservers` in system/advanced.
  TrueNAS DNS was 192.168.10.51 (dead since AdGuard was removed), now 192.168.10.1.
- Per-kind views: scrape label `kind` (router | nas; k8s nodes are "k8s") picks the card and drawer layout. Drawer panels carry
  `data-kinds`; the kind-specific panels are rendered into `#d-kind` by `renderRouter` / `renderNas`.
  Router: WAN/VPN rates, interfaces table (roles from `IFACE_ROLE` in index.html: igb0 WAN, igb1 LAN, wg0 WireGuard), per-interface charts,
  firewall pass/block from `filterlog` (parsed by a Filebeat script processor into `fw.action`, `fw.interface`, `source.ip`, `destination.port`).
  NAS: pool health (`node_zfs_zpool_state`), pool used/free (sum of dataset usage, snapshots excluded), largest datasets with I/O, ARC, NFS, drive temps (drivetemp).
- VPN (since 2026-12-07): `GET /api/tower/vpn` (sidecar) reads OPNsense `/api/wireguard/service/show` (15 s cache) and returns tunnels and peers
  (name, online = handshake ≤ 300 s like OPNsense, last handshake, endpoint, tunnel IPs, rx/tx; no private/preshared keys). Shown in the router drawer
  ("VPN · WireGuard") and as "VPN peers" on the router card. Needs secret `tower-opnsense` (OPNSENSE_KEY, OPNSENSE_SECRET; created by hand, optional env,
  restart the pod) from an OPNsense user whose only privilege is WireGuard status. The OPNsense cert is self-signed and not verified.
- Tower memory counts the ZFS ARC (`node_zfs_arc_size`) as available, otherwise TrueNAS always shows ~90 %. OPNsense exposes no temperature.

## Tower Control iOS app, added 2026-12-04
- `ios/TowerControl`: a SwiftUI app wrapping the deployed page in a WKWebView, so the app follows the web UI with no rebuild.
  It holds the URL and user in UserDefaults and the basic-auth password in the Keychain, and has pull-to-refresh, an offline/retry screen,
  and opens links to other homelab UIs in Safari. HTTP is allowed via `NSAllowsArbitraryLoadsInWebContent`.
  It works only on the LAN or over the VPN, like the web page.
- The project is generated by XcodeGen from `project.yml`; no .xcodeproj is committed. The app icon is rendered from SVG (source in git history, `ios/icon.png`).
- CI `.github/workflows/ios-tower.yml` (macos-15) builds an **unsigned** IPA (SideStore re-signs it), version `1.0.<run_number>`,
  release `tower-ios-v1.0.<n>`, then commits `ios/sidestore-source.json` (generated by `ios/make_source.py`; its path is outside the trigger paths, so no loop).
- SideStore source: https://raw.githubusercontent.com/Astri4-4/homelab-k8s/master/ios/sidestore-source.json
- The web UI is responsive (phone breakpoint at 700px; grid items have `min-width: 0` so wide tables don't stretch the page).

- **Widgets** (extension `TowerWidgets`, `ios/TowerControl/Widgets/`, iOS 17+): small (one node: configured, else a node that is down, else the busiest),
  medium (bars for 3 nodes), large (rings), lock screen rectangular. Configured in the widget itself (long press › Edit widget): Tower URL + the
  read-only `phonebox-token`. They use the token-gated `/phonebox/api/query` over HTTPS, so no password and no App Group (SideStore-friendly).
  Refresh ~15 min (iOS budget). Off the LAN they show the last values with the time in orange. `Widgets/TowerData.swift` is Foundation-only:
  test it on Linux with `docker run --rm -v "$PWD":/src -w /src swift:6.4 bash -c 'swiftc -o /tmp/t Widgets/TowerData.swift Tests/main.swift && /tmp/t'` (from ios/TowerControl).

## PhoneBox tile, added 2026-12-04
- `apps/tower/phonebox.html`, served at https://tower.home.sachaguerin.fr/phonebox/?t=<token>: node CPU/RAM/temp rings, plus GPU,
  ready state, pod and alert counts, refreshed every 10 s. Its layout adapts to the tile size (rings, stacked rings, or bars;
  CSS container queries `tile` and `node`). Params: `nodes=a,b`, `title=`, `bg=card`.
- Meant for a PhoneBox (Astri4-4/phonebox-ios) **Custom HTML** widget with a web page by address. PhoneBox iframes can't do basic auth,
  so nginx checks a token instead: `?t=` must equal `PHONEBOX_TOKEN` (tower-auth key `phonebox-token`). The token opens only
  `/phonebox/` and `/phonebox/api/query` (Prometheus instant query, GET). Get it with:
  `kubectl -n logging get secret tower-auth -o jsonpath='{.data.phonebox-token}' | base64 -d`
- The tower ingress now has a Let's Encrypt cert (`tower-tls`, cert-manager DNS-01), because the iOS app has no ATS exception. HTTP still works.
- PhoneBox iOS needed a fix to load https pages in widget iframes (`FramePolicy`, commit d7d08a9, release 1.0.5+).

## Minecraft (modded servers from Tower), added 2026-12-14
- Argo app `minecraft` (`apps/minecraft/`, ns `minecraft`, privileged): only **mc-router** (itzg/mc-router 1.57.4, hostNetwork on
  talosmaster:25565), the SealedSecret `minecraft` (`rcon-password`, `restic-password`) and Tower's Role there. The servers themselves are
  **not in git**: Tower creates them (section Minecraft › + New server, paste a CurseForge or Modrinth link).
- A server = StatefulSet + Service with the **same name** (mc-router's auto-scale finds the StatefulSet through `spec.serviceName`), PVC
  `<name>-data` (Longhorn), ConfigMap `<name>-players` (whitelist, ops). Labels `app.kubernetes.io/managed-by: tower`,
  `tower.sachaguerin.fr/kind: minecraft`; the pack spec is JSON in annotation `tower.sachaguerin.fr/minecraft`. Image
  `itzg/minecraft-server:java<21|17|25|8>`, TYPE `AUTO_CURSEFORGE` (built-in CF key, Java 17+) or `MODRINTH`. Pinned to talosmaster.
- Addresses: `<name>.mc.home.sachaguerin.fr` (LAN/VPN, Unbound wildcard) and `<name>.mc.sachaguerin.fr` (internet: Cloudflare `*.mc` DNS-only
  record to the home IP + OPNsense NAT WAN tcp/25565 → 192.168.10.121). mc-router drops unknown hostnames.
- Sleep/wake: mc-router scales a server to 0 after 15 min without players; a login wakes it (the player is kicked with a "waking up" message
  and retries). Tower Stop = replicas 0 + Service annotation `mc-router.itzg.me/autoScaleUp: "false"` (a join does not wake it); Start removes it.
  Tower states: online, starting, asleep, stopped, failing.
  First boot: mc-router arms its sleep timer when the Service appears (only a player resets it), which killed a pack still installing.
  So Tower creates the Service (and re-marks it on Settings edits) with `mc-router.itzg.me/autoScaleDown: "false"` +
  `tower.sachaguerin.fr/first-boot: "true"`; a 60 s loop in the sidecar removes both once the server is ready. After that the server
  stays up until a player has joined and left (no timer is armed before). CurseForge version = file id (`CF_FILE_ID`, must be the
  client pack, not the Server Pack: no manifest.json) or part of the file name (`CF_FILENAME_MATCHER`, e.g. `0.1.4`).
- **Server packs** (source `serverpack`, added 2026-12-14): the user uploads the pack's server zip in Tower (new-server dialog, or Settings for
  a new version). `PUT /api/tower/minecraft/upload/<name>?mode=new|update` (raw body, ≤ 4 GB; nginx location with
  `proxy_request_buffering off`; Traefik entrypoint `readTimeout` raised to 15m) streams it to the NAS share as `_packs/<name>.zip`
  (Tower's api container runs as uid 1000 and mounts the NFS share at `/nas`). Tower reads the zip (manifest.json, variables.txt,
  server-setup-config.yaml, start scripts, installer/library jar names) to find loader, MC version and loader version and suggests Java;
  the user can correct them. The server runs `TYPE=NEOFORGE|FORGE|FABRIC|QUILT` + `VERSION` + loader version + `GENERIC_PACK=/packs/<name>.zip`
  (share subPath `_packs` mounted read-only): the image installs the loader and unpacks the zip (finds the base folder itself; on a new
  version it removes the previous pack's files listed in `/data/manifest.txt`). Deleting a server with its world deletes its zip.
  Use this when AUTO_CURSEFORGE fails (e.g. a mod whose CDN download returns 403, as `nep-1.21.1-0.8.2.jar` in Project OneBlock).
- **World upload** (card › World, added 2026-12-15): `PUT /api/tower/minecraft/upload-world/<name>` (raw zip ≤ 16 GB, must contain
  a level.dat; its unpacked size must fit in 45 % of the server disk) → NAS `_worlds/<name>.zip`. Init container `world-import`
  (same itzg image, mounts share subPath `_worlds` RW) runs at every start: if the zip is there, current `/data/world` →
  `/data/world.before-import` (previous one dropped), the shallowest folder with level.dat → `/data/world`, zip deleted; a bad zip
  becomes `.failed` and the server starts unchanged. Running server → Tower restarts it; asleep/stopped → at next start. Servers
  created before this get the init container added by the first world upload. Level name stays `world` (itzg `LEVEL` default).
- **Backups / restore** (card › Backups, added 2026-12-15): Tower has no restic, so it runs one-off Jobs in ns `minecraft`
  (`restic/restic:0.17.3`, uid 1000, NFS share + `RESTIC_PASSWORD` from secret `minecraft`; Role `tower-minecraft` has batch/jobs).
  `GET …/<name>/backups` = Job `<name>-snapshots` (`restic --no-lock snapshots --json`, ~10–30 s, cached 2 min, `?fresh=1`).
  `POST …/<name>/restore {snapshot}` runs in the sidecar, state in StatefulSet annotation `tower.sachaguerin.fr/restore`
  (stage stopping → restoring → starting → done | failed, `was` = running/asleep/stopped), resumed if the sidecar restarts:
  wake disabled + replicas 0, wait for the pod to go, Job `<name>-restore` mounts the PVC and restores **only /data/world**
  (`restore --include /data/world`), current world → `/data/world.before-restore` (previous dropped), then back to `was`.
  Other actions on that server are refused (409) during a restore. A failed restore leaves the server stopped with the error on its card.
- Whitelist is always enforced (`ENFORCE_WHITELIST`, online mode). **The image resolves every name on PlayerDB and crash-loops on an unknown
  one**, so Tower checks names on playerdb.co first (and fixes their case). Players are applied live over RCON when the server is up
  (`whitelist add/remove`, `op/deop`) and synced from the ConfigMap at each start (`EXISTING_*_FILE=SYNCHRONIZE`).
- Console: pod log tail (`/api/tower/minecraft/<name>/logs`, Tower's own RCON lines filtered out) + RCON commands. Settings (version,
  memory, Java, MOTD) replace the `mc` container through a JSON patch and restart the server. Delete keeps the world PVC unless asked;
  a new server with the same name reuses it.
- Backups: sidecar `itzg/mc-backup` (restic, every 30 min while someone plays, keep 2 days + 7 daily + 8 weekly) to the NAS NFS share
  `/mnt/Storage/minecraft-backups/<name>` (the nightly restic-truenas job copies it offsite). Restic password = secret `minecraft` key
  `restic-password`: keep a copy outside the cluster. Of the old ATM10 server's tar backups, only `atm10-20261119-215742.tar.zst` (5.8 GB)
  is left in that share; the others (~136 GB) were deleted on the NAS on 2026-12-15 and remain only in older offsite snapshots.
- mc-router debugging: `DEBUG=true` env shows StatefulSet ADD/UPDATE/DELETE and scale decisions; a missing StatefulSet mapping only logs at debug.

## SIEM Wazuh (`apps/wazuh/`, since 2026-12-21)
- Wazuh 4.14.12 (not 5.0: it dropped integratord, syslog input and custom active response). One manager, one indexer, dashboard, all on talosmaster.
  Dashboard https://wazuh.home.sachaguerin.fr, user `admin`, password: `kubectl -n wazuh get secret indexer-cred -o jsonpath='{.data.password}' | base64 -d`.
- Agents reach the manager through Traefik on 192.168.10.121: 1514/tcp events, 1515/tcp enrolment (password: secret `wazuh-authd-pass`), 5516/udp TrueNAS syslog.
- Agent `truenas` = Deployment `wazuh-agent-truenas` in the cluster, nothing on the NAS: `syslog-relay` turns RFC 5424 into RFC 3164 (Wazuh has no decoder
  for 5424, so no rule would match) and the agent reads the file. Its status is the pod's, not the NAS's.
  Traefik replaces the source address, so the manager sees pod IPs. Endpoints: `apps/wazuh/endpoints/README.md`.
- Talos nodes: DaemonSet `wazuh-agent`, group `servers`, container logs + Kubernetes audit, detection only. Talos service logs stay in the ELK.
- CronJob `wazuh-setup` (hourly, `conf/setup.sh`): groups, ISM policy `wazuh-7d`, Tower's limited accounts, alert `WazuhIndexerSyncFailed`.
- Retention: 7 days in the indexer; 90 days on the NAS share `/mnt/Storage/wazuh-archive` (`snapshots/`: OpenSearch repository `nas`, SM policy `nightly`;
  `manager/`: alert logs copied by CronJob `wazuh-archive`), copied offsite by restic. Alert `WazuhSnapshotFailed` after 26 h without a snapshot.
- Alerts of level >= 10 → Alertmanager → Tower push. Brute force → source IP blocked 1 h on the attacked machine; never the LAN, the VPN (10.0.0.0/24) or the nodes.
- Tower › Security (`/api/tower/security`, secret `tower-wazuh` sealed in namespaces wazuh AND logging, same values): agents, alerts, Isolate / Release / Kill / Unblock.
  Isolation expires after 8 h; refused for groups `servers` and `opnsense`. Unblock on OPNsense needs the alias privilege on Tower's API user.
- Gotcha: a manager started with a full disk loses its indexer password (`Authentication finally failed for admin` in the indexer, inventory and CVEs stop,
  alerts continue). Free space, then delete the pod `wazuh-manager-master-0`.
- The manager PVC is 50 Gi live, 20 Gi in git (a StatefulSet template cannot change).

## Offsite backup (restic-truenas)
- CronJob `backup/restic-truenas` (`apps/backup-restic/`), every night at 03:00 UTC, pinned to talosmaster: restic over SFTP to a Hetzner
  storage box (secret `restic-hetzner`: RESTIC_REPOSITORY, RESTIC_PASSWORD, ssh key + config). It backs up the NFS shares Musique, nextcloud,
  immich and minecraft-backups as `/data/<share>`, host `truenas`, tag `nightly`; keeps 7 daily, 4 weekly, 6 monthly, then `check --read-data-subset=5%`.
  Other shares (Jellyfin, Downloads, storage, Games…) are not backed up.
- Alert `OffsiteBackupStale` (`apps/monitoring/backup-rules.yaml`, warning → Tower push): no successful run for 26 h. Default alerts miss a Job
  whose pod never starts: with talosnode1 unplugged, Dec 12–13 2026 had no backup and nothing fired.
- The snapshot size fell from 273 GiB (Dec 11) to 81 GiB (Dec 16) because data was deleted on the NAS, not because of a backup fault:
  `immich/icloud` (57 GiB, between Dec 11 and 14) and the old ATM10 tars (Dec 15). Both are still in snapshot `8cf5f1df` (Dec 11, weekly,
  until ~early Jan 2027) and the Nov 30 monthly `e10d108c` (until ~May 2027).
- Inspect without locking: a pod with the `restic-hetzner` secret (envFrom + ssh key/config mounted at /root/.ssh), then
  `restic --no-lock snapshots` / `ls --long <id>`. Job logs: `kubectl -n backup logs job/<name>` (3 last kept).

## Open items (as of 2026-12-04)
- Verified 2026-12-04: pod logs from all 3 nodes, Talos logs from both home servers, all 12 Prometheus jobs up,
  hwmon temps, cAdvisor, kube-state-metrics, GPU metrics, the 7 Homelab dashboards, Kibana data view `filebeat-*`.
- Filebeat gotcha: `parsers: [{container: ~}]` arrives as `[null]` (the null value is dropped) and every input is rejected.
  Use `container: { stream: all }`.
- Logs of the Elasticsearch pod itself aren't collected: an ECK hint adds a JSON parser that clashes with
  the container parser ("more than one namespace configured accessing 'parsers.0'").
- Talos auditd logs are dropped in Filebeat (SELinux AVC denials for Elasticsearch writes, ~85 % of volume). Remove the drop_event to get them back.
- Commit 2ea673f added `--providers.kubernetesingress.ingressendpoint.ip=192.168.10.120` to Traefik. It has **no effect**
  while the chart's `publishedService` is enabled. Pending decision: revert it, or also set
  `providers.kubernetesIngress.publishedService.enabled: false` (this would make every Ingress Healthy in Argo).
- ES on 3-replica Longhorn includes the OVH disk (synchronous replication over the WAN). Consider a 1-replica StorageClass for ES.
- 2026-12-04 ~06:50: control plane on talosmaster flapped (apiserver refused connections, controller-manager/scheduler restarting),
  etcd "apply request took too long" 300–900 ms, `sda` (system disk, etcd) ~78 % busy. Not investigated yet.
- Not done: SMART disk metrics, Talos logs from the OVH node.
- 2026-12-05 → fixed 2026-12-21: the talosmaster Longhorn node had been evicted (`allowScheduling: false`, `evictionRequested: true`, live patch),
  so it held 0 replicas. Its Longhorn disk was `/var/lib/longhorn` on `sda` (500 GB HDD shared with the system and etcd): re-enabling it made the
  rebuilds stall etcd (fdatasync 2+ s), crash the apiserver and wedge the kubelet (needed `talosctl service kubelet restart`).
  Now (live Longhorn node spec, not in git): disk `ssd` = `/var/mnt/longhorn/` (Crucial 1 TB SSD `sdd`, Talos UserVolumeConfig `longhorn`),
  old HDD disk scheduling off + eviction requested. `concurrent-replica-rebuild-per-node-limit` lowered 5 → 1; put it back once the HDD disk is empty.
  Never put Longhorn data back on `sda`.
