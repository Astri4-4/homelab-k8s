"use strict";
// Tower API: comptes (inscription avec code d'invitation), sessions par cookie signé,
// et actions sur les workloads Kubernetes (redémarrer, arrêter, démarrer, scaler, créer, supprimer).
// Aucune dépendance : Node standard. Tourne en sidecar de nginx (127.0.0.1:8081), qui fait l'auth_request.
// Comptes, clé de session et code d'invitation sont stockés dans le Secret "tower-users" (créé au premier démarrage).
const http = require("http"), https = require("https"), http2 = require("http2"), crypto = require("crypto"), fs = require("fs"), net = require("net"), zlib = require("zlib");

const NS = process.env.POD_NAMESPACE || "logging";
const STORE = "tower-users";
const SA = process.env.SA_DIR || "/var/run/secrets/tower-sa";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";   // compte "admin" historique (secret tower-auth)
const PROTECTED_NS = new Set(["kube-system"]);              // aucune action d'écriture ici
const MANAGED = "app.kubernetes.io/managed-by";
const SAVED_REPLICAS = "tower.sachaguerin.fr/replicas";     // nombre de réplicas avant un "stop"
const SESSION_DAYS = 30;

/* ---------- pure helpers (tested in api.test.js) ---------- */
const USER_RE = /^[a-z0-9][a-z0-9_.-]{2,31}$/;
const DNS_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._\-\/:@]{0,254}$/;
const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const b64u = buf => Buffer.from(buf).toString("base64url");

function hashPassword(password, salt = crypto.randomBytes(16)) {
  const hash = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return { salt: salt.toString("hex"), hash: hash.toString("hex") };
}
function checkPassword(password, rec) {
  if (!rec || !rec.salt || !rec.hash) return false;
  const h = crypto.scryptSync(password, Buffer.from(rec.salt, "hex"), 64, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(rec.hash, "hex");
  return want.length === h.length && crypto.timingSafeEqual(h, want);
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function signSession(key, user, now = Date.now()) {
  const body = b64u(JSON.stringify({ u: user, exp: now + SESSION_DAYS * 864e5 }));
  return `${body}.${b64u(crypto.createHmac("sha256", key).update(body).digest())}`;
}
function verifySession(key, token, now = Date.now()) {
  if (typeof token !== "string" || !token.includes(".")) return null;
  const [body, sig] = token.split(".");
  if (!safeEqual(sig, b64u(crypto.createHmac("sha256", key).update(body).digest()))) return null;
  try { const s = JSON.parse(Buffer.from(body, "base64url")); return s.exp > now ? s.u : null; } catch { return null; }
}
function parseCookies(h = "") {
  const o = {};
  for (const part of h.split(";")) { const i = part.indexOf("="); if (i > 0) o[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
  return o;
}
function validateSignup({ user, password }) {
  if (!USER_RE.test(user || "")) return "Username: 3 to 32 characters, lowercase letters, digits, . _ -";
  if (user === "admin") return "This username is reserved";
  if (typeof password !== "string" || password.length < 10) return "Password: at least 10 characters";
  if (password.length > 200) return "Password too long";
  return null;
}
// Deployment (+ Service if a port is given) from the "new workload" form
function buildWorkload(f, createdBy) {
  const name = String(f.name || ""), ns = String(f.namespace || ""), image = String(f.image || "").trim();
  if (!DNS_RE.test(name) || name.length > 50) return { error: "Name: lowercase letters, digits and -, at most 50 characters" };
  if (!DNS_RE.test(ns)) return { error: "Invalid namespace" };
  if (PROTECTED_NS.has(ns)) return { error: `Namespace ${ns} is protected` };
  if (!IMAGE_RE.test(image)) return { error: "Invalid image reference" };
  const replicas = f.replicas === undefined || f.replicas === "" ? 1 : Number(f.replicas);
  if (!Number.isInteger(replicas) || replicas < 0 || replicas > 10) return { error: "Replicas: 0 to 10" };
  const port = f.port === undefined || f.port === "" || f.port === null ? null : Number(f.port);
  if (port !== null && (!Number.isInteger(port) || port < 1 || port > 65535)) return { error: "Port: 1 to 65535" };
  const env = [];
  for (const line of String(f.env || "").split("\n").map(l => l.trim()).filter(Boolean)) {
    const i = line.indexOf("=");
    if (i < 1 || !ENV_RE.test(line.slice(0, i))) return { error: `Invalid env line: ${line.slice(0, 40)}` };
    env.push({ name: line.slice(0, i), value: line.slice(i + 1) });
  }
  if (env.length > 50) return { error: "At most 50 env variables" };
  const labels = { app: name, [MANAGED]: "tower" };
  const container = { name, image, ...(env.length ? { env } : {}), ...(port ? { ports: [{ name: "http", containerPort: port }] } : {}) };
  const deployment = {
    apiVersion: "apps/v1", kind: "Deployment",
    metadata: { name, namespace: ns, labels, annotations: { "tower.sachaguerin.fr/created-by": createdBy } },
    spec: { replicas, selector: { matchLabels: { app: name } }, template: { metadata: { labels }, spec: { containers: [container] } } },
  };
  const service = port ? {
    apiVersion: "v1", kind: "Service", metadata: { name, namespace: ns, labels },
    spec: { selector: { app: name }, ports: [{ name: "http", port, targetPort: "http" }] },
  } : null;
  return { deployment, service };
}
const KINDS = { deployments: "Deployment", statefulsets: "StatefulSet", daemonsets: "DaemonSet" };
function summarize(kind, o) {
  const l = o.metadata.labels || {}, a = o.metadata.annotations || {}, s = o.status || {};
  const argo = l["argocd.argoproj.io/instance"] || (a["argocd.argoproj.io/tracking-id"] || "").split(":")[0] || null;
  return {
    kind, namespace: o.metadata.namespace, name: o.metadata.name,
    desired: kind === "daemonsets" ? s.desiredNumberScheduled ?? 0 : o.spec.replicas ?? 1,
    ready: kind === "daemonsets" ? s.numberReady ?? 0 : s.readyReplicas ?? 0,
    images: (o.spec.template.spec.containers || []).map(c => c.image),
    argo, tower: l[MANAGED] === "tower", saved: a[SAVED_REPLICAS] ? Number(a[SAVED_REPLICAS]) : null,
    createdBy: a["tower.sachaguerin.fr/created-by"] || null, created: o.metadata.creationTimestamp,
  };
}

/* ---------- pods: detail and move to another node ---------- */
const HOST = "kubernetes.io/hostname";
const nodeReady = n => (n.status?.conditions || []).some(c => c.type === "Ready" && c.status === "True");
const isRWO = pvc => !(pvc.spec?.accessModes || []).some(m => m === "ReadWriteMany" || m === "ReadOnlyMany");
// Why the pod's workload cannot go to `node` (no node: reasons that hold for every node). Empty = it can.
function moveBlockers(pod, owner, node) {
  const spec = pod.spec, why = [];
  if (owner?.kind === "daemonsets") why.push("A DaemonSet runs one pod on every node");
  else if (!["deployments", "statefulsets"].includes(owner?.kind)) why.push("Only pods of a Deployment or StatefulSet can be moved");
  const host = (spec.volumes || []).filter(v => v.hostPath).map(v => v.name);
  if (host.length) why.push(`hostPath volume ${host.join(", ")} keeps its data on ${spec.nodeName}`);
  if (owner?.kind !== "daemonsets" && spec.affinity?.nodeAffinity?.requiredDuringSchedulingIgnoredDuringExecution) why.push("Required node affinity in its manifest: change it in git");
  if (!node) return why;
  if (node.metadata.name === spec.nodeName) why.push("Runs there now");
  if (!nodeReady(node)) why.push("Node not Ready");
  if (node.spec?.unschedulable) why.push("Node cordoned");
  const labels = node.metadata.labels || {};
  for (const [k, v] of Object.entries(spec.nodeSelector || {})) if (k !== HOST && labels[k] !== v) why.push(`Needs node label ${k}=${v}`);
  for (const c of spec.containers) for (const r of Object.keys(c.resources?.requests || {}))
    if (r.includes("/") && !(Number(node.status?.allocatable?.[r]) > 0)) why.push(`Node has no ${r}`);
  return [...new Set(why)];
}
function describePod(pod, { owner, backing = {}, pvcs = {}, services = [], ingresses = [], events = [], nodes = [] }) {
  const m = pod.metadata, spec = pod.spec, st = pod.status || {};
  const cs = Object.fromEntries((st.containerStatuses || []).map(c => [c.name, c]));
  const mounts = {};
  for (const c of spec.containers) for (const vm of c.volumeMounts || []) (mounts[vm.name] ||= []).push(`${c.name}:${vm.mountPath}${vm.readOnly ? " (ro)" : ""}`);
  const labels = m.labels || {};
  const svcs = services.filter(s => s.spec.selector && Object.keys(s.spec.selector).length && Object.entries(s.spec.selector).every(([k, v]) => labels[k] === v)).map(s => ({
    name: s.metadata.name, type: s.spec.type, clusterIP: s.spec.clusterIP,
    ports: (s.spec.ports || []).map(p => ({ name: p.name, port: p.port, targetPort: p.targetPort, nodePort: p.nodePort, protocol: p.protocol })),
    ingresses: ingresses.flatMap(i => (i.spec.rules || []).flatMap(r => (r.http?.paths || []).filter(p => p.backend?.service?.name === s.metadata.name)
      .map(p => ({ name: i.metadata.name, url: `${(i.spec.tls || []).some(t => (t.hosts || []).includes(r.host)) ? "https" : "http"}://${r.host || "*"}${p.path || "/"}` })))),
  }));
  const own = owner?.obj;
  return {
    name: m.name, ns: m.namespace, node: spec.nodeName, ip: st.podIP, hostIP: st.hostIP, phase: st.phase, started: st.startTime, qos: st.qosClass,
    serviceAccount: spec.serviceAccountName, hostNetwork: !!spec.hostNetwork,
    conditions: (st.conditions || []).map(c => ({ type: c.type, status: c.status, reason: c.reason })),
    containers: spec.containers.map(c => ({
      name: c.name, image: c.image, ready: !!cs[c.name]?.ready, restarts: cs[c.name]?.restartCount || 0,
      state: Object.keys(cs[c.name]?.state || {})[0] || "unknown", reason: Object.values(cs[c.name]?.state || {})[0]?.reason,
      ports: (c.ports || []).map(p => ({ name: p.name, port: p.containerPort, hostPort: p.hostPort, protocol: p.protocol || "TCP" })),
      requests: c.resources?.requests || {}, limits: c.resources?.limits || {},
    })),
    volumes: (spec.volumes || []).filter(v => !v.projected?.sources?.some(s => s.serviceAccountToken)).map(v => {
      const type = Object.keys(v).find(k => k !== "name"), claim = v.persistentVolumeClaim?.claimName, pvc = claim && pvcs[claim];
      return { name: v.name, type, source: claim || v.hostPath?.path || v.configMap?.name || v.secret?.secretName || v.nfs?.server && `${v.nfs.server}:${v.nfs.path}` || "",
        mounts: mounts[v.name] || [],
        pvc: pvc ? { phase: pvc.status?.phase, capacity: pvc.status?.capacity?.storage || pvc.spec?.resources?.requests?.storage, storageClass: pvc.spec?.storageClassName,
          accessModes: pvc.spec?.accessModes || [], volume: pvc.spec?.volumeName, ...(backing[claim] || {}) } : claim ? { phase: "Missing" } : null };
    }),
    services: svcs,
    events: events.map(e => ({ type: e.type, reason: e.reason, message: e.message, count: e.count || e.series?.count || 1, last: e.lastTimestamp || e.eventTime || e.metadata.creationTimestamp }))
      .sort((a, b) => String(b.last).localeCompare(String(a.last))).slice(0, 20),
    owner: owner ? { kind: owner.kind, name: owner.name, ...(own ? summarize(owner.kind, own) : {}), pinned: own?.spec?.template?.spec?.nodeSelector?.[HOST] || null } : null,
    moveBlockers: moveBlockers(pod, owner, null),
    nodes: nodes.map(n => ({ name: n.metadata.name, ready: nodeReady(n), current: n.metadata.name === spec.nodeName, blockers: moveBlockers(pod, owner, n).filter(b => !moveBlockers(pod, owner, null).includes(b)) })),
  };
}

/* ---------- storage: PVC → PV → Longhorn volume / SMB share ---------- */
const LH_API = "/apis/longhorn.io/v1beta2/namespaces/longhorn-system";
function backingOf(pv, lh, reps = []) {
  const csi = pv?.spec?.csi, a = csi?.volumeAttributes || {};
  const type = csi?.driver === "driver.longhorn.io" ? "longhorn" : csi?.driver === "smb.csi.k8s.io" ? "smb" : pv?.spec?.nfs ? "nfs" : pv?.spec?.hostPath ? "hostPath" : pv?.spec?.local ? "local" : pv ? "other" : null;
  return {
    type, driver: csi?.driver || null, reclaim: pv?.spec?.persistentVolumeReclaimPolicy || null,
    share: a.source ? `${a.source}${a.subDir ? `/${a.subDir}` : ""}` : pv?.spec?.nfs ? `${pv.spec.nfs.server}:${pv.spec.nfs.path}` : pv?.spec?.hostPath?.path || pv?.spec?.local?.path || null,
    longhorn: lh ? { state: lh.status?.state, robustness: lh.status?.robustness, attachedTo: lh.status?.currentNodeID || null, replicasWanted: lh.spec?.numberOfReplicas,
      actualSize: Number(lh.status?.actualSize) || null, size: Number(lh.spec?.size) || null, dataLocality: lh.spec?.dataLocality, lastBackup: lh.status?.lastBackupAt || null,
      replicas: reps.map(r => ({ node: r.spec?.nodeID, state: r.status?.currentState, failed: !!r.spec?.failedAt })) } : null,
  };
}
function storageView({ pvcs = [], pvs = [], pods = [], volumes = [], replicas = [], lhNodes = [] }) {
  const pvBy = Object.fromEntries(pvs.map(v => [v.metadata.name, v])), lhBy = Object.fromEntries(volumes.map(v => [v.metadata.name, v]));
  const reps = {}; for (const r of replicas) (reps[r.spec?.volumeName] ||= []).push(r);
  const users = {};
  for (const p of pods) if (!["Succeeded", "Failed"].includes(p.status?.phase)) for (const v of p.spec.volumes || [])
    if (v.persistentVolumeClaim) (users[`${p.metadata.namespace}/${v.persistentVolumeClaim.claimName}`] ||= []).push({ pod: p.metadata.name, node: p.spec.nodeName || null });
  return {
    pvcs: pvcs.map(c => ({ ns: c.metadata.namespace, name: c.metadata.name, phase: c.status?.phase, capacity: c.status?.capacity?.storage || c.spec?.resources?.requests?.storage,
      storageClass: c.spec?.storageClassName || null, access: c.spec?.accessModes || [], volume: c.spec?.volumeName || null,
      ...backingOf(pvBy[c.spec?.volumeName], lhBy[c.spec?.volumeName], reps[c.spec?.volumeName]), pods: users[`${c.metadata.namespace}/${c.metadata.name}`] || [] })),
    disks: lhNodes.flatMap(n => Object.entries(n.status?.diskStatus || {}).map(([id, d]) => ({ node: n.metadata.name, id, path: n.spec?.disks?.[id]?.path || d.diskPath,
      max: d.storageMaximum, available: d.storageAvailable, scheduled: d.storageScheduled, reserved: n.spec?.disks?.[id]?.storageReserved || 0,
      schedulable: (d.conditions || []).some(x => x.type === "Schedulable" && x.status === "True"), replicas: Object.keys(d.scheduledReplica || {}).length }))),
  };
}

/* ---------- VPN: WireGuard on OPNsense (GET /api/wireguard/service/show) ---------- */
const OPN = { url: process.env.OPNSENSE_URL || "https://192.168.10.1", key: process.env.OPNSENSE_KEY || "", secret: process.env.OPNSENSE_SECRET || "" };
const WG_ONLINE_S = 300;   // same threshold as the OPNsense WireGuard status page (online vs stale)
// Only whitelisted fields leave the sidecar: wg show also carries private/preshared keys.
function vpnView(rows = [], now = Date.now()) {
  const num = v => Number.isFinite(+v) ? +v : 0;
  const ifs = rows.filter(r => r.type === "interface"), peers = rows.filter(r => r.type === "peer");
  return {
    interfaces: ifs.map(r => ({ if: r.if, name: r.ifname || r.name || r.if, listenPort: num(r["listen-port"]) || null, publicKey: r["public-key"] || null,
      up: r.status ? r.status === "up" : null, peers: peers.filter(p => p.if === r.if).length })),
    peers: peers.map(r => {
      const hs = num(r["latest-handshake"]), age = hs ? Math.max(0, Math.round(now / 1000 - hs)) : null;
      return { if: r.if, name: r.name || null, publicKey: r["public-key"] || null, endpoint: r.endpoint && r.endpoint !== "(none)" ? r.endpoint : null,
        allowedIps: String(r["allowed-ips"] || "").split(/[,\s]+/).filter(x => x && x !== "(none)"),
        handshake: hs ? hs * 1000 : null, online: age !== null && age <= WG_ONLINE_S, rx: num(r["transfer-rx"]), tx: num(r["transfer-tx"]),
        keepalive: num(r["persistent-keepalive"]) || null };
    }).sort((a, b) => b.online - a.online || (b.handshake || 0) - (a.handshake || 0) || String(a.name).localeCompare(String(b.name))),
  };
}
let vpnCache = null;
const opnGet = path => opnCall("GET", path), opnPost = (path, body) => opnCall("POST", path, body);
function opnCall(method, path, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(path, OPN.url);
    // shortcut: OPNsense GUI cert is self-signed on the LAN, so it is not verified; pin it (ca option) if the API ever leaves the LAN
    const r = https.request(u, { method, rejectUnauthorized: false, timeout: 8000,
      headers: { Authorization: "Basic " + Buffer.from(`${OPN.key}:${OPN.secret}`).toString("base64"), Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) } }, res => {
      let data = ""; res.setEncoding("utf8"); res.on("data", c => { data += c; if (data.length > 4e6) r.destroy(new Error("OPNsense reply too large")); });
      res.on("end", () => {
        if (res.statusCode >= 300) return reject(Object.assign(new Error(`OPNsense answered ${res.statusCode}${res.statusCode === 401 || res.statusCode === 403 ? " (API key or its privileges)" : ""}`), { status: 502 }));
        try { resolve(JSON.parse(data)); } catch { reject(Object.assign(new Error("OPNsense sent invalid JSON"), { status: 502 })); }
      });
    });
    r.on("timeout", () => r.destroy(new Error("OPNsense did not answer in 8 s"))); r.on("error", e => reject(Object.assign(e, { status: 502 }))); r.end(body ? JSON.stringify(body) : undefined);
  });
}
async function vpnStatus() {
  if (!OPN.key || !OPN.secret) return { configured: false, interfaces: [], peers: [] };
  if (vpnCache && Date.now() - vpnCache.at < 15000) return vpnCache.v;
  const j = await opnGet("/api/wireguard/service/show?rowCount=-1&current=1");
  const v = { configured: true, at: Date.now(), ...vpnView(j.rows || [], Date.now()) };
  vpnCache = { at: Date.now(), v }; return v;
}

/* ---------- Security: Wazuh agents, alerts and manual active response ---------- */
const WZ = { api: process.env.WAZUH_API_URL || "https://wazuh-manager.wazuh.svc:55000", user: process.env.WAZUH_API_USER || "", password: process.env.WAZUH_API_PASSWORD || "",
  indexer: process.env.WAZUH_INDEXER_URL || "https://indexer.wazuh.svc:9200", idxUser: process.env.WAZUH_INDEXER_USER || "", idxPassword: process.env.WAZUH_INDEXER_PASSWORD || "" };
const OPN_DROP_ALIAS = process.env.OPNSENSE_DROP_ALIAS || "__wazuh_agent_drop";
const SEC_ACTIONS = { isolate: "tower-isolate", release: "tower-release", kill: "tower-kill", unblock: "tower-unblock" };
const SEC_LEVEL = 7, SEC_CRITICAL = 12, SEC_AGENT_LEVEL = 3;   // one agent alone: show the quieter alerts too
const agentGroups = a => [].concat(a.group || []);
// which actions Tower offers for an agent: nodes are detection only, OPNsense can only unblock
const agentActions = a => agentGroups(a).includes("servers") ? [] : agentGroups(a).includes("opnsense") ? ["unblock"] : Object.keys(SEC_ACTIONS);
function securityView(agents = [], alerts = [], now = Date.now(), counts = null) {
  const al = alerts.map(h => ({ time: h["@timestamp"] || h.timestamp || null, agent: h.agent?.name || null, level: +h.rule?.level || 0, rule: String(h.rule?.id || ""),
    description: h.rule?.description || "", srcip: h.data?.srcip || null })).sort((a, b) => String(b.time).localeCompare(String(a.time)));
  const count = name => counts ? counts[name] || { critical: 0, warning: 0 } : { critical: al.filter(x => x.agent === name && x.level >= SEC_CRITICAL).length, warning: al.filter(x => x.agent === name && x.level < SEC_CRITICAL).length };
  return {
    agents: agents.map(a => { const t = Date.parse(a.lastKeepAlive || "");
      return { id: a.id, name: a.name, os: agentGroups(a).includes("servers") ? null : a.os?.name || null,   // servers: the agent runs in a container, its OS is not the machine's
         group: agentGroups(a), status: a.status, lastSeen: Number.isFinite(t) ? Math.min(t, now) : null, counts: count(a.name), actions: agentActions(a) }; })
      .sort((a, b) => (b.status === "active") - (a.status === "active") || String(a.name).localeCompare(String(b.name))),
    alerts: al };
}
function validateSecurityAction(body, agents) {
  const { action, agent } = body || {}, arg = String(body?.arg ?? "").trim();
  if (typeof action !== "string" || !Object.hasOwn(SEC_ACTIONS, action)) return { error: "Unknown action" };
  const a = agents.find(x => x.id === agent); if (!a) return { error: "Unknown agent", status: 404 };
  if (!agentActions(a).includes(action)) return { error: `${a.name} does not accept "${action}"` };
  if (a.status !== "active") return { error: `${a.name} is ${a.status}: the action would not reach it`, status: 409 };
  let args = [];
  if (action === "kill") {
    if (/^\d+$/.test(arg) ? +arg <= 4 || arg.length > 10 : !/^[\w.-]{1,64}$/.test(arg) || arg.startsWith("-") || arg.includes("..")) return { error: "Give a PID above 4 or an exact process name" };
    args = [arg];
  }
  if (action === "unblock") { if (!net.isIP(arg)) return { error: "Invalid IP address" }; args = [arg]; }
  return { command: SEC_ACTIONS[action], agentId: a.id, args };
}
function wzRequest(base, method, path, authorization, body) {
  return new Promise((resolve, reject) => {
    // shortcut: internal Wazuh certs are self-signed and the traffic stays in the cluster, so they are not verified
    const r = https.request(new URL(path, base), { method, rejectUnauthorized: false, timeout: 8000,
      headers: { Authorization: authorization, Accept: "application/json", ...(body ? { "Content-Type": "application/json" } : {}) } }, res => {
      let data = ""; res.setEncoding("utf8"); res.on("data", c => { data += c; if (data.length > 8e6) r.destroy(new Error("Wazuh reply too large")); });
      res.on("end", () => { let json = null; try { json = JSON.parse(data); } catch {} resolve({ status: res.statusCode, json, text: data }); });
    });
    r.on("timeout", () => r.destroy(new Error("Wazuh did not answer in 8 s"))); r.on("error", e => reject(Object.assign(e, { status: 502 }))); r.end(body ? JSON.stringify(body) : undefined);
  });
}
const basic = (u, p) => "Basic " + Buffer.from(`${u}:${p}`).toString("base64");
let wzToken = null;
async function wazuhApi(method, path, body) {
  for (let retry = 0; ; retry++) {
    if (!wzToken || wzToken.until < Date.now()) {
      const t = await wzRequest(WZ.api, "POST", "/security/user/authenticate?raw=true", basic(WZ.user, WZ.password));
      if (t.status !== 200) throw Object.assign(new Error(`Wazuh sign-in answered ${t.status}`), { status: 502 });
      wzToken = { v: t.text.trim(), until: Date.now() + 10 * 6e4 };
    }
    const r = await wzRequest(WZ.api, method, path, `Bearer ${wzToken.v}`, body);
    if (r.status === 401 && !retry) { wzToken = null; continue; }   // token revoked (manager restarted, password changed)
    if (r.status >= 300 || !r.json) throw Object.assign(new Error(`Wazuh answered ${r.status}: ${r.json?.detail || r.json?.title || ""}`), { status: 502 });
    return r.json.data;
  }
}
const wazuhAgents = async () => (await wazuhApi("GET", "/agents?select=id,name,os.name,os.platform,group,status,lastKeepAlive&q=id!=000&limit=500")).affected_items;
function securitySearch(agent) {
  const level = gte => ({ range: { "rule.level": { gte } } });
  return { size: 50, sort: [{ timestamp: "desc" }], _source: ["@timestamp", "timestamp", "agent.name", "rule.id", "rule.level", "rule.description", "data.srcip"],
    query: { bool: { filter: [{ range: { timestamp: { gte: "now-24h" } } }, level(agent ? SEC_AGENT_LEVEL : SEC_LEVEL)] } },
    ...(agent ? { post_filter: { term: { "agent.name": agent } } } : {}),   // after the counts: they stay those of every agent
    aggs: { agents: { terms: { field: "agent.name", size: 200 }, aggs: { critical: { filter: level(SEC_CRITICAL) }, listed: { filter: level(SEC_LEVEL) } } } } };
}
async function securityStatus(agent) {
  if (!WZ.user || !WZ.password) return { configured: false, agents: [], alerts: [] };
  // the agent list stays useful when the indexer is down
  const [agents, found] = await Promise.all([wazuhAgents(), wzRequest(WZ.indexer, "POST", "/wazuh-alerts-*/_search?ignore_unavailable=true", basic(WZ.idxUser, WZ.idxPassword), securitySearch(agent)).catch(e => ({ status: 502, error: e.message }))]);
  const ok = found.status === 200 && found.json;
  const counts = ok ? Object.fromEntries((found.json.aggregations?.agents.buckets || []).map(b => [b.key, { critical: b.critical.doc_count, warning: b.listed.doc_count - b.critical.doc_count }])) : null;
  return { configured: true, ...securityView(agents, ok ? found.json.hits.hits.map(h => h._source) : [], Date.now(), counts), ...(ok ? {} : { alertsError: found.error || `indexer answered ${found.status}` }) };
}
async function securityAction(who, body) {
  if (!WZ.user || !WZ.password) throw Object.assign(new Error("Wazuh is not configured"), { status: 409 });
  const agents = await wazuhAgents(), v = validateSecurityAction(body, agents);
  if (v.error) throw Object.assign(new Error(v.error), { status: v.status || 400 });
  const a = agents.find(x => x.id === v.agentId);
  if (agentGroups(a).includes("opnsense")) {
    const j = await opnPost(`/api/firewall/alias_util/delete/${OPN_DROP_ALIAS}`, { address: v.args[0] });
    if (j.status !== "done") throw Object.assign(new Error(`OPNsense refused: ${j.status_msg || j.status || "unknown reply"}`), { status: 502 });
  } else {
    // "!" = script name, not a command declared in ossec.conf
    const file = v.command + (a.os?.platform === "windows" ? ".cmd" : ".sh");
    const d = await wazuhApi("PUT", `/active-response?agents_list=${v.agentId}`, { command: `!${file}`, arguments: v.args, alert: { data: {} } });
    if (!d.total_affected_items) throw Object.assign(new Error(d.failed_items?.[0]?.error?.message || "Wazuh did not send the action"), { status: 502 });
  }
  audit(who, `security-${body.action}`, a.name, v.args.length ? { arg: v.args[0] } : {});
}

/* ---------- Web Push: RFC 8291 (aes128gcm) + RFC 8292 (VAPID), no dependency ---------- */
const PUSH_HOSTS = /^(?:[a-z0-9-]+\.)*(?:push\.apple\.com|push\.services\.mozilla\.com|fcm\.googleapis\.com|notify\.windows\.com)$/;
const PUSH_SUBJECT = process.env.PUSH_SUBJECT || "https://tower.home.sachaguerin.fr";
const PREFS = ["critical", "warning", "temperature", "actions"];
const hmac = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
function newVapid() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" }), j = publicKey.export({ format: "jwk" });
  return { publicKey: Buffer.concat([Buffer.from([4]), Buffer.from(j.x, "base64url"), Buffer.from(j.y, "base64url")]).toString("base64url"),
    privateKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64") };
}
function encryptPush(payload, p256dh, auth, asPrivate = null, salt = crypto.randomBytes(16)) {
  const ua = Buffer.from(p256dh, "base64url"), ecdh = crypto.createECDH("prime256v1");
  if (asPrivate) ecdh.setPrivateKey(asPrivate); else ecdh.generateKeys();
  const asPub = ecdh.getPublicKey(), shared = ecdh.computeSecret(ua);
  const ikm = hmac(hmac(Buffer.from(auth, "base64url"), shared), Buffer.concat([Buffer.from("WebPush: info\0"), ua, asPub, Buffer.from([1])]));
  const prk = hmac(salt, ikm);
  const cek = hmac(prk, Buffer.from("Content-Encoding: aes128gcm\0\x01", "latin1")).subarray(0, 16);
  const nonce = hmac(prk, Buffer.from("Content-Encoding: nonce\0\x01", "latin1")).subarray(0, 12);
  const c = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const body = Buffer.concat([c.update(Buffer.concat([Buffer.from(payload), Buffer.from([2])])), c.final(), c.getAuthTag()]);
  const head = Buffer.alloc(21); salt.copy(head); head.writeUInt32BE(4096, 16); head[20] = asPub.length;
  return Buffer.concat([head, asPub, body]);
}
function vapidAuth(endpoint, vapid, now = Date.now()) {
  const enc = o => Buffer.from(JSON.stringify(o)).toString("base64url");
  const data = `${enc({ typ: "JWT", alg: "ES256" })}.${enc({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: PUSH_SUBJECT })}`;
  const key = crypto.createPrivateKey({ key: Buffer.from(vapid.privateKey, "base64"), format: "der", type: "pkcs8" });
  return `vapid t=${data}.${crypto.sign("sha256", Buffer.from(data), { key, dsaEncoding: "ieee-p1363" }).toString("base64url")}, k=${vapid.publicKey}`;
}
function validSubscription(sub) {
  try {
    const u = new URL(sub.endpoint), k = sub.keys || {};
    return u.protocol === "https:" && PUSH_HOSTS.test(u.hostname) && Buffer.from(k.p256dh || "", "base64url").length === 65 && Buffer.from(k.auth || "", "base64url").length === 16;
  } catch { return false; }
}
/* ---------- APNs: native push to the Tower Control iOS app (key .p8 of the Apple Developer team) ---------- */
const APNS = { key: process.env.APNS_KEY || "", keyId: process.env.APNS_KEY_ID || "", teamId: process.env.APNS_TEAM_ID || "" };
const apnsEnabled = () => !!(APNS.key && APNS.keyId && APNS.teamId);
const APNS_HOSTS = { production: "https://api.push.apple.com", sandbox: "https://api.sandbox.push.apple.com" };
const APNS_TOKEN_RE = /^[0-9a-f]{64,200}$/, TOPIC_RE = /^[A-Za-z0-9][A-Za-z0-9.-]{2,154}$/;
function apnsJwt(teamId, keyId, key, now = Date.now()) {
  const part = v => Buffer.from(JSON.stringify(v)).toString("base64url");
  const input = `${part({ alg: "ES256", kid: keyId })}.${part({ iss: teamId, iat: Math.floor(now / 1000) })}`;
  return `${input}.${crypto.sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" }).toString("base64url")}`;
}
const apnsPayload = msg => ({ aps: { alert: { title: msg.title, body: msg.body }, sound: "default", "thread-id": msg.category }, url: msg.url, category: msg.category });
// tokens APNs will never accept again: forget the device
const apnsDead = (status, reason) => status === 410 || (status === 400 && (reason === "BadDeviceToken" || reason === "DeviceTokenNotForTopic"));
let apnsKey, apnsTok;
function apnsBearer() {
  apnsKey ??= crypto.createPrivateKey(APNS.key.replace(/\\n/g, "\n"));   // secrets often hold the .p8 on one line with literal \n
  if (!apnsTok || Date.now() - apnsTok.at > 50 * 60e3) apnsTok = { v: apnsJwt(APNS.teamId, APNS.keyId, apnsKey), at: Date.now() };   // Apple: < 1 h, renew >= 20 min
  return apnsTok.v;
}
const h2 = new Map();   // one HTTP/2 connection per APNs host, reopened when Apple closes it
function h2conn(host) {
  const c = h2.get(host); if (c && !c.closed && !c.destroyed) return c;
  const s = http2.connect(host), forget = () => { if (h2.get(host) === s) h2.delete(host); };
  s.on("error", forget); s.on("close", forget); s.on("goaway", forget); s.unref();
  h2.set(host, s); return s;
}
function apnsPost(dev, msg) {
  return new Promise(resolve => {
    if (!apnsEnabled()) return resolve({ status: "APNs key not configured" });
    const req = h2conn(dev.sandbox ? APNS_HOSTS.sandbox : APNS_HOSTS.production).request({
      ":method": "POST", ":path": `/3/device/${dev.token}`, authorization: `bearer ${apnsBearer()}`, "apns-topic": dev.topic,
      "apns-push-type": "alert", "apns-priority": "10", "apns-expiration": String(Math.floor(Date.now() / 1000) + 86400),
      "apns-collapse-id": msg.tag.slice(0, 64), "content-type": "application/json" });
    let status = 0, body = "";
    req.setTimeout(10000, () => { req.close(http2.constants.NGHTTP2_CANCEL); resolve({ status: "timeout" }); });
    req.on("response", h => { status = Number(h[":status"]); });
    req.setEncoding("utf8"); req.on("data", c => { body += c; });
    req.on("end", () => { let reason; try { reason = JSON.parse(body).reason; } catch {} resolve({ status, reason }); });
    req.on("error", e => resolve({ status: `error ${e.message}` }));
    req.end(JSON.stringify(apnsPayload(msg)));
  });
}

// Alertmanager webhook payload (one group) -> one notification
function alertMessage(p) {
  const all = p.alerts || [], firing = all.filter(a => a.status === "firing"), resolved = p.status === "resolved";
  const first = (firing[0] || all[0] || { labels: {} }), l = { ...first.labels, ...(p.commonLabels || {}) };
  const name = p.groupLabels?.alertname || l.alertname || "Alert", sev = l.severity || "warning";
  const category = l.category === "temperature" ? "temperature" : sev === "critical" ? "critical" : "warning";
  const where = a => { const x = a.labels || {}; return [x.host || x.node, x.namespace && [x.namespace, x.pod || x.deployment || x.statefulset || x.job_name || x.persistentvolumeclaim].filter(Boolean).join("/")].filter(Boolean).join(" · "); };
  const list = resolved ? all : firing;
  const lines = list.slice(0, 3).map(a => [where(a), a.annotations?.summary || a.annotations?.description].filter(Boolean).join(": "));
  if (list.length > 3) lines.push(`+${list.length - 3} more`);
  return { category, title: `${resolved ? "✅ Resolved:" : sev === "critical" ? "🔴" : category === "temperature" ? "🌡️" : "🟠"} ${name}`,
    body: lines.join("\n").slice(0, 900), tag: `alert-${crypto.createHash("sha256").update(p.groupKey || name).digest("hex").slice(0, 12)}`, url: "/" };
}
const ACTION_TITLES = { move: "🔀 Moved", stop: "⏹ Stopped", start: "▶️ Started", scale: "↕️ Scaled", restart: "🔄 Restarted", delete: "🗑 Deleted", create: "✨ Created", "delete-pod": "🔄 Pod restarted", restored: "⏪ Restored", "restore-failed": "⚠️ Restore failed",
  "security-isolate": "🛡️ Isolation sent to", "security-release": "🔓 Release sent to", "security-kill": "🔪 Kill sent to", "security-unblock": "🔓 Unblock sent to" };
function actionMessage(user, action, target, extra = {}) {
  const detail = action === "move" ? ` from ${extra.from} to ${extra.to}` : action === "scale" || action === "start" ? ` to ${extra.to}` : extra.arg && action.startsWith("security-") ? `: ${extra.arg}` : "";
  return { category: "actions", title: `${ACTION_TITLES[action]} ${target.split(" ").pop()}`, body: `${target}${detail}, by ${user}`, tag: `action-${target}`, url: "/" };
}

async function ownerOf(pod) {
  const ref = (pod.metadata.ownerReferences || []).find(o => o.controller), ns = pod.metadata.namespace;
  if (!ref) return null;
  let kind = { StatefulSet: "statefulsets", DaemonSet: "daemonsets", ReplicaSet: "replicasets" }[ref.kind] || ref.kind, name = ref.name;
  if (kind === "replicasets") {
    const rs = await k8s("GET", `/apis/apps/v1/namespaces/${ns}/replicasets/${name}`);
    const d = rs.status === 200 && (rs.json.metadata.ownerReferences || []).find(o => o.controller && o.kind === "Deployment");
    if (d) { kind = "deployments"; name = d.name; }
  }
  const r = KINDS[kind] ? await k8s("GET", `/apis/apps/v1/namespaces/${ns}/${kind}/${name}`) : null;
  return { kind, name, obj: r?.status === 200 ? r.json : null };
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function moveWorkload(ns, owner, to, rwo, podName) {
  const path = `/apis/apps/v1/namespaces/${ns}/${owner.kind}/${owner.name}`, o = owner.obj;
  const merge = body => k8s("PATCH", path, body, "application/merge-patch+json").then(k8sOk);
  const template = { template: { spec: { nodeSelector: { [HOST]: to } } } }, n = o.spec.replicas ?? 1;
  if (owner.kind === "deployments" && rwo && n > 0 && (o.spec.strategy?.type || "RollingUpdate") === "RollingUpdate") {
    // a ReadWriteOnce volume can't attach on the new node while the old pod holds it, and a rolling update keeps
    // the old pod until the new one is ready: stop, move, start (what a Recreate rollout does)
    const gen = (await merge({ spec: { replicas: 0, ...template } })).metadata.generation;
    for (let i = 0; i < 20; i++) { const d = k8sOk(await k8s("GET", path)); if (d.status?.observedGeneration >= gen) break; await sleep(500); }
    await merge({ spec: { replicas: n } });
    return "stopped, moved, started";
  }
  await merge({ spec: template });
  if (owner.kind === "statefulsets" && o.spec.updateStrategy?.type === "OnDelete") await k8s("DELETE", `/api/v1/namespaces/${ns}/pods/${podName}`);
  return "rolling update";
}

/* ---------- Minecraft servers (ns minecraft, routed by mc-router) ---------- */
// One server = StatefulSet + Service with the same name (mc-router's auto-scale needs that), PVC <name>-data,
// ConfigMap <name>-players (whitelist, ops). The whitelist is always enforced: the router is reachable from the internet.
const MC_NS = "minecraft", MC_KIND = "tower.sachaguerin.fr/kind", MC_SPEC = "tower.sachaguerin.fr/minecraft";
const MC_DOMAINS = (process.env.MC_DOMAINS || "mc.home.sachaguerin.fr,mc.sachaguerin.fr").split(",").map(s => s.trim()).filter(Boolean);
const MC_NODE = process.env.MC_NODE || "talosmaster";
const MC_BACKUP_NFS = { server: process.env.MC_BACKUP_SERVER || "192.168.10.33", path: process.env.MC_BACKUP_PATH || "/mnt/Storage/minecraft-backups" };
const MC_JAVA = ["25", "21", "17", "8"];
const PLAYER_RE = /^[A-Za-z0-9_]{3,16}$/;
const bad = msg => ({ error: msg });

// A modpack page link or a bare slug -> { slug, version }. CurseForge versions are file ids, Modrinth ones version numbers or ids.
function parsePack(source, input, version = "") {
  const s = String(input || "").trim(), v = String(version || "").trim();
  if (source === "curseforge") {
    const m = s.match(/^https?:\/\/(?:www\.)?curseforge\.com\/minecraft\/modpacks\/([a-z0-9][a-z0-9-]{0,99})(?:\/files\/(\d+))?\/?(?:[?#].*)?$/);
    const slug = m ? m[1] : s, ver = v || (m && m[2]) || "";
    if (!/^[a-z0-9][a-z0-9-]{0,99}$/.test(slug)) return bad("CurseForge: paste the modpack page link or its slug (e.g. all-the-mods-10)");
    // un nombre = id de fichier (CF_FILE_ID) ; sinon un bout du nom de fichier (CF_FILENAME_MATCHER, ex. "0.1.4")
    if (ver && !/^[A-Za-z0-9.+_-]{1,64}$/.test(ver)) return bad("CurseForge version: the file id (…/files/<id>) or part of the file name (e.g. 1.2.3), or empty for the latest");
    return { slug, version: ver };
  }
  if (source === "modrinth") {
    const m = s.match(/^https?:\/\/(?:www\.)?modrinth\.com\/modpack\/([A-Za-z0-9_-]{1,100})(?:\/version\/([A-Za-z0-9.+_-]{1,64}))?\/?(?:[?#].*)?$/);
    const slug = m ? m[1] : s, ver = v || (m && m[2]) || "";
    if (!/^[A-Za-z0-9_-]{2,100}$/.test(slug)) return bad("Modrinth: paste the modpack page link or its slug (e.g. cobblemon-fabric)");
    if (ver && !/^[A-Za-z0-9.+_*-]{1,64}$/.test(ver)) return bad("Modrinth version: a version number or id, or empty for the latest");
    return { slug, version: ver };
  }
  return bad("Source: curseforge or modrinth");
}
// ---- Server packs: a zip the user uploads (CurseForge "Server Pack" & co), unpacked by the image as a GENERIC_PACK
// on top of the loader it installs. Stored on the NAS share next to the backups: <MC_PACK_DIR>/<name>.zip
const MC_PACK_DIR = process.env.MC_PACK_DIR || "/nas/_packs";
const MC_PACK_MAX = 4 * 1024 ** 3;
// uploaded world saves: <MC_WORLD_DIR>/<name>.zip, swapped in by the "world-import" init container at the next start, then deleted
const MC_WORLD_DIR = process.env.MC_WORLD_DIR || "/nas/_worlds", MC_WORLD_MAX = 16 * 1024 ** 3;
const MC_LOADERS = { neoforge: ["NEOFORGE", "NEOFORGE_VERSION"], forge: ["FORGE", "FORGE_VERSION"], fabric: ["FABRIC", "FABRIC_LOADER_VERSION"], quilt: ["QUILT", "QUILT_LOADER_VERSION"] };
const MC_VER_RE = /^\d+\.\d+(\.\d+)?$/, LOADER_VER_RE = /^[A-Za-z0-9.+_-]{1,40}$/;
// central directory of a zip (zip64 too): [{ name, method, csize, usize, offset }]
async function zipEntries(fh, size) {
  const tail = Math.min(size, 65557), b = Buffer.alloc(tail);
  await fh.read(b, 0, tail, size - tail);
  const e = b.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (e < 0) throw Object.assign(new Error("Not a zip file"), { status: 400 });
  let count = b.readUInt16LE(e + 10), cdSize = b.readUInt32LE(e + 12), cdOff = b.readUInt32LE(e + 16);
  if (count === 0xffff || cdOff === 0xffffffff) {   // zip64: the locator sits just before the classic record
    const loc = e - 20; if (loc < 0 || b.readUInt32LE(loc) !== 0x07064b50) throw Object.assign(new Error("Broken zip64 file"), { status: 400 });
    const r = Buffer.alloc(56); await fh.read(r, 0, 56, Number(b.readBigUInt64LE(loc + 8)));
    count = Number(r.readBigUInt64LE(32)); cdSize = Number(r.readBigUInt64LE(40)); cdOff = Number(r.readBigUInt64LE(48));
  }
  if (cdSize > 256 * 1024 ** 2) throw Object.assign(new Error("Zip directory too large"), { status: 400 });
  const cd = Buffer.alloc(cdSize); await fh.read(cd, 0, cdSize, cdOff);
  const out = [];
  for (let i = 0, p = 0; i < count && p + 46 <= cd.length; i++) {
    if (cd.readUInt32LE(p) !== 0x02014b50) break;
    const n = cd.readUInt16LE(p + 28), x = cd.readUInt16LE(p + 30), c = cd.readUInt16LE(p + 32);
    let csize = cd.readUInt32LE(p + 20), usize = cd.readUInt32LE(p + 24), offset = cd.readUInt32LE(p + 42);
    for (let q = p + 46 + n, end = q + x; q + 4 <= end;) {   // zip64 extra field
      const id = cd.readUInt16LE(q), len = cd.readUInt16LE(q + 2); let r = q + 4;
      if (id === 1) { if (usize === 0xffffffff) { usize = Number(cd.readBigUInt64LE(r)); r += 8; } if (csize === 0xffffffff) { csize = Number(cd.readBigUInt64LE(r)); r += 8; } if (offset === 0xffffffff) offset = Number(cd.readBigUInt64LE(r)); }
      q += 4 + len;
    }
    out.push({ name: cd.toString("utf8", p + 46, p + 46 + n).replace(/\\/g, "/"), method: cd.readUInt16LE(p + 10), csize, usize, offset });
    p += 46 + n + x + c;
  }
  return out;
}
async function zipText(fh, e) {
  const h = Buffer.alloc(30); await fh.read(h, 0, 30, e.offset);
  const data = Buffer.alloc(e.csize); await fh.read(data, 0, e.csize, e.offset + 30 + h.readUInt16LE(26) + h.readUInt16LE(28));
  return (e.method === 8 ? zlib.inflateRawSync(data) : data).toString("utf8");
}
// NeoForge 21.1.77 -> MC 1.21.1 ; 20.4.x -> 1.20.4 ; 21.0.x -> 1.21 ; 26.1.0.x -> 26.1
const mcOfNeoforge = v => { const [a, b] = v.split(".").map(Number); return a >= 26 ? `${a}.${b}` : `1.${a}${b ? `.${b}` : ""}`; };
const javaFor = mc => { const [a, b, c = 0] = mc.split(".").map(Number); if (a >= 26) return "25"; const n = b * 100 + c; return n >= 2005 ? "21" : n >= 1800 ? "17" : n >= 1700 ? "17" : "8"; };
// what the pack needs: { loader, mc, loaderVersion } from its manifest/variables/scripts/jar names (each field: first source that knows it)
function detectServerPack(names, texts) {
  const d = {}, set = (k, v) => { if (v && !d[k]) d[k] = String(v).trim(); };
  const loaderOf = s => /neo ?forge/i.test(s) ? "neoforge" : /quilt/i.test(s) ? "quilt" : /fabric/i.test(s) ? "fabric" : /forge/i.test(s) ? "forge" : null;
  const base = n => n.split("/").pop().toLowerCase(), t = Object.fromEntries(Object.entries(texts).map(([k, v]) => [base(k), v]));
  if (t["manifest.json"]) try {
    const m = JSON.parse(t["manifest.json"]), l = (m.minecraft?.modLoaders || []).find(x => x.primary) || m.minecraft?.modLoaders?.[0];
    set("mc", m.minecraft?.version); if (l?.id) { const [ld, ...v] = l.id.split("-"); set("loader", loaderOf(ld)); set("loaderVersion", v.join("-")); }
  } catch {}
  for (const k of ["variables.txt", "server-setup-config.yaml", "settings.cfg", "server.properties.txt"]) {
    const s = t[k]; if (!s) continue;
    set("mc", s.match(/^\s*(?:MINECRAFT_VERSION|MC_VERSION|mcVersion)\s*[=:]\s*["']?(\d+\.\d+(?:\.\d+)?)/im)?.[1]);
    set("loader", loaderOf(s.match(/^\s*(?:MODLOADER|LOADER|loaderType|modloader)\s*[=:]\s*["']?([A-Za-z]+)/im)?.[1] || ""));
    set("loaderVersion", s.match(/^\s*(?:MODLOADER_VERSION|LOADER_VERSION|loaderVersion|NEOFORGE_VERSION|FORGE_VERSION|FABRIC_LOADER_VERSION)\s*[=:]\s*["']?([A-Za-z0-9.+_-]+)/im)?.[1]);
  }
  for (const n of names.map(x => x.toLowerCase())) {
    let m;
    if ((m = n.match(/(?:^|\/)neoforge-(\d+\.\d+\.\d+[a-z0-9.+-]*?)-(?:installer|universal|server)\.jar$/) || n.match(/libraries\/net\/neoforged\/neoforge\/([^/]+)\//))) { set("loader", "neoforge"); set("loaderVersion", m[1]); }
    else if ((m = n.match(/(?:^|\/)forge-(\d+\.\d+(?:\.\d+)?)-([\d.]+)(?:-[a-z0-9.]+)?-(?:installer|universal|shim|server)\.jar$/) || n.match(/libraries\/net\/minecraftforge\/forge\/(\d+\.\d+(?:\.\d+)?)-([\d.]+)\//))) { set("loader", "forge"); set("mc", m[1]); set("loaderVersion", m[2]); }
    else if ((m = n.match(/fabric-server-mc\.(\d+\.\d+(?:\.\d+)?)-loader\.([\d.]+)-launcher/))) { set("loader", "fabric"); set("mc", m[1]); set("loaderVersion", m[2]); }
    else if ((m = n.match(/libraries\/net\/fabricmc\/fabric-loader\/([^/]+)\//))) { set("loader", "fabric"); set("loaderVersion", m[1]); }
    else if ((m = n.match(/libraries\/org\/quiltmc\/quilt-loader\/([^/]+)\//))) { set("loader", "quilt"); set("loaderVersion", m[1]); }
    else if ((m = n.match(/libraries\/net\/fabricmc\/intermediary\/(\d+\.\d+(?:\.\d+)?)\//))) set("mc", m[1]);
  }
  for (const s of Object.values(texts)) {   // start scripts: NEOFORGE_VERSION=21.1.77, "neoforge-21.1.77-installer.jar"…
    let m;
    if ((m = s.match(/NEOFORGE_VERSION\s*=\s*["']?([0-9][A-Za-z0-9.+_-]*)/) || s.match(/neoforge-(\d+\.\d+\.\d+[A-Za-z0-9.+-]*?)-installer/))) { set("loader", "neoforge"); set("loaderVersion", m[1]); }
    if ((m = s.match(/(?:^|[^A-Z_])FORGE_VERSION\s*=\s*["']?([0-9][A-Za-z0-9.+_-]*)/m))) { set("loader", "forge"); set("loaderVersion", m[1]); }
    if ((m = s.match(/forge-(\d+\.\d+(?:\.\d+)?)-([\d.]+)-installer/))) { set("loader", "forge"); set("mc", m[1]); set("loaderVersion", m[2]); }
    if ((m = s.match(/FABRIC_LOADER_VERSION\s*=\s*["']?([0-9][A-Za-z0-9.+_-]*)/))) { set("loader", "fabric"); set("loaderVersion", m[1]); }
    if ((m = s.match(/(?:MINECRAFT_VERSION|MC_VERSION)\s*=\s*["']?(\d+\.\d+(?:\.\d+)?)/))) set("mc", m[1]);
  }
  if (!d.mc && d.loader === "neoforge" && /^\d+\.\d+\./.test(d.loaderVersion || "")) d.mc = mcOfNeoforge(d.loaderVersion);
  if (d.mc && !MC_VER_RE.test(d.mc)) delete d.mc;
  if (d.loaderVersion && !LOADER_VER_RE.test(d.loaderVersion)) delete d.loaderVersion;
  const mods = names.filter(n => /(^|\/)mods\/[^/]+\.jar$/i.test(n)).length;
  return { ...d, ...(d.mc ? { java: javaFor(d.mc) } : {}), mods };
}
async function inspectServerPack(file) {
  const fh = await fs.promises.open(file, "r");
  try {
    const { size } = await fh.stat(), entries = await zipEntries(fh, size);
    const depth = n => n.split("/").filter(Boolean).length;
    const want = entries.filter(e => !e.name.endsWith("/") && e.usize < 256 * 1024 && depth(e.name) <= 3 && !/(^|\/)(mods|config|kubejs|defaultconfigs|libraries)\//i.test(e.name)
      && /(^|\/)(manifest\.json|variables\.txt|server-setup-config\.yaml|[^/]*\.(sh|bat|cmd|ps1))$/i.test(e.name)).slice(0, 40);
    const texts = {}; for (const e of want) { try { texts[e.name] = await zipText(fh, e); } catch {} }
    const d = detectServerPack(entries.map(e => e.name), texts);
    if (!d.mods) throw Object.assign(new Error("This zip has no mods/ folder: is it a server pack?"), { status: 400 });
    return { ...d, size };
  } finally { await fh.close(); }
}
// stream an upload to <dir>/<name>.zip (temp file, renamed once it checks out). Written chunk by chunk with an fdatasync
// every 32 MB: NFS dirty pages count in the container's memory cgroup, and a fast upload to a slower NAS got the sidecar OOM-killed.
async function saveUpload(req, name, dir = MC_PACK_DIR, max = MC_PACK_MAX) {
  await fs.promises.mkdir(dir, { recursive: true });
  const tmp = `${dir}/.${name}.${crypto.randomBytes(4).toString("hex")}.part`, fh = await fs.promises.open(tmp, "w");
  let n = 0, unsynced = 0;
  try {
    for await (const c of req) {
      n += c.length; if (n > max) { req.destroy(); throw Object.assign(new Error(`File too large (${max / 1024 ** 3} GB max)`), { status: 413 }); }
      await fh.write(c); unsynced += c.length;
      if (unsynced >= 32 * 1024 ** 2) { await fh.datasync(); unsynced = 0; }
    }
    if (!req.complete) throw Object.assign(new Error("Upload interrupted"), { status: 400 });
    await fh.datasync(); await fh.close();
    return { tmp, size: n };
  } catch (e) { await fh.close().catch(() => {}); await fs.promises.rm(tmp, { force: true }); throw e; }
}
// a world save zip: the shallowest folder holding level.dat (outside dimension folders) is the world
async function inspectWorld(file) {
  const fh = await fs.promises.open(file, "r");
  try {
    const { size } = await fh.stat(), entries = await zipEntries(fh, size);
    const lv = entries.map(e => e.name).filter(n => /(^|\/)level\.dat$/.test(n) && !/(^|\/)(DIM-?\d+|dimensions)\//.test(n)).sort((a, b) => a.split("/").length - b.split("/").length)[0];
    if (lv === undefined) throw Object.assign(new Error("No level.dat in this zip: zip the world folder itself (the one that contains level.dat)"), { status: 400 });
    return { size, unpacked: entries.reduce((t, e) => t + e.usize, 0), files: entries.length, folder: lv.split("/").slice(0, -1).join("/") || "(zip root)" };
  } finally { await fh.close(); }
}
// runs before the server at every start: if a world zip waits on the NAS, the current world becomes world.before-import
// (the previous such backup is dropped) and the zip's world becomes /data/world; the zip is then deleted. A bad zip is
// renamed .failed and the server starts with its current world.
function worldImportInit(name, java) {
  const script = `set -u
z=/imports/${name}.zip
[ -f "$z" ] || exit 0
echo "world import: $z"
t=/data/.world-import; rm -rf "$t"; mkdir -p "$t"
if ! unzip -q -o "$z" -d "$t"; then echo "world import: unzip failed"; rm -rf "$t"; mv -f "$z" "$z.failed"; exit 0; fi
lvl=$(find "$t" -name level.dat -not -path "*/DIM*" -not -path "*/dimensions/*" -printf '%d %h\\n' | sort -n | head -1 | cut -d' ' -f2-)
if [ -z "$lvl" ]; then echo "world import: no level.dat"; rm -rf "$t"; mv -f "$z" "$z.failed"; exit 0; fi
rm -rf /data/world.before-import
[ -d /data/world ] && mv /data/world /data/world.before-import
mv "$lvl" /data/world && rm -f /data/world/session.lock
rm -rf "$t" "$z"
echo "world import: done (previous world kept as /data/world.before-import)"`;
  return { name: "world-import", image: `itzg/minecraft-server:java${java}`, command: ["bash", "-c", script],
    volumeMounts: [{ name: "data", mountPath: "/data" }, { name: "backups", mountPath: "/imports", subPath: "_worlds" }] };
}
// ---- Backups: the restic repo of each server on the NAS (/backups/<name>, written by the mc-backup sidecar).
// Tower has no restic: it runs one-off Jobs (restic image) to list snapshots and to restore one.
const MC_RESTORE = "tower.sachaguerin.fr/restore";   // JSON { stage: stopping|restoring|starting|done|failed, snapshot, time, was, error }
const RESTIC_IMAGE = "restic/restic:0.17.3";
const jobsPath = `/apis/batch/v1/namespaces/${MC_NS}/jobs`;
function resticJob(name, kind, script, withData) {
  return {
    apiVersion: "batch/v1", kind: "Job",
    metadata: { name: `${name}-${kind}`, namespace: MC_NS, labels: { [MANAGED]: "tower", [MC_KIND]: `restic-${kind}`, server: name } },
    spec: {
      backoffLimit: 0, ttlSecondsAfterFinished: 3600, activeDeadlineSeconds: kind === "restore" ? 3 * 3600 : 300,
      template: {
        metadata: { labels: { [MC_KIND]: `restic-${kind}`, server: name } },
        spec: {
          restartPolicy: "Never", nodeSelector: { [HOST]: MC_NODE }, enableServiceLinks: false,
          securityContext: { runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000, fsGroupChangePolicy: "OnRootMismatch" },
          containers: [{
            name: "restic", image: RESTIC_IMAGE, command: ["/bin/sh", "-c", script],
            env: [{ name: "RESTIC_REPOSITORY", value: `/backups/${name}` }, { name: "RESTIC_CACHE_DIR", value: "/tmp/restic-cache" },
              { name: "RESTIC_PASSWORD", valueFrom: { secretKeyRef: { name: "minecraft", key: "restic-password" } } }],
            volumeMounts: [{ name: "backups", mountPath: "/backups", readOnly: !withData }, ...(withData ? [{ name: "data", mountPath: "/data" }] : [])],
          }],
          volumes: [{ name: "backups", nfs: { ...MC_BACKUP_NFS } },
            ...(withData ? [{ name: "data", persistentVolumeClaim: { claimName: `${name}-data` } }] : [])],
        },
      },
    },
  };
}
// restore = the backup's world replaces /data/world; the current one is kept as /data/world.before-restore (previous one dropped)
const restoreScript = snap => `set -eu
rm -rf /data/.restore
restic --no-lock restore ${snap} --target /data/.restore --include /data/world
if [ ! -d /data/.restore/data/world ]; then echo "restore: this backup has no world folder"; rm -rf /data/.restore; exit 1; fi
rm -rf /data/world.before-restore
if [ -d /data/world ]; then mv /data/world /data/world.before-restore; fi
mv /data/.restore/data/world /data/world
rm -f /data/world/session.lock
rm -rf /data/.restore
echo "restore: done (previous world kept as /data/world.before-restore)"`;
async function jobResult(jobName, timeoutMs) {
  for (const end = Date.now() + timeoutMs; Date.now() < end; await sleep(2000)) {
    const j = await k8s("GET", `${jobsPath}/${jobName}`);
    if (j.status === 404) return { done: false, missing: true };
    const st = k8sOk(j).status || {};
    if (st.succeeded || st.failed) {
      const pods = k8sOk(await k8s("GET", `/api/v1/namespaces/${MC_NS}/pods?labelSelector=${encodeURIComponent(`job-name=${jobName}`)}`)).items;
      const log = pods.length ? (await k8s("GET", `/api/v1/namespaces/${MC_NS}/pods/${pods[0].metadata.name}/log?container=restic&tailLines=200`)).text || "" : "";
      return { done: true, ok: !!st.succeeded, log };
    }
  }
  return { done: false };
}
const delJob = jobName => k8s("DELETE", `${jobsPath}/${jobName}?propagationPolicy=Background`);
// snapshot list, newest first (cached 2 min per server; a backup every 30 min at most)
const snapCache = new Map();
async function listSnapshots(name, fresh) {
  const c = snapCache.get(name); if (!fresh && c && Date.now() - c.at < 120000) return c.list;
  const jobName = `${name}-snapshots`;
  await delJob(jobName); for (let i = 0; i < 15 && (await k8s("GET", `${jobsPath}/${jobName}`)).status !== 404; i++) await sleep(1000);
  const script = `if [ ! -f /backups/${name}/config ]; then echo '[]'; exit 0; fi; restic --no-lock snapshots --json`;
  k8sOk(await k8s("POST", jobsPath, resticJob(name, "snapshots", script, false)));
  const r = await jobResult(jobName, 120000); await delJob(jobName);
  if (!r.done || !r.ok) throw Object.assign(new Error(`Could not read the backups${r.log ? `: ${r.log.trim().split("\n").pop()}` : ""}`), { status: 502 });
  const line = r.log.split("\n").find(l => l.trim().startsWith("[")) || "[]";
  const list = JSON.parse(line).map(s => ({ id: s.short_id || s.id.slice(0, 8), time: s.time, size: s.summary?.total_bytes_processed ?? null, files: s.summary?.total_files_processed ?? null, tags: s.tags || [] }))
    .sort((a, b) => b.time.localeCompare(a.time));
  snapCache.set(name, { at: Date.now(), list });
  return list;
}
// the restore runs in the background, stage by stage (state in the StatefulSet annotation, resumed if the sidecar restarts)
const restoring = new Set();
async function runRestore(name) {
  if (restoring.has(name)) return; restoring.add(name);
  const stsPath = `/apis/apps/v1/namespaces/${MC_NS}/statefulsets/${name}`, svcPath = `/api/v1/namespaces/${MC_NS}/services/${name}`;
  const merge = (p, body) => k8s("PATCH", p, body, "application/merge-patch+json").then(k8sOk);
  const read = async () => { const sts = k8sOk(await k8s("GET", stsPath)); return { sts, st: JSON.parse(sts.metadata.annotations?.[MC_RESTORE] || "{}") }; };
  const set = st => merge(stsPath, { metadata: { annotations: { [MC_RESTORE]: JSON.stringify(st) } } });
  let st = {};
  try {
    ({ st } = await read());
    if (st.stage === "stopping") {
      await merge(svcPath, { metadata: { annotations: { "mc-router.itzg.me/autoScaleUp": "false" } } }); await merge(stsPath, { spec: { replicas: 0 } });
      for (let i = 0; i < 90; i++) { if ((await k8s("GET", `/api/v1/namespaces/${MC_NS}/pods/${name}-0`)).status === 404) break; await sleep(2000); }
      if ((await k8s("GET", `/api/v1/namespaces/${MC_NS}/pods/${name}-0`)).status !== 404) throw new Error("The server did not stop");
      st = { ...st, stage: "restoring" }; await set(st);
    }
    if (st.stage === "restoring") {
      const jobName = `${name}-restore`;
      if ((await k8s("GET", `${jobsPath}/${jobName}`)).status === 404) k8sOk(await k8s("POST", jobsPath, resticJob(name, "restore", restoreScript(st.snapshot), true)));
      const r = await jobResult(jobName, 3 * 3600 * 1000);
      if (!r.done) throw new Error("The restore job did not finish");
      if (!r.ok) throw new Error(`Restore failed: ${(r.log || "").trim().split("\n").pop() || "see the job logs"}`);
      await delJob(jobName);
      st = { ...st, stage: "starting" }; await set(st);
    }
    if (st.stage === "starting") {
      // back to how it was: running -> start ; asleep -> wake on join again ; stopped -> stays stopped
      if (st.was !== "stopped") await merge(svcPath, { metadata: { annotations: { "mc-router.itzg.me/autoScaleUp": null } } });
      if (st.was === "running") await merge(stsPath, { spec: { replicas: 1 } });
      st = { ...st, stage: "done", finished: new Date().toISOString() }; await set(st);
      snapCache.delete(name);
      audit({ user: st.by || "tower" }, "restored", `Minecraft ${name}`, { snapshot: st.snapshot });
    }
  } catch (e) {
    console.error(JSON.stringify({ "log.level": "error", message: `minecraft restore ${name}: ${e.message}` }));
    // the server stays stopped (wake disabled): its world may be half restored, the previous one is in world.before-restore
    await set({ ...st, stage: "failed", error: e.message.slice(0, 300) }).catch(() => {});
    audit({ user: st.by || "tower" }, "restore-failed", `Minecraft ${name}`, { snapshot: st.snapshot, error: e.message.slice(0, 200) });
  } finally { restoring.delete(name); }
}
function parseServerPackSpec(f) {
  const loader = String(f.loader || "").toLowerCase(), mc = String(f.mc || "").trim(), loaderVersion = String(f.loaderVersion || "").trim();
  if (!MC_LOADERS[loader]) return bad("Loader: NeoForge, Forge, Fabric or Quilt");
  if (!MC_VER_RE.test(mc)) return bad("Minecraft version: e.g. 1.21.1");
  if (loaderVersion && !LOADER_VER_RE.test(loaderVersion)) return bad("Loader version: e.g. 21.1.77, or empty for the latest");
  const slug = String(f.pack || "server pack").replace(/\.zip$/i, "").replace(/[^A-Za-z0-9 ._+()-]/g, "").trim().slice(0, 80) || "server pack";
  return { slug, version: "", loader, mc, loaderVersion };
}
// "Steve, alex\nNotch" -> ["Steve","alex","Notch"] (deduplicated case-insensitively, original case kept)
function parsePlayers(v, label = "Players") {
  const list = (Array.isArray(v) ? v : String(v || "").split(/[\s,;]+/)).map(x => String(x).trim()).filter(Boolean);
  const out = [], seen = new Set();
  for (const p of list) {
    if (!PLAYER_RE.test(p)) return bad(`${label}: "${p.slice(0, 20)}" is not a Minecraft username (3-16 letters, digits, _)`);
    if (!seen.has(p.toLowerCase())) { seen.add(p.toLowerCase()); out.push(p); }
  }
  if (out.length > 200) return bad(`${label}: at most 200`);
  return out;
}
// mc-router arms its 15 min sleep timer as soon as the Service appears and only a player resets it: a big pack still installing
// would be put to sleep mid-install. So sleep is off until the server has been online once (mcFirstBootWatch lifts it).
const MC_FIRST_BOOT = { "mc-router.itzg.me/autoScaleDown": "false", "tower.sachaguerin.fr/first-boot": "true" };
const mcHosts = name => MC_DOMAINS.map(d => `${name}.${d}`);
// The "mc" container, rebuilt from the stored spec on every edit (so removed options really go away)
function mcContainer(name, spec) {
  const env = [["EULA", "TRUE"], ["MEMORY", `${spec.memory}G`], ["USE_AIKAR_FLAGS", "true"], ["ONLINE_MODE", "TRUE"],
    ["ENABLE_WHITELIST", "TRUE"], ["ENFORCE_WHITELIST", "TRUE"], ["EXISTING_WHITELIST_FILE", "SYNCHRONIZE"], ["EXISTING_OPS_FILE", "SYNCHRONIZE"],
    // modpacks: flying mods and long world-gen ticks must not kick players or kill the server
    ["ALLOW_FLIGHT", "TRUE"], ["MAX_TICK_TIME", "-1"], ["SNOOPER_ENABLED", "false"], ["STOP_DURATION", "90"],
    ["MOTD", spec.motd || `${name} · ${spec.slug}`]];
  if (spec.source === "curseforge") { env.push(["TYPE", "AUTO_CURSEFORGE"], ["CF_SLUG", spec.slug]); if (spec.version) env.push(/^\d+$/.test(spec.version) ? ["CF_FILE_ID", spec.version] : ["CF_FILENAME_MATCHER", spec.version]); }
  else if (spec.source === "modrinth") { env.push(["TYPE", "MODRINTH"], ["MODRINTH_MODPACK", spec.slug]); if (spec.version) env.push(["MODRINTH_VERSION", spec.version]); }
  else {   // serverpack: the image installs the loader, then unpacks the uploaded zip over /data (files of the previous pack version removed)
    const [type, verVar] = MC_LOADERS[spec.loader];
    env.push(["TYPE", type], ["VERSION", spec.mc], ["GENERIC_PACK", `/packs/${name}.zip`]); if (spec.loaderVersion) env.push([verVar, spec.loaderVersion]);
  }
  const ref = (cm, key) => ({ valueFrom: cm ? { configMapKeyRef: { name: `${name}-players`, key } } : { secretKeyRef: { name: "minecraft", key } } });
  const heapMi = spec.memory * 1024;
  return {
    name: "mc", image: `itzg/minecraft-server:java${spec.java}`,
    env: [...env.map(([k, v]) => ({ name: k, value: v })), { name: "WHITELIST", ...ref(true, "whitelist") }, { name: "OPS", ...ref(true, "ops") }, { name: "RCON_PASSWORD", ...ref(false, "rcon-password") }],
    ports: [{ name: "minecraft", containerPort: 25565 }, { name: "rcon", containerPort: 25575 }],
    // native memory of modded servers sits well above the heap
    resources: { requests: { cpu: "1", memory: `${heapMi + 1024}Mi` }, limits: { memory: `${heapMi + 3072}Mi` } },
    // the first start downloads the whole pack: allow up to 40 minutes before calling it failed
    startupProbe: { exec: { command: ["mc-health"] }, periodSeconds: 10, failureThreshold: 240 },
    readinessProbe: { exec: { command: ["mc-health"] }, periodSeconds: 15, failureThreshold: 4 },
    volumeMounts: [{ name: "data", mountPath: "/data" }, ...(spec.source === "serverpack" ? [{ name: "backups", mountPath: "/packs", subPath: "_packs", readOnly: true }] : [])],
  };
}
function buildMinecraft(f, createdBy) {
  const name = String(f.name || "").trim().toLowerCase();
  if (!DNS_RE.test(name) || name.length > 30) return bad("Name: lowercase letters, digits and -, at most 30 characters (it becomes the address)");
  if (["mc-router", "minecraft", "upload"].includes(name)) return bad("This name is reserved");
  const source = ["modrinth", "curseforge", "serverpack"].includes(f.source) ? f.source : null;
  if (!source) return bad("Source: curseforge, modrinth or serverpack");
  const pack = source === "serverpack" ? parseServerPackSpec(f) : parsePack(source, f.pack, f.version); if (pack.error) return pack;
  const memory = Number(f.memory ?? 8), disk = Number(f.disk ?? 30), java = String(f.java ?? "21");
  if (!Number.isInteger(memory) || memory < 2 || memory > 24) return bad("Memory: 2 to 24 GB");
  if (!Number.isInteger(disk) || disk < 5 || disk > 200) return bad("Disk: 5 to 200 GB");
  if (!MC_JAVA.includes(java)) return bad(`Java: ${MC_JAVA.join(", ")}`);
  if (java === "8" && source === "curseforge") return bad("CurseForge on Java 8 needs a personal API key: pick Java 17 or newer");
  const motd = String(f.motd || "").trim(); if (motd.length > 59 || /[\n\r]/.test(motd)) return bad("MOTD: one line, at most 59 characters");
  const ops = parsePlayers(f.ops, "Ops"); if (ops.error) return ops;
  let white = parsePlayers(f.whitelist, "Whitelist"); if (white.error) return white;
  white = parsePlayers([...white, ...ops]);   // ops can always join
  if (!white.length) return bad("Whitelist: add at least one player (the server is reachable from the internet)");
  const spec = { source, slug: pack.slug, version: pack.version, ...(source === "serverpack" ? { loader: pack.loader, mc: pack.mc, loaderVersion: pack.loaderVersion } : {}),
    memory, disk, java, ...(motd ? { motd } : {}) };
  const labels = { app: name, [MANAGED]: "tower", [MC_KIND]: "minecraft" };
  const meta = (n, extra = {}) => ({ name: n, namespace: MC_NS, labels, ...extra });
  const statefulset = {
    apiVersion: "apps/v1", kind: "StatefulSet",
    metadata: meta(name, { annotations: { "tower.sachaguerin.fr/created-by": createdBy, [MC_SPEC]: JSON.stringify(spec) } }),
    spec: {
      serviceName: name, replicas: 1, selector: { matchLabels: { app: name } },
      template: {
        metadata: { labels },
        spec: {
          nodeSelector: { [HOST]: MC_NODE }, terminationGracePeriodSeconds: 120, enableServiceLinks: false,
          securityContext: { runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000, fsGroupChangePolicy: "OnRootMismatch" },
          initContainers: [{ name: "backup-dir", image: "busybox:1.37", command: ["mkdir", "-p", `/backups/${name}`, "/backups/_worlds"], volumeMounts: [{ name: "backups", mountPath: "/backups" }] },
            worldImportInit(name, java)],
          containers: [mcContainer(name, spec), {
            // restic (deduplicated) every 30 min while someone plays, to the NAS; the nightly restic job copies it offsite
            name: "backup", image: "itzg/mc-backup:latest",
            env: [["BACKUP_METHOD", "restic"], ["RESTIC_REPOSITORY", `/backups/${name}`], ["RESTIC_HOSTNAME", name], ["RESTIC_CACHE_DIR", "/tmp/restic-cache"],
              ["SRC_DIR", "/data"], ["BACKUP_INTERVAL", "30m"], ["INITIAL_DELAY", "10m"], ["PAUSE_IF_NO_PLAYERS", "true"],
              ["PRUNE_RESTIC_RETENTION", "--keep-within 2d --keep-daily 7 --keep-weekly 8"], ["EXCLUDES", "*.jar,cache,logs,*.tmp,.cache"],
              ["RCON_HOST", "localhost"], ["RCON_PORT", "25575"]].map(([k, v]) => ({ name: k, value: v }))
              .concat([{ name: "RESTIC_PASSWORD", valueFrom: { secretKeyRef: { name: "minecraft", key: "restic-password" } } },
                { name: "RCON_PASSWORD", valueFrom: { secretKeyRef: { name: "minecraft", key: "rcon-password" } } }]),
            resources: { requests: { cpu: "50m", memory: "128Mi" }, limits: { memory: "1Gi" } },
            volumeMounts: [{ name: "data", mountPath: "/data", readOnly: true }, { name: "backups", mountPath: "/backups" }],
          }],
          volumes: [{ name: "data", persistentVolumeClaim: { claimName: `${name}-data` } }, { name: "backups", nfs: MC_BACKUP_NFS }],
        },
      },
    },
  };
  const service = {
    apiVersion: "v1", kind: "Service",
    metadata: meta(name, { annotations: { "mc-router.itzg.me/externalServerName": mcHosts(name).join(","), ...MC_FIRST_BOOT } }),
    spec: { selector: { app: name }, ports: [{ name: "minecraft", port: 25565, targetPort: "minecraft" }, { name: "rcon", port: 25575, targetPort: "rcon" }] },
  };
  const pvc = { apiVersion: "v1", kind: "PersistentVolumeClaim", metadata: meta(`${name}-data`), spec: { accessModes: ["ReadWriteOnce"], storageClassName: "longhorn", resources: { requests: { storage: `${disk}Gi` } } } };
  const configmap = { apiVersion: "v1", kind: "ConfigMap", metadata: meta(`${name}-players`), data: { whitelist: white.join(","), ops: ops.join(",") } };
  return { name, spec, statefulset, service, pvc, configmap };
}
// RCON (Source RCON protocol): int32 LE length, id, type, body, two NULs
function rconPacket(id, type, body) {
  const b = Buffer.from(body, "utf8"), p = Buffer.alloc(14 + b.length);
  p.writeInt32LE(10 + b.length, 0); p.writeInt32LE(id, 4); p.writeInt32LE(type, 8); b.copy(p, 12);
  return p;
}
function rconParse(buf) {
  const out = []; let off = 0;
  while (buf.length - off >= 4) {
    const len = buf.readInt32LE(off); if (len < 10 || buf.length - off - 4 < len) break;
    out.push({ id: buf.readInt32LE(off + 4), type: buf.readInt32LE(off + 8), body: buf.subarray(off + 12, off + 4 + len - 2).toString("utf8") });
    off += 4 + len;
  }
  return { packets: out, rest: buf.subarray(off) };
}
const stripColors = s => s.replace(/§./g, "");
function rcon(host, password, commands, { port = 25575, timeout = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, host), out = [];
    let buf = Buffer.alloc(0), authed = false, i = 0;
    const done = (err, v) => { clearTimeout(timer); sock.destroy(); err ? reject(err) : resolve(v); };
    const timer = setTimeout(() => done(new Error("RCON timeout")), timeout);
    const next = () => { if (i >= commands.length) return done(null, out); sock.write(rconPacket(100 + i, 2, commands[i])); };
    sock.on("connect", () => sock.write(rconPacket(1, 3, password)));
    sock.on("data", d => {
      const r = rconParse(Buffer.concat([buf, d])); buf = r.rest;
      for (const p of r.packets) {
        if (!authed) { if (p.id === -1) return done(new Error("RCON authentication failed")); if (p.id === 1 && p.type === 2) { authed = true; next(); } continue; }
        if (p.id === 100 + i) { out.push(stripColors(p.body)); i++; next(); }
      }
    });
    sock.on("error", e => done(new Error(`RCON: ${e.message}`)));
  });
}
// "There are 2 of a max of 20 players online: Steve, Alex" (formats vary a little between versions)
function parseList(s) {
  const m = String(s || "").match(/There are (\d+)\s*(?:of a max of|\/)\s*(\d+) players online:?\s*(.*)$/s);
  if (!m) return null;
  return { online: Number(m[1]), max: Number(m[2]), names: m[3].split(",").map(x => x.trim()).filter(Boolean) };
}
// state shown in Tower: online | starting | asleep (mc-router wakes it on join) | stopped (wake disabled) | failing
function mcView(sts, svc, pod, cm) {
  let spec = {}; try { spec = JSON.parse(sts.metadata.annotations?.[MC_SPEC] || "{}"); } catch {}
  const replicas = sts.spec.replicas ?? 1, ready = sts.status?.readyReplicas ?? 0;
  const wakeOff = svc?.metadata?.annotations?.["mc-router.itzg.me/autoScaleUp"] === "false";
  const cs = (pod?.status?.containerStatuses || []).find(c => c.name === "mc");
  const waiting = cs?.state?.waiting?.reason, restarts = cs?.restartCount || 0;
  const state = replicas === 0 ? (wakeOff ? "stopped" : "asleep") : ready > 0 ? "online"
    : waiting && /CrashLoop|Err|Invalid/.test(waiting) ? "failing" : "starting";
  const list = s => (s || "").split(",").filter(Boolean);
  return {
    name: sts.metadata.name, state, ...spec, hosts: (svc?.metadata?.annotations?.["mc-router.itzg.me/externalServerName"] || "").split(",").filter(Boolean),
    whitelist: list(cm?.data?.whitelist), ops: list(cm?.data?.ops), restarts, reason: waiting || null,
    restore: (() => { try { const r = JSON.parse(sts.metadata.annotations?.[MC_RESTORE] || "null"); return r && (r.stage !== "done" || Date.now() - Date.parse(r.finished) < 3600e3) ? r : null; } catch { return null; } })(),
    started: cs?.state?.running?.startedAt || null, createdBy: sts.metadata.annotations?.["tower.sachaguerin.fr/created-by"] || null, created: sts.metadata.creationTimestamp,
  };
}
// The image resolves every whitelist/ops name on PlayerDB and refuses to start on an unknown one:
// check names here first. Returns canonical names; a PlayerDB outage does not block (names are kept as typed).
const playerCache = new Map();   // lower-case name -> canonical name (or null = does not exist), 24 h
function playerdb(name) {
  return new Promise(resolve => {
    const req = https.get(`https://playerdb.co/api/player/minecraft/${encodeURIComponent(name)}`, { headers: { "User-Agent": "tower-homelab" }, timeout: 6000 }, res => {
      let buf = ""; res.setEncoding("utf8"); res.on("data", c => buf += c);
      res.on("end", () => { let j = {}; try { j = JSON.parse(buf); } catch {}
        resolve(j.code === "player.found" ? j.data?.player?.username || name : res.statusCode === 400 && j.code === "minecraft.invalid_username" ? null : undefined); });
    });
    req.on("timeout", () => req.destroy()); req.on("error", () => resolve(undefined));
  });
}
async function verifyPlayers(names) {
  const unknown = [], canonical = await Promise.all(names.map(async n => {
    const k = n.toLowerCase(), c = playerCache.get(k);
    let r = c && c.until > Date.now() ? c.name : undefined;
    if (r === undefined) { r = await playerdb(n); if (r !== undefined) playerCache.set(k, { name: r, until: Date.now() + 864e5 }); }
    if (r === null) unknown.push(n);
    return r || n;
  }));
  return unknown.length ? { error: `Unknown Minecraft player${unknown.length > 1 ? "s" : ""}: ${unknown.join(", ")} (check the spelling: the server would refuse to start)` } : { canonical };
}
let mcPassword = null;
async function mcRcon(name, commands) {
  if (!mcPassword) mcPassword = Buffer.from(k8sOk(await k8s("GET", `/api/v1/namespaces/${MC_NS}/secrets/minecraft`)).data["rcon-password"], "base64").toString();
  return rcon(`${name}.${MC_NS}.svc`, mcPassword, commands);
}

/* ---------- Kubernetes client ---------- */
let agent;
function k8s(method, path, body, contentType = "application/json") {
  agent ??= new https.Agent({ ca: fs.readFileSync(`${SA}/ca.crt`) });
  const token = fs.readFileSync(`${SA}/token`, "utf8").trim();   // lu à chaque appel : le jeton projeté tourne
  const data = body === undefined ? null : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: process.env.KUBERNETES_SERVICE_HOST, port: process.env.KUBERNETES_SERVICE_PORT || 443, path, method, agent,
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...(data ? { "Content-Type": contentType, "Content-Length": Buffer.byteLength(data) } : {}) },
      timeout: 15000,
    }, res => {
      let buf = ""; res.setEncoding("utf8"); res.on("data", c => buf += c);
      res.on("end", () => { let json = null; try { json = buf ? JSON.parse(buf) : null; } catch { json = { message: buf.slice(0, 300) }; } resolve({ status: res.statusCode, json, text: buf }); });
    });
    req.on("timeout", () => req.destroy(new Error("kubernetes API timeout")));
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}
const k8sOk = r => { if (r.status >= 300) { const e = new Error(r.json?.message || `kubernetes ${r.status}`); e.status = r.status === 404 ? 404 : r.status === 409 ? 409 : r.status === 422 ? 400 : 502; throw e; } return r.json; };

/* ---------- user store (Secret tower-users) ---------- */
let store = null, storeAt = 0;
const storePath = `/api/v1/namespaces/${NS}/secrets/${STORE}`;
async function loadStore(force = false) {
  if (store && !force && Date.now() - storeAt < 15000) return store;
  let r = await k8s("GET", storePath);
  if (r.status === 404) {
    const init = { sessionKey: crypto.randomBytes(32).toString("hex"), invite: newInvite(), users: {} };
    r = await k8s("POST", `/api/v1/namespaces/${NS}/secrets`, { apiVersion: "v1", kind: "Secret", metadata: { name: STORE, namespace: NS }, data: { "store.json": Buffer.from(JSON.stringify(init)).toString("base64") } });
    if (r.status === 409) r = await k8s("GET", storePath);
  }
  const sec = k8sOk(r);
  store = { ...JSON.parse(Buffer.from(sec.data["store.json"], "base64").toString()), rv: sec.metadata.resourceVersion };
  storeAt = Date.now();
  return store;
}
// read-modify-write with optimistic concurrency (resourceVersion)
async function updateStore(fn) {
  for (let i = 0; i < 5; i++) {
    const s = await loadStore(true), { rv, ...data } = s;
    const err = fn(data); if (err) return err;
    const r = await k8s("PUT", storePath, { apiVersion: "v1", kind: "Secret", metadata: { name: STORE, namespace: NS, resourceVersion: rv }, data: { "store.json": Buffer.from(JSON.stringify(data)).toString("base64") } });
    if (r.status === 409) continue;
    k8sOk(r); store = null; return null;
  }
  return "Store busy, try again";
}
async function vapidKeys() {
  const s = await loadStore(); if (s.vapid) return s.vapid;
  await updateStore(d => { d.vapid ||= newVapid(); });
  return (await loadStore(true)).vapid;
}
function postPush(endpoint, body, headers) {
  return new Promise(resolve => {
    const req = https.request(endpoint, { method: "POST", timeout: 10000, headers: { ...headers, "Content-Length": body.length } }, res => { res.resume(); res.on("end", () => resolve(res.statusCode)); });
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", e => resolve(`error ${e.message}`));
    req.end(body);
  });
}
// send msg to every device whose owner turned msg.category on (or only `onlyId`); devices the push service forgot are removed
async function notify(msg, onlyId = null) {
  const s = await loadStore(), subs = Object.entries(s.push || {}).filter(([id, d]) => onlyId ? id === onlyId : d.prefs?.[msg.category]);
  if (!subs.length) return [];
  const vapid = await vapidKeys(), payload = JSON.stringify(msg);
  const out = await Promise.all(subs.map(async ([id, d]) => {
    if (d.apns) { const r = await apnsPost(d.apns, msg); return { id, user: d.user, status: r.status === 200 ? 201 : r.status, reason: r.reason, dead: apnsDead(r.status, r.reason) }; }
    const status = await postPush(d.sub.endpoint, encryptPush(payload, d.sub.keys.p256dh, d.sub.keys.auth), {
      "Content-Type": "application/octet-stream", "Content-Encoding": "aes128gcm", TTL: "86400",
      Urgency: msg.category === "critical" || msg.category === "temperature" ? "high" : "normal", Topic: msg.tag.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 32),
      Authorization: vapidAuth(d.sub.endpoint, vapid) });
    return { id, user: d.user, status, dead: status === 404 || status === 410 };
  }));
  const gone = out.filter(o => o.dead).map(o => o.id);
  if (gone.length) await updateStore(d => { for (const id of gone) delete d.push?.[id]; });
  for (const o of out) if (!(o.status >= 200 && o.status < 300)) console.error(JSON.stringify({ "log.level": "warn", message: `tower push to ${o.user} failed: ${o.status}${o.reason ? ` ${o.reason}` : ""}` }));
  return out;
}
const pushId = endpoint => crypto.createHash("sha256").update(endpoint).digest("hex").slice(0, 16);

function newInvite() { return crypto.randomBytes(9).toString("base64url"); }

/* ---------- auth ---------- */
const failures = new Map();   // ip -> { n, until }
function limited(ip) { const f = failures.get(ip); return f && f.n >= 10 && f.until > Date.now(); }
function fail(ip) { const f = failures.get(ip); if (!f || f.until < Date.now()) failures.set(ip, { n: 1, until: Date.now() + 15 * 6e4 }); else f.n++; }
const basicCache = new Map(); // sha256(header) -> { user, until } : évite un scrypt par requête
async function authenticate(user, password) {
  if (user === "admin") return ADMIN_PASSWORD && safeEqual(password, ADMIN_PASSWORD) ? { user, role: "admin" } : null;
  const s = await loadStore(), rec = s.users[user];
  return rec && checkPassword(password, rec) ? { user, role: rec.role } : null;
}
async function whoami(req) {
  const s = await loadStore();
  const u = verifySession(s.sessionKey, parseCookies(req.headers.cookie).tower_session);
  if (u) { if (u === "admin") return { user: u, role: "admin" }; const rec = s.users[u]; return rec ? { user: u, role: rec.role } : null; }
  const h = req.headers.authorization || "";
  if (h.startsWith("Basic ")) {
    const k = crypto.createHash("sha256").update(h).digest("hex"), c = basicCache.get(k);
    if (c && c.until > Date.now()) return c.who;
    const [user, ...rest] = Buffer.from(h.slice(6), "base64").toString().split(":");
    const auth = await authenticate(user, rest.join(":")), who = auth && { ...auth, viaBasic: true };
    if (who) basicCache.set(k, { who, until: Date.now() + 6e4 });
    return who;
  }
  return null;
}
function sessionCookie(key, user, req) {
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  return `tower_session=${signSession(key, user)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_DAYS * 86400}${secure}`;
}

/* ---------- HTTP ---------- */
const send = (res, status, obj, headers = {}) => { res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers }); res.end(JSON.stringify(obj)); };
const audit = (who, action, target, extra = {}) => {
  console.log(JSON.stringify({ "log.level": "info", message: `tower action ${action} ${target} by ${who.user}`, tower_audit: { user: who.user, action, target, ...extra } }));
  if (ACTION_TITLES[action]) notify(actionMessage(who.user, action, target, extra)).catch(e => console.error(JSON.stringify({ "log.level": "warn", message: `tower push: ${e.message}` })));
};
function readBody(req) {
  return new Promise((resolve, reject) => {
    let buf = ""; req.setEncoding("utf8");
    req.on("data", c => { buf += c; if (buf.length > 65536) { reject(Object.assign(new Error("Body too large"), { status: 413 })); req.destroy(); } });
    req.on("end", () => { try { resolve(buf ? JSON.parse(buf) : {}); } catch { reject(Object.assign(new Error("Invalid JSON"), { status: 400 })); } });
  });
}
const clientIp = req => req.headers["x-real-ip"] || req.socket.remoteAddress;
const writable = ns => { if (PROTECTED_NS.has(ns)) throw Object.assign(new Error(`Namespace ${ns} is protected`), { status: 403 }); };
const seg = s => { if (!DNS_RE.test(s) && !/^[a-z0-9][a-z0-9.-]{0,252}$/.test(s)) throw Object.assign(new Error("Invalid name"), { status: 400 }); return s; };

async function route(req, res) {
  const url = new URL(req.url, "http://x"), p = url.pathname, m = req.method;
  // nginx auth_request
  if (p === "/auth/check") {
    const who = await whoami(req);
    if (!who) return send(res, 401, { error: "Not signed in" });
    // Basic credentials (the iOS app sends its saved account with the first page load): hand out a session
    // cookie, so the page's own fetches are signed in too. nginx forwards it only on "/".
    const extra = who.viaBasic ? { "Set-Cookie": sessionCookie((await loadStore()).sessionKey, who.user, req) } : {};
    return send(res, 200, {}, { "X-Tower-User": who.user, ...extra });
  }
  if (p === "/hooks/alertmanager" && m === "POST") {
    const token = process.env.ALERT_HOOK_TOKEN || "", h = req.headers.authorization || "";
    if (!token || !h.startsWith("Bearer ") || !safeEqual(h.slice(7), token)) return send(res, 401, { error: "Bad token" });
    const sent = await notify(alertMessage(await readBody(req)));
    return send(res, 200, { sent: sent.length });
  }
  // les requêtes qui écrivent exigent un en-tête custom (CSRF : impossible depuis un formulaire d'un autre site)
  if (m !== "GET" && req.headers["x-tower-request"] !== "1") return send(res, 403, { error: "Missing X-Tower-Request header" });

  if (p === "/auth/login" && m === "POST") {
    const ip = clientIp(req); if (limited(ip)) return send(res, 429, { error: "Too many failed attempts, wait 15 minutes" });
    const b = await readBody(req), who = typeof b.user === "string" && typeof b.password === "string" ? await authenticate(b.user.trim().toLowerCase(), b.password) : null;
    if (!who) { fail(ip); return send(res, 401, { error: "Wrong username or password" }); }
    failures.delete(ip);
    return send(res, 200, who, { "Set-Cookie": sessionCookie((await loadStore()).sessionKey, who.user, req) });
  }
  if (p === "/auth/signup" && m === "POST") {
    const ip = clientIp(req); if (limited(ip)) return send(res, 429, { error: "Too many failed attempts, wait 15 minutes" });
    const b = await readBody(req), user = String(b.user || "").trim().toLowerCase();
    const s = await loadStore(true);
    if (!safeEqual(String(b.invite || "").trim(), s.invite)) { fail(ip); return send(res, 403, { error: "Invalid invitation code" }); }
    const bad = validateSignup({ user, password: b.password }); if (bad) return send(res, 400, { error: bad });
    const err = await updateStore(d => { if (d.users[user]) return "This username is taken"; d.users[user] = { ...hashPassword(b.password), role: "operator", created: new Date().toISOString() }; });
    if (err) return send(res, 409, { error: err });
    audit({ user }, "signup", user);
    return send(res, 201, { user, role: "operator" }, { "Set-Cookie": sessionCookie(s.sessionKey, user, req) });
  }
  if (p === "/auth/logout" && m === "POST") return send(res, 200, {}, { "Set-Cookie": "tower_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" });

  if (!p.startsWith("/api/tower/")) return send(res, 404, { error: "Not found" });
  const who = await whoami(req); if (!who) return send(res, 401, { error: "Not signed in" });
  const parts = p.slice("/api/tower/".length).split("/").filter(Boolean);
  const admin = () => { if (who.role !== "admin") throw Object.assign(new Error("Admin only"), { status: 403 }); };

  if (parts[0] === "security") {
    if (m === "GET" && parts.length === 1) return send(res, 200, await securityStatus((url.searchParams.get("agent") || "").slice(0, 128)));
    if (m === "POST" && parts[1] === "action" && parts.length === 2) { await securityAction(who, await readBody(req)); return send(res, 200, {}); }
  }
  if (parts[0] === "me" && m === "GET") return send(res, 200, { user: who.user, role: who.role });
  if (parts[0] === "password" && m === "POST") {
    if (who.user === "admin") return send(res, 400, { error: "The admin password lives in the tower-auth secret" });
    const b = await readBody(req);
    if (!(await authenticate(who.user, String(b.current || "")))) return send(res, 403, { error: "Current password is wrong" });
    const bad = validateSignup({ user: who.user, password: b.password }); if (bad) return send(res, 400, { error: bad });
    const err = await updateStore(d => { if (!d.users[who.user]) return "Account not found"; Object.assign(d.users[who.user], hashPassword(b.password)); });
    if (err) return send(res, 409, { error: err });
    audit(who, "password", who.user); return send(res, 200, {});
  }
  if (parts[0] === "users") {
    admin();
    if (m === "GET" && parts.length === 1) { const s = await loadStore(true); return send(res, 200, Object.entries(s.users).map(([name, u]) => ({ name, role: u.role, created: u.created }))); }
    if (m === "DELETE" && parts.length === 2) {
      const err = await updateStore(d => { if (!d.users[parts[1]]) return "Account not found"; delete d.users[parts[1]]; });
      if (err) return send(res, 404, { error: err });
      audit(who, "delete-user", parts[1]); return send(res, 200, {});
    }
  }
  if (parts[0] === "invite") {
    admin();
    if (m === "GET") return send(res, 200, { invite: (await loadStore(true)).invite });
    if (m === "POST") { let invite; await updateStore(d => { d.invite = invite = newInvite(); }); audit(who, "new-invite", "-"); return send(res, 200, { invite }); }
  }
  // notifications: this user's devices; subscribe/update; remove; test
  if (parts[0] === "push") {
    const mine = s => Object.entries(s.push || {}).filter(([, d]) => d.user === who.user).map(([id, d]) => ({ id, label: d.label, prefs: d.prefs, created: d.created }));
    if (m === "GET" && parts.length === 1) return send(res, 200, { publicKey: (await vapidKeys()).publicKey, apns: apnsEnabled(), devices: mine(await loadStore()), categories: PREFS });
    // the iOS app's APNs token, handed over by the page (so it uses this session)
    if (m === "POST" && parts[1] === "apns") {
      const b = await readBody(req), token = String(b.token || "").toLowerCase(), topic = String(b.topic || "");
      if (!APNS_TOKEN_RE.test(token) || !TOPIC_RE.test(topic) || typeof b.sandbox !== "boolean") return send(res, 400, { error: "Invalid APNs registration" });
      const id = pushId(`apns:${token}`); let prefs;
      const err = await updateStore(d => {
        d.push ||= {};
        if (Object.keys(d.push).length >= 50 && !d.push[id]) return "Too many devices";
        // no prefs sent (the app refreshing its token at launch): keep this device's choices
        prefs = b.prefs ? Object.fromEntries(PREFS.map(k => [k, b.prefs[k] !== undefined ? !!b.prefs[k] : k !== "warning"])) : d.push[id]?.prefs || Object.fromEntries(PREFS.map(k => [k, k !== "warning"]));
        d.push[id] = { user: who.user, apns: { token, topic, sandbox: b.sandbox }, prefs, label: String(b.label || "iPhone · Tower app").slice(0, 60), created: d.push[id]?.created || new Date().toISOString() };
      });
      if (err) return send(res, 409, { error: err });
      return send(res, 200, { id, prefs });
    }
    if (m === "POST" && parts[1] === "subscribe") {
      const b = await readBody(req);
      if (!validSubscription(b.subscription || {})) return send(res, 400, { error: "Not a push subscription from a known push service" });
      const prefs = Object.fromEntries(PREFS.map(k => [k, b.prefs?.[k] !== undefined ? !!b.prefs[k] : k !== "warning"]));
      const id = pushId(b.subscription.endpoint), sub = { endpoint: b.subscription.endpoint, keys: { p256dh: b.subscription.keys.p256dh, auth: b.subscription.keys.auth } };
      const err = await updateStore(d => {
        d.push ||= {};
        if (Object.keys(d.push).length >= 50 && !d.push[id]) return "Too many devices";
        d.push[id] = { user: who.user, sub, prefs, label: String(b.label || "device").slice(0, 60), created: d.push[id]?.created || new Date().toISOString() };
      });
      if (err) return send(res, 409, { error: err });
      return send(res, 200, { id, prefs });
    }
    if (parts.length === 2 && /^[0-9a-f]{16}$/.test(parts[1])) {
      const d = (await loadStore()).push?.[parts[1]];
      if (!d || (d.user !== who.user && who.role !== "admin")) return send(res, 404, { error: "Unknown device" });
      if (m === "DELETE") { await updateStore(x => { delete x.push?.[parts[1]]; }); return send(res, 200, {}); }
      if (m === "POST") {
        const [r] = await notify({ category: "test", title: "🔔 Tower Control", body: `Notifications work on ${d.label}.`, tag: "test", url: "/" }, parts[1]);
        return r && r.status >= 200 && r.status < 300 ? send(res, 200, { status: r.status }) : send(res, 502, { error: `Push service answered ${r?.status}${r?.reason ? ` (${r.reason})` : ""}` });
      }
    }
  }
  // GET /api/tower/storage: every PVC with its PV, Longhorn volume (health, replicas) or SMB share, the pods using it; Longhorn disks
  if (parts[0] === "storage" && m === "GET") {
    const items = r => r.status < 300 ? r.json.items : [];
    const [pvcs, pvs, pods, volumes, replicas, lhNodes] = await Promise.all(["/api/v1/persistentvolumeclaims", "/api/v1/persistentvolumes", "/api/v1/pods",
      `${LH_API}/volumes`, `${LH_API}/replicas`, `${LH_API}/nodes`].map(u => k8s("GET", u).then(items)));
    return send(res, 200, storageView({ pvcs, pvs, pods, volumes, replicas, lhNodes }));
  }
  // GET /api/tower/vpn: WireGuard tunnels and peers on OPNsense (handshake, endpoint, traffic); no keys beyond public ones
  if (parts[0] === "vpn" && m === "GET") return send(res, 200, await vpnStatus());
  if (parts[0] === "namespaces" && m === "GET") {
    const r = k8sOk(await k8s("GET", "/api/v1/namespaces"));
    return send(res, 200, r.items.map(n => n.metadata.name).filter(n => !PROTECTED_NS.has(n)));
  }
  if (parts[0] === "workloads" && m === "GET" && parts.length === 1) {
    const lists = await Promise.all(Object.keys(KINDS).map(k => k8s("GET", `/apis/apps/v1/${k}`).then(k8sOk)));
    return send(res, 200, Object.keys(KINDS).flatMap((k, i) => lists[i].items.map(o => summarize(k, o))));
  }
  // POST /api/tower/workloads  -> new Deployment (+ Service)
  if (parts[0] === "workloads" && m === "POST" && parts.length === 1) {
    const b = await readBody(req), w = buildWorkload(b, who.user);
    if (w.error) return send(res, 400, { error: w.error });
    k8sOk(await k8s("GET", `/api/v1/namespaces/${w.deployment.metadata.namespace}`));
    k8sOk(await k8s("POST", `/apis/apps/v1/namespaces/${w.deployment.metadata.namespace}/deployments`, w.deployment));
    if (w.service) k8sOk(await k8s("POST", `/api/v1/namespaces/${w.service.metadata.namespace}/services`, w.service));
    audit(who, "create", `${w.deployment.metadata.namespace}/${w.deployment.metadata.name}`, { image: b.image });
    return send(res, 201, {});
  }
  // /api/tower/workloads/<kind>/<ns>/<name>[/<action>]
  if (parts[0] === "workloads" && parts.length >= 4) {
    const [, kind, ns, name, action] = parts; if (!KINDS[kind]) return send(res, 400, { error: "Unknown kind" });
    seg(ns); seg(name); writable(ns);
    const path = `/apis/apps/v1/namespaces/${ns}/${kind}/${name}`, target = `${KINDS[kind]} ${ns}/${name}`;
    const obj = k8sOk(await k8s("GET", path));
    const merge = body => k8s("PATCH", path, body, "application/merge-patch+json").then(k8sOk);
    if (m === "POST" && action === "restart") {
      await merge({ spec: { template: { metadata: { annotations: { "kubectl.kubernetes.io/restartedAt": new Date().toISOString() } } } } });
      audit(who, "restart", target); return send(res, 200, {});
    }
    if (kind === "daemonsets" && m === "POST") return send(res, 400, { error: "A DaemonSet runs one pod per node: only restart is possible" });
    if (m === "POST" && action === "stop") {
      const cur = obj.spec.replicas ?? 1;
      await merge({ metadata: { annotations: cur > 0 ? { [SAVED_REPLICAS]: String(cur) } : {} }, spec: { replicas: 0 } });
      audit(who, "stop", target, { from: cur }); return send(res, 200, {});
    }
    if (m === "POST" && action === "start") {
      const n = Math.max(1, Number((obj.metadata.annotations || {})[SAVED_REPLICAS]) || 1);
      await merge({ spec: { replicas: n } });
      audit(who, "start", target, { to: n }); return send(res, 200, {});
    }
    if (m === "POST" && action === "scale") {
      const n = Number((await readBody(req)).replicas);
      if (!Number.isInteger(n) || n < 0 || n > 20) return send(res, 400, { error: "Replicas: 0 to 20" });
      await merge({ spec: { replicas: n } });
      audit(who, "scale", target, { to: n }); return send(res, 200, {});
    }
    if (m === "DELETE" && !action) {
      // only what Tower created: everything else belongs to git (Argo CD would recreate it anyway)
      if (kind !== "deployments" || (obj.metadata.labels || {})[MANAGED] !== "tower") return send(res, 403, { error: "Only deployments created from Tower can be deleted here" });
      k8sOk(await k8s("DELETE", path));
      const svc = await k8s("GET", `/api/v1/namespaces/${ns}/services/${name}`);
      if (svc.status === 200 && (svc.json.metadata.labels || {})[MANAGED] === "tower") await k8s("DELETE", `/api/v1/namespaces/${ns}/services/${name}`);
      audit(who, "delete", target); return send(res, 200, {});
    }
  }
  // Minecraft: GET list · POST create · /<name>/{start,stop,restart,players,command,logs} · PATCH edit · DELETE (?world=delete)
  if (parts[0] === "minecraft") {
    const base = `/api/v1/namespaces/${MC_NS}`, stsPath = n => `/apis/apps/v1/namespaces/${MC_NS}/statefulsets/${n}`;
    const sel = `?labelSelector=${encodeURIComponent(`${MC_KIND}=minecraft`)}`;
    if (m === "GET" && parts.length === 1) {
      const items = r => r.status < 300 ? r.json.items : [];
      const [sts, svcs, pods, cms] = await Promise.all([k8s("GET", `/apis/apps/v1/namespaces/${MC_NS}/statefulsets${sel}`), k8s("GET", `${base}/services${sel}`),
        k8s("GET", `${base}/pods${sel}`), k8s("GET", `${base}/configmaps${sel}`)].map(p => p.then(items)));
      const by = (l, f) => Object.fromEntries(l.map(o => [f(o), o]));
      const S = by(svcs, o => o.metadata.name), P = by(pods, o => o.metadata.labels.app), C = by(cms, o => o.metadata.name);
      const servers = sts.map(s => mcView(s, S[s.metadata.name], P[s.metadata.name], C[`${s.metadata.name}-players`]));
      for (const s of servers) { s.worldImport = fs.existsSync(`${MC_WORLD_DIR}/${s.name}.zip`) ? "pending" : fs.existsSync(`${MC_WORLD_DIR}/${s.name}.zip.failed`) ? "failed" : null; }
      // who is playing: one quick RCON "list" per online server (a slow or failing one only hides its count)
      await Promise.all(servers.filter(s => s.state === "online").map(s => mcRcon(s.name, ["list"]).then(([r]) => { s.players = parseList(r); }).catch(() => {})));
      return send(res, 200, { servers: servers.sort((a, b) => a.name.localeCompare(b.name)), domains: MC_DOMAINS, java: MC_JAVA });
    }
    // server pack upload (raw zip body): saved as <MC_PACK_DIR>/<name>.zip, returns what it needs (loader, MC version…)
    // mode=new: before creating the server (refused if the name is taken) · mode=update: new pack for an existing serverpack server
    if (m === "PUT" && parts[1] === "upload" && parts.length === 3) {
      const name = parts[2];
      if (!DNS_RE.test(name) || name.length > 30 || ["mc-router", "minecraft", "upload"].includes(name)) return send(res, 400, { error: "Pick a valid server name first (lowercase letters, digits, -)" });
      const update = url.searchParams.get("mode") === "update", cur = await k8s("GET", stsPath(name));
      if (!update && cur.status === 200) return send(res, 409, { error: `A server named ${name} already exists` });
      if (update) { let sp = {}; try { sp = JSON.parse(k8sOk(cur).metadata.annotations?.[MC_SPEC] || "{}"); } catch {} if (sp.source !== "serverpack") return send(res, 400, { error: "This server does not use a server pack" }); }
      const file = String(req.headers["x-filename"] || "server-pack.zip").replace(/[^A-Za-z0-9 ._+()-]/g, "").slice(0, 120);
      const { tmp, size } = await saveUpload(req, name);
      let info; try { info = await inspectServerPack(tmp); } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
      fs.renameSync(tmp, `${MC_PACK_DIR}/${name}.zip`);
      audit(who, "mc-pack", `Minecraft ${name}`, { file, size, loader: info.loader || "?", mc: info.mc || "?", update });
      return send(res, 200, { name, file, ...info });
    }
    // world save upload (raw zip body) for an existing server: imported at its next start (restarted now if it runs)
    if (m === "PUT" && parts[1] === "upload-world" && parts.length === 3) {
      const name = parts[2]; if (!DNS_RE.test(name)) return send(res, 400, { error: "Invalid server name" });
      const sts = k8sOk(await k8s("GET", stsPath(name)));
      if ((sts.metadata.labels || {})[MC_KIND] !== "minecraft") return send(res, 404, { error: "Not a Tower Minecraft server" });
      let spec = {}; try { spec = JSON.parse(sts.metadata.annotations?.[MC_SPEC] || "{}"); } catch {}
      const file = String(req.headers["x-filename"] || "world.zip").replace(/[^A-Za-z0-9 ._+()-]/g, "").slice(0, 120);
      const { tmp } = await saveUpload(req, name, MC_WORLD_DIR, MC_WORLD_MAX);
      let info; try { info = await inspectWorld(tmp); } catch (e) { fs.rmSync(tmp, { force: true }); throw e; }
      // unpacked next to the current world (kept as backup): it has to fit on the server disk
      if (info.unpacked > (spec.disk || 30) * 1024 ** 3 * 0.45) { fs.rmSync(tmp, { force: true }); return send(res, 400, { error: `This world unpacks to ${(info.unpacked / 1024 ** 3).toFixed(1)} GB: too big for the ${spec.disk || 30} GB disk (the current world is kept as a backup next to it)` }); }
      fs.renameSync(tmp, `${MC_WORLD_DIR}/${name}.zip`);
      // servers created before world import existed get the init container now (that change restarts the pod by itself)
      const inits = sts.spec.template.spec.initContainers || [], running = (sts.spec.replicas ?? 1) > 0;
      if (!inits.some(c => c.name === "world-import"))
        k8sOk(await k8s("PATCH", stsPath(name), [{ op: "add", path: "/spec/template/spec/initContainers/-", value: worldImportInit(name, spec.java || "21") }], "application/json-patch+json"));
      else if (running)
        k8sOk(await k8s("PATCH", stsPath(name), { spec: { template: { metadata: { annotations: { "kubectl.kubernetes.io/restartedAt": new Date().toISOString() } } } } }, "application/merge-patch+json"));
      audit(who, "mc-world", `Minecraft ${name}`, { file, size: info.size, unpacked: info.unpacked });
      return send(res, 200, { name, file, ...info, applied: running ? "restarting" : "next start" });
    }
    if (m === "POST" && parts.length === 1) {
      const w = buildMinecraft(await readBody(req), who.user);
      if (w.error) return send(res, 400, { error: w.error });
      if (w.spec.source === "serverpack" && !fs.existsSync(`${MC_PACK_DIR}/${w.name}.zip`)) return send(res, 400, { error: "Upload the server pack first" });
      const names = w.configmap.data.whitelist.split(","), v = await verifyPlayers(names);
      if (v.error) return send(res, 400, { error: v.error });
      const canon = Object.fromEntries(names.map((n, i) => [n.toLowerCase(), v.canonical[i]])), fix = l => l.split(",").filter(Boolean).map(n => canon[n.toLowerCase()] || n).join(",");
      w.configmap.data = { whitelist: fix(w.configmap.data.whitelist), ops: fix(w.configmap.data.ops) };
      if ((await k8s("GET", stsPath(w.name))).status === 200) return send(res, 409, { error: `A server named ${w.name} already exists` });
      // PVC kept on purpose when a server is deleted without its world: reuse it (same name = same world)
      const pvc = await k8s("POST", `${base}/persistentvolumeclaims`, w.pvc); if (pvc.status !== 409) k8sOk(pvc);
      { const r = await k8s("POST", `${base}/configmaps`, w.configmap); if (r.status !== 409) k8sOk(r); }
      // StatefulSet BEFORE the Service: mc-router attaches its scaler when it first sees the Service,
      // and silently routes without one (no wake-up on join) if the StatefulSet does not exist yet
      k8sOk(await k8s("POST", `/apis/apps/v1/namespaces/${MC_NS}/statefulsets`, w.statefulset));
      { const r = await k8s("POST", `${base}/services`, w.service); if (r.status !== 409) k8sOk(r); }
      audit(who, "create", `Minecraft ${w.name}`, { pack: `${w.spec.source}:${w.spec.slug}${w.spec.version ? `@${w.spec.version}` : ""}`, reusedWorld: pvc.status === 409 });
      return send(res, 201, { name: w.name, hosts: mcHosts(w.name), reusedWorld: pvc.status === 409 });
    }
    if (parts.length >= 2) {
      const name = seg(parts[1]), action = parts[2], target = `Minecraft ${name}`;
      const sts = k8sOk(await k8s("GET", stsPath(name)));
      if ((sts.metadata.labels || {})[MC_KIND] !== "minecraft") return send(res, 404, { error: "Not a Tower Minecraft server" });
      let spec = {}; try { spec = JSON.parse(sts.metadata.annotations?.[MC_SPEC] || "{}"); } catch {}
      const patchSts = body => k8s("PATCH", stsPath(name), body, "application/merge-patch+json").then(k8sOk);
      const patchSvc = body => k8s("PATCH", `${base}/services/${name}`, body, "application/merge-patch+json").then(k8sOk);
      const rs = (() => { try { return JSON.parse(sts.metadata.annotations?.[MC_RESTORE] || "{}"); } catch { return {}; } })();
      const busy = ["stopping", "restoring", "starting"].includes(rs.stage);
      if (busy && m !== "GET") return send(res, 409, { error: "A backup is being restored on this server: wait for it to finish" });
      if (m === "GET" && action === "backups") {
        return send(res, 200, { snapshots: await listSnapshots(name, url.searchParams.get("fresh") === "1"), restore: rs.stage ? rs : null });
      }
      if (m === "POST" && action === "restore") {
        const snap = String((await readBody(req)).snapshot || "");
        if (!/^[0-9a-f]{8,64}$/.test(snap)) return send(res, 400, { error: "Pick a backup" });
        if (!(await listSnapshots(name)).some(x => x.id === snap || snap.startsWith(x.id))) return send(res, 404, { error: "This backup no longer exists: reload the list" });
        const svc = k8sOk(await k8s("GET", `${base}/services/${name}`));
        const was = (sts.spec.replicas ?? 1) > 0 ? "running" : svc.metadata.annotations?.["mc-router.itzg.me/autoScaleUp"] === "false" ? "stopped" : "asleep";
        const snapInfo = (snapCache.get(name)?.list || []).find(x => x.id === snap);
        await patchSts({ metadata: { annotations: { [MC_RESTORE]: JSON.stringify({ stage: "stopping", snapshot: snap, snapshotTime: snapInfo?.time || null, time: new Date().toISOString(), was, by: who.user }) } } });
        audit(who, "mc-restore", target, { snapshot: snap, was });
        runRestore(name);
        return send(res, 202, { stage: "stopping", was });
      }
      if (m === "POST" && action === "start") {
        await patchSvc({ metadata: { annotations: { "mc-router.itzg.me/autoScaleUp": null } } }); await patchSts({ spec: { replicas: 1 } });
        audit(who, "start", target, { to: 1 }); return send(res, 200, {});
      }
      if (m === "POST" && action === "stop") {
        // stopped = asleep and NOT woken by a join (mc-router reads the annotation)
        await patchSvc({ metadata: { annotations: { "mc-router.itzg.me/autoScaleUp": "false" } } }); await patchSts({ spec: { replicas: 0 } });
        audit(who, "stop", target, { from: sts.spec.replicas ?? 1 }); return send(res, 200, {});
      }
      if (m === "POST" && action === "restart") {
        if (!sts.spec.replicas) return send(res, 400, { error: "The server is not running" });
        await patchSts({ spec: { template: { metadata: { annotations: { "kubectl.kubernetes.io/restartedAt": new Date().toISOString() } } } } });
        audit(who, "restart", target); return send(res, 200, {});
      }
      // whitelist and ops: saved in the ConfigMap (applied at every start) and pushed live over RCON when the server is up
      if (m === "PUT" && action === "players") {
        const b = await readBody(req), w0 = parsePlayers(b.whitelist, "Whitelist"), ops = parsePlayers(b.ops, "Ops");
        if (w0.error || ops.error) return send(res, 400, w0.error ? w0 : ops);
        let white = parsePlayers([...w0, ...ops]);   // ops can always join
        if (!white.length) return send(res, 400, { error: "Whitelist: keep at least one player" });
        const v = await verifyPlayers(white); if (v.error) return send(res, 400, { error: v.error });
        const canon = Object.fromEntries(white.map((n, i) => [n.toLowerCase(), v.canonical[i]]));
        white = v.canonical; ops.splice(0, ops.length, ...ops.map(n => canon[n.toLowerCase()] || n));
        const cm = k8sOk(await k8s("GET", `${base}/configmaps/${name}-players`)), lower = l => new Set(l.map(x => x.toLowerCase()));
        const was = { whitelist: (cm.data?.whitelist || "").split(",").filter(Boolean), ops: (cm.data?.ops || "").split(",").filter(Boolean) };
        k8sOk(await k8s("PATCH", `${base}/configmaps/${name}-players`, { data: { whitelist: white.join(","), ops: ops.join(",") } }, "application/merge-patch+json"));
        const diff = (a, b) => { const B = lower(b); return a.filter(x => !B.has(x.toLowerCase())); };
        const cmds = [...diff(white, was.whitelist).map(p => `whitelist add ${p}`), ...diff(was.whitelist, white).map(p => `whitelist remove ${p}`),
          ...diff(ops, was.ops).map(p => `op ${p}`), ...diff(was.ops, ops).map(p => `deop ${p}`)];
        let live = false, results = [];
        if (cmds.length && (sts.status?.readyReplicas ?? 0) > 0) { try { results = await mcRcon(name, cmds); live = true; } catch (e) { results = [e.message]; } }
        audit(who, "players", target, { whitelist: white.length, ops: ops.length, live });
        return send(res, 200, { whitelist: white, ops, live, results });
      }
      if (m === "POST" && action === "command") {
        const cmd = String((await readBody(req)).command || "").trim().replace(/^\//, "");
        if (!cmd || cmd.length > 300 || /[\r\n\0]/.test(cmd)) return send(res, 400, { error: "One command, at most 300 characters" });
        if ((sts.status?.readyReplicas ?? 0) < 1) return send(res, 409, { error: "The server is not online" });
        const [out] = await mcRcon(name, [cmd]);
        audit(who, "mc-command", target, { command: cmd.slice(0, 120) });
        return send(res, 200, { output: out });
      }
      if (m === "GET" && action === "logs") {
        const r = await k8s("GET", `${base}/pods/${name}-0/log?container=mc&tailLines=${Math.min(2000, Number(url.searchParams.get("lines")) || 400)}`);
        if (r.status === 404 || r.status === 400) return send(res, 200, { lines: [], note: "No running pod: the server is asleep or stopped" });
        if (r.status >= 300) k8sOk(r);
        // Tower's own player-count polling opens an RCON client every refresh: hide those lines
        return send(res, 200, { lines: r.text.split("\n").filter(l => l && !/\[RCON (Listener|Client)[^\]]*\/INFO\]: Thread RCON Client/.test(l)).slice(-2000) });
      }
      // edit: version, memory, java, motd (restarts the server)
      if (m === "PATCH" && !action) {
        const b = await readBody(req);
        const w = buildMinecraft({ name, source: spec.source, pack: b.pack ?? spec.slug, whitelist: ["placeholder_x"], disk: spec.disk ?? 30,
          loader: b.loader ?? spec.loader, mc: b.mc ?? spec.mc, loaderVersion: b.loaderVersion ?? spec.loaderVersion,
          version: b.version ?? spec.version, memory: b.memory ?? spec.memory, java: b.java ?? spec.java, motd: b.motd ?? spec.motd }, who.user);
        if (w.error) return send(res, 400, { error: w.error });
        const idx = (sts.spec.template.spec.containers || []).findIndex(c => c.name === "mc");
        if (idx < 0) return send(res, 409, { error: "The mc container is missing" });
        k8sOk(await k8s("PATCH", stsPath(name), [
          { op: "replace", path: `/spec/template/spec/containers/${idx}`, value: mcContainer(name, w.spec) },
          { op: "replace", path: `/metadata/annotations/${MC_SPEC.replace("/", "~1")}`, value: JSON.stringify(w.spec) }], "application/json-patch+json"));
        await patchSvc({ metadata: { annotations: MC_FIRST_BOOT } });
        audit(who, "mc-edit", target, { version: w.spec.source === "serverpack" ? `${w.spec.loader} ${w.spec.loaderVersion || "latest"} · ${w.spec.mc}` : w.spec.version || "latest", memory: w.spec.memory, java: w.spec.java });
        return send(res, 200, { spec: w.spec });
      }
      if (m === "DELETE" && !action) {
        const world = url.searchParams.get("world") === "delete";
        k8sOk(await k8s("DELETE", stsPath(name)));
        for (const p of [`${base}/services/${name}`, `${base}/configmaps/${name}-players`, ...(world ? [`${base}/persistentvolumeclaims/${name}-data`] : [])]) await k8s("DELETE", p);
        if (world) for (const f of [`${MC_PACK_DIR}/${name}.zip`, `${MC_WORLD_DIR}/${name}.zip`, `${MC_WORLD_DIR}/${name}.zip.failed`]) fs.rmSync(f, { force: true });   // kept with the world, so a re-create can reuse it
        audit(who, "delete", target, { world: world ? "deleted" : "kept" });
        return send(res, 200, { world: world ? "deleted" : "kept" });
      }
    }
  }
  // GET /api/tower/pods/<ns>/<name>: everything the pod detail shows
  if (parts[0] === "pods" && parts.length >= 3 && m !== "DELETE") {
    const [, ns, name, action] = parts; seg(ns); seg(name);
    const pod = k8sOk(await k8s("GET", `/api/v1/namespaces/${ns}/pods/${name}`)), owner = await ownerOf(pod);
    if (m === "GET" && !action) {
      const claims = (pod.spec.volumes || []).map(v => v.persistentVolumeClaim?.claimName).filter(Boolean);
      const ok = r => r.status < 300 ? r.json : null;   // a missing list (or permission) only hides that panel
      const [pvcs, svc, ing, ev, nodes] = await Promise.all([
        Promise.all(claims.map(c => k8s("GET", `/api/v1/namespaces/${ns}/persistentvolumeclaims/${c}`).then(ok))),
        k8s("GET", `/api/v1/namespaces/${ns}/services`).then(ok), k8s("GET", `/apis/networking.k8s.io/v1/namespaces/${ns}/ingresses`).then(ok),
        k8s("GET", `/api/v1/namespaces/${ns}/events?fieldSelector=${encodeURIComponent(`involvedObject.name=${name}`)}`).then(ok), k8s("GET", "/api/v1/nodes").then(ok)]);
      const backing = Object.fromEntries(await Promise.all(claims.map(async (c, i) => {
        const vol = pvcs[i]?.spec?.volumeName; if (!vol) return [c, null];
        const [pv, lh, reps] = await Promise.all([k8s("GET", `/api/v1/persistentvolumes/${vol}`).then(ok), k8s("GET", `${LH_API}/volumes/${vol}`).then(ok),
          k8s("GET", `${LH_API}/replicas?labelSelector=${encodeURIComponent(`longhornvolume=${vol}`)}`).then(ok)]);
        return [c, backingOf(pv, lh, reps?.items)];
      })));
      return send(res, 200, describePod(pod, { owner, backing, pvcs: Object.fromEntries(claims.map((c, i) => [c, pvcs[i]]).filter(([, p]) => p)),
        services: svc?.items, ingresses: ing?.items, events: ev?.items, nodes: nodes?.items }));
    }
    // POST /api/tower/pods/<ns>/<name>/move {node}: pins its Deployment/StatefulSet to that node
    if (m === "POST" && action === "move") {
      writable(ns);
      const to = seg(String((await readBody(req)).node || ""));
      const node = k8sOk(await k8s("GET", `/api/v1/nodes/${to}`)), why = moveBlockers(pod, owner, node);
      if (why.length) return send(res, 400, { error: why.join("; ") });
      const rwo = [];
      for (const v of pod.spec.volumes || []) if (v.persistentVolumeClaim) {
        const r = await k8s("GET", `/api/v1/namespaces/${ns}/persistentvolumeclaims/${v.persistentVolumeClaim.claimName}`);
        if (r.status === 200 && isRWO(r.json)) rwo.push(r.json.metadata.name);
      }
      const how = await moveWorkload(ns, owner, to, rwo.length > 0, name);
      audit(who, "move", `${KINDS[owner.kind]} ${ns}/${owner.name}`, { from: pod.spec.nodeName, to, how });
      return send(res, 200, { how, workload: `${KINDS[owner.kind]} ${owner.name}` });
    }
  }
  // DELETE /api/tower/pods/<ns>/<name>  (its controller recreates it)
  if (parts[0] === "pods" && parts.length === 3 && m === "DELETE") {
    const [, ns, name] = parts; seg(ns); seg(name); writable(ns);
    k8sOk(await k8s("DELETE", `/api/v1/namespaces/${ns}/pods/${name}`));
    audit(who, "delete-pod", `${ns}/${name}`); return send(res, 200, {});
  }
  return send(res, 404, { error: "Not found" });
}

// every minute: lift the first-boot sleep guard of servers that are online (then the usual sleep/wake applies:
// the timer starts when the last player leaves)
async function mcFirstBootWatch() {
  const sel = `?labelSelector=${encodeURIComponent(`${MC_KIND}=minecraft`)}`;
  const svcs = await k8s("GET", `/api/v1/namespaces/${MC_NS}/services${sel}`);
  for (const svc of svcs.status < 300 ? svcs.json.items : []) {
    if (svc.metadata.annotations?.["tower.sachaguerin.fr/first-boot"] !== "true") continue;
    const sts = await k8s("GET", `/apis/apps/v1/namespaces/${MC_NS}/statefulsets/${svc.metadata.name}`);
    if (sts.status === 200 && (sts.json.status?.readyReplicas ?? 0) > 0) {
      await k8s("PATCH", `/api/v1/namespaces/${MC_NS}/services/${svc.metadata.name}`,
        { metadata: { annotations: Object.fromEntries(Object.keys(MC_FIRST_BOOT).map(k => [k, null])) } }, "application/merge-patch+json");
      console.log(JSON.stringify({ "log.level": "info", message: `minecraft ${svc.metadata.name} online: sleep enabled` }));
    }
  }
}

if (require.main === module) {
  // restores cut by a sidecar restart carry on
  setTimeout(() => k8s("GET", `/apis/apps/v1/namespaces/${MC_NS}/statefulsets?labelSelector=${encodeURIComponent(`${MC_KIND}=minecraft`)}`).then(r => {
    for (const s of r.status < 300 ? r.json.items : []) { try { if (["stopping", "restoring", "starting"].includes(JSON.parse(s.metadata.annotations?.[MC_RESTORE] || "{}").stage)) runRestore(s.metadata.name); } catch {} }
  }).catch(() => {}), 5000);
  // uploads cut by a restart leave .part files behind: nothing can still be writing them now
  for (const dir of [MC_PACK_DIR, MC_WORLD_DIR]) {
    fs.mkdir(dir, { recursive: true }, () => fs.readdir(dir, (err, l) => { for (const f of err ? [] : l) if (f.endsWith(".part")) fs.rm(`${dir}/${f}`, { force: true }, () => {}); }));
  }
  setInterval(() => mcFirstBootWatch().catch(e => console.error(JSON.stringify({ "log.level": "error", message: `minecraft first-boot watch: ${e.message}` }))), 60000);
  http.createServer((req, res) => route(req, res).catch(e => {
    if (!e.status || e.status >= 500) console.error(JSON.stringify({ "log.level": "error", message: `tower api: ${e.message}`, path: req.url }));
    if (!res.headersSent) send(res, e.status || 500, { error: e.message });
  })).listen(8081, "127.0.0.1", () => console.log(JSON.stringify({ "log.level": "info", message: "tower api listening on 127.0.0.1:8081" })));
}
module.exports = { securityView, securitySearch, validateSecurityAction, parsePack, resticJob, restoreScript, inspectWorld, worldImportInit, detectServerPack, inspectServerPack, parseServerPackSpec, javaFor, parsePlayers, buildMinecraft, mcContainer, rconPacket, rconParse, parseList, mcView, vpnView, apnsJwt, apnsPayload, apnsDead, storageView, backingOf, encryptPush, vapidAuth, newVapid, validSubscription, alertMessage, actionMessage, moveBlockers, describePod, isRWO, hashPassword, checkPassword, signSession, verifySession, parseCookies, validateSignup, buildWorkload, summarize, safeEqual };
