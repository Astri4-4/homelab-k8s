"use strict";
// Tower API: comptes (inscription avec code d'invitation), sessions par cookie signé,
// et actions sur les workloads Kubernetes (redémarrer, arrêter, démarrer, scaler, créer, supprimer).
// Aucune dépendance : Node standard. Tourne en sidecar de nginx (127.0.0.1:8081), qui fait l'auth_request.
// Comptes, clé de session et code d'invitation sont stockés dans le Secret "tower-users" (créé au premier démarrage).
const http = require("http"), https = require("https"), crypto = require("crypto"), fs = require("fs");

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
      res.on("end", () => { let json = null; try { json = buf ? JSON.parse(buf) : null; } catch { json = { message: buf.slice(0, 300) }; } resolve({ status: res.statusCode, json }); });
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
const audit = (who, action, target, extra = {}) => console.log(JSON.stringify({ "log.level": "info", message: `tower action ${action} ${target} by ${who.user}`, tower_audit: { user: who.user, action, target, ...extra } }));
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
  // DELETE /api/tower/pods/<ns>/<name>  (its controller recreates it)
  if (parts[0] === "pods" && parts.length === 3 && m === "DELETE") {
    const [, ns, name] = parts; seg(ns); seg(name); writable(ns);
    k8sOk(await k8s("DELETE", `/api/v1/namespaces/${ns}/pods/${name}`));
    audit(who, "delete-pod", `${ns}/${name}`); return send(res, 200, {});
  }
  return send(res, 404, { error: "Not found" });
}

if (require.main === module) {
  http.createServer((req, res) => route(req, res).catch(e => {
    if (!e.status || e.status >= 500) console.error(JSON.stringify({ "log.level": "error", message: `tower api: ${e.message}`, path: req.url }));
    if (!res.headersSent) send(res, e.status || 500, { error: e.message });
  })).listen(8081, "127.0.0.1", () => console.log(JSON.stringify({ "log.level": "info", message: "tower api listening on 127.0.0.1:8081" })));
}
module.exports = { hashPassword, checkPassword, signSession, verifySession, parseCookies, validateSignup, buildWorkload, summarize, safeEqual };
