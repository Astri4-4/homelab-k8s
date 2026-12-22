"use strict";
// Auto-vérification de la logique pure de api.js : node apps/tower/api.test.js
const assert = require("assert");
const A = require("./api.js");

const rec = A.hashPassword("correct horse battery");
assert.ok(A.checkPassword("correct horse battery", rec));
assert.ok(!A.checkPassword("wrong password!!", rec));
assert.ok(!A.checkPassword("x", {}));
assert.notStrictEqual(A.hashPassword("same").salt, A.hashPassword("same").salt, "salt must be random");

const key = "k".repeat(64), now = Date.now();
const tok = A.signSession(key, "alice", now);
assert.strictEqual(A.verifySession(key, tok, now), "alice");
assert.strictEqual(A.verifySession("other-key", tok, now), null, "wrong key");
assert.strictEqual(A.verifySession(key, tok, now + 31 * 864e5), null, "expired");
const [body, sig] = tok.split(".");
const forged = Buffer.from(JSON.stringify({ u: "admin", exp: now + 1e9 })).toString("base64url");
assert.strictEqual(A.verifySession(key, `${forged}.${sig}`, now), null, "tampered body");
assert.strictEqual(A.verifySession(key, `${body}.`, now), null, "missing signature");
assert.strictEqual(A.verifySession(key, undefined, now), null);

assert.deepStrictEqual(A.parseCookies("a=1; tower_session=x.y%3D; b"), { a: "1", tower_session: "x.y=" });

assert.strictEqual(A.validateSignup({ user: "sacha", password: "0123456789" }), null);
assert.ok(A.validateSignup({ user: "admin", password: "0123456789" }));
assert.ok(A.validateSignup({ user: "Sa", password: "0123456789" }));
assert.ok(A.validateSignup({ user: "sacha", password: "short" }));
assert.ok(A.validateSignup({ user: "../etc", password: "0123456789" }));

let w = A.buildWorkload({ name: "whoami", namespace: "apps", image: "traefik/whoami:v1.10", replicas: "2", port: "80", env: "A=1\nB=x=y" }, "sacha");
assert.ok(!w.error, w.error);
assert.strictEqual(w.deployment.spec.replicas, 2);
assert.deepStrictEqual(w.deployment.spec.template.spec.containers[0].env, [{ name: "A", value: "1" }, { name: "B", value: "x=y" }]);
assert.strictEqual(w.deployment.metadata.labels["app.kubernetes.io/managed-by"], "tower");
assert.strictEqual(w.service.spec.ports[0].port, 80);
assert.strictEqual(A.buildWorkload({ name: "x", namespace: "apps", image: "nginx" }, "u").service, null);
for (const bad of [{ name: "Bad_Name", namespace: "apps", image: "nginx" }, { name: "ok", namespace: "kube-system", image: "nginx" },
  { name: "ok", namespace: "apps", image: "nginx; rm -rf" }, { name: "ok", namespace: "apps", image: "nginx", replicas: 99 },
  { name: "ok", namespace: "apps", image: "nginx", port: 70000 }, { name: "ok", namespace: "apps", image: "nginx", env: "1BAD=x" }])
  assert.ok(A.buildWorkload(bad, "u").error, JSON.stringify(bad));

const s = A.summarize("deployments", { metadata: { name: "web", namespace: "apps", labels: { "argocd.argoproj.io/instance": "media" }, annotations: { "tower.sachaguerin.fr/replicas": "3" } },
  spec: { replicas: 0, template: { spec: { containers: [{ image: "nginx" }] } } }, status: {} });
assert.deepStrictEqual([s.argo, s.desired, s.ready, s.saved, s.tower], ["media", 0, 0, 3, false]);
assert.strictEqual(A.summarize("deployments", { metadata: { name: "w", namespace: "n", annotations: { "argocd.argoproj.io/tracking-id": "music:apps/Deployment:n/w" } }, spec: { template: { spec: { containers: [] } } } }).argo, "music");

// pods: move checks and detail
const node = (name, labels = {}, extra = {}) => ({ metadata: { name, labels }, spec: {}, status: { conditions: [{ type: "Ready", status: "True" }], allocatable: {} }, ...extra });
const pod = { metadata: { name: "web-1", namespace: "apps", labels: { app: "web" } },
  spec: { nodeName: "a", nodeSelector: { [ "kubernetes.io/hostname" ]: "a", gpu: "yes" }, containers: [{ name: "c", image: "nginx", ports: [{ containerPort: 80 }],
    resources: { requests: { "nvidia.com/gpu": "1" } }, volumeMounts: [{ name: "data", mountPath: "/data" }] }],
    volumes: [{ name: "data", persistentVolumeClaim: { claimName: "web-data" } }, { name: "tok", projected: { sources: [{ serviceAccountToken: {} }] } }] },
  status: { phase: "Running", containerStatuses: [{ name: "c", ready: true, restartCount: 2, state: { running: {} } }] } };
const dep = { kind: "deployments", name: "web", obj: { metadata: { name: "web", namespace: "apps" }, spec: { replicas: 1, template: { spec: { nodeSelector: { "kubernetes.io/hostname": "a" }, containers: [] } } }, status: {} } };
const good = node("b", { gpu: "yes" }, { status: { conditions: [{ type: "Ready", status: "True" }], allocatable: { "nvidia.com/gpu": "4" } } });
assert.deepStrictEqual(A.moveBlockers(pod, dep, good), []);
assert.deepStrictEqual(A.moveBlockers(pod, dep, node("b")), ["Needs node label gpu=yes", "Node has no nvidia.com/gpu"]);
assert.ok(A.moveBlockers(pod, dep, node("a", { gpu: "yes" }, { status: good.status })).includes("Runs there now"));
assert.ok(A.moveBlockers(pod, { kind: "daemonsets", name: "x" }, null)[0].includes("DaemonSet"));
assert.ok(A.moveBlockers(pod, null, null)[0].includes("Only pods"));
assert.ok(A.moveBlockers({ ...pod, spec: { ...pod.spec, volumes: [{ name: "h", hostPath: { path: "/srv" } }] } }, dep, null)[0].includes("hostPath"));
const notReady = node("c", { gpu: "yes" }); notReady.status.conditions[0].status = "False"; notReady.spec.unschedulable = true;
assert.ok(A.moveBlockers(pod, dep, notReady).includes("Node not Ready") && A.moveBlockers(pod, dep, notReady).includes("Node cordoned"));
assert.ok(A.isRWO({ spec: { accessModes: ["ReadWriteOnce"] } }) && !A.isRWO({ spec: { accessModes: ["ReadWriteMany"] } }));
const d = A.describePod(pod, { owner: dep, pvcs: { "web-data": { spec: { storageClassName: "longhorn", accessModes: ["ReadWriteOnce"], volumeName: "pvc-1" }, status: { phase: "Bound", capacity: { storage: "5Gi" } } } },
  services: [{ metadata: { name: "web" }, spec: { type: "ClusterIP", selector: { app: "web" }, ports: [{ port: 80, targetPort: 80 }] } }, { metadata: { name: "other" }, spec: { selector: { app: "x" } } }, { metadata: { name: "headless" }, spec: {} }],
  ingresses: [{ metadata: { name: "web" }, spec: { tls: [{ hosts: ["web.home"] }], rules: [{ host: "web.home", http: { paths: [{ path: "/", backend: { service: { name: "web" } } }] } }] } }],
  nodes: [node("a", { gpu: "yes" }), good, node("z")] });
assert.deepStrictEqual(d.volumes.map(v => [v.name, v.type, v.source, v.pvc?.capacity, v.mounts[0]]), [["data", "persistentVolumeClaim", "web-data", "5Gi", "c:/data"]], "token volume hidden");
assert.deepStrictEqual(d.services.map(s => [s.name, s.ingresses[0]?.url]), [["web", "https://web.home/"]]);
assert.deepStrictEqual([d.containers[0].ports[0].port, d.containers[0].restarts, d.owner.pinned, d.moveBlockers.length], [80, 2, "a", 0]);
assert.deepStrictEqual(d.nodes.map(n => [n.name, n.current, n.blockers.length]), [["a", true, 2], ["b", false, 0], ["z", false, 2]]);

// storage: PVC -> PV -> Longhorn / SMB, pods using it, disks
const sv = A.storageView({
  pvcs: [{ metadata: { namespace: "media", name: "cfg" }, spec: { volumeName: "pv-1", storageClassName: "longhorn", accessModes: ["ReadWriteOnce"] }, status: { phase: "Bound", capacity: { storage: "5Gi" } } },
         { metadata: { namespace: "media", name: "music" }, spec: { volumeName: "pv-2", accessModes: ["ReadWriteMany"] }, status: { phase: "Bound" } },
         { metadata: { namespace: "x", name: "pending" }, spec: { resources: { requests: { storage: "1Gi" } } }, status: { phase: "Pending" } }],
  pvs: [{ metadata: { name: "pv-1" }, spec: { csi: { driver: "driver.longhorn.io" }, persistentVolumeReclaimPolicy: "Delete" } },
        { metadata: { name: "pv-2" }, spec: { csi: { driver: "smb.csi.k8s.io", volumeAttributes: { source: "//nas/Musique", subDir: "lib" } } } }],
  pods: [{ metadata: { namespace: "media", name: "lidarr-1" }, spec: { nodeName: "n1", volumes: [{ persistentVolumeClaim: { claimName: "cfg" } }, { persistentVolumeClaim: { claimName: "music" } }] }, status: { phase: "Running" } },
         { metadata: { namespace: "media", name: "old" }, spec: { nodeName: "n2", volumes: [{ persistentVolumeClaim: { claimName: "cfg" } }] }, status: { phase: "Succeeded" } }],
  volumes: [{ metadata: { name: "pv-1" }, spec: { numberOfReplicas: 3, size: "5368709120" }, status: { state: "attached", robustness: "degraded", currentNodeID: "n1", actualSize: 123 } }],
  replicas: [{ spec: { volumeName: "pv-1", nodeID: "n1" }, status: { currentState: "running" } }, { spec: { volumeName: "pv-1", nodeID: "n2", failedAt: "2026-12-05T00:00:00Z" }, status: { currentState: "stopped" } }],
  lhNodes: [{ metadata: { name: "n1" }, spec: { disks: { d1: { path: "/var/lib/longhorn/", storageReserved: 10 } } }, status: { diskStatus: { d1: { storageMaximum: 100, storageAvailable: 60, storageScheduled: 30, scheduledReplica: { a: 1, b: 1 }, conditions: [{ type: "Schedulable", status: "True" }] } } } }] });
const [cfg, music, pend] = sv.pvcs;
assert.deepStrictEqual([cfg.type, cfg.longhorn.robustness, cfg.longhorn.attachedTo, cfg.longhorn.replicas.map(r => `${r.node}:${r.failed}`).join(","), cfg.pods.length], ["longhorn", "degraded", "n1", "n1:false,n2:true", 1], "finished pods don't count");
assert.deepStrictEqual([music.type, music.share, music.longhorn, music.pods[0].pod], ["smb", "//nas/Musique/lib", null, "lidarr-1"]);
assert.deepStrictEqual([pend.type, pend.capacity, pend.pods], [null, "1Gi", []]);
assert.deepStrictEqual(sv.disks, [{ node: "n1", id: "d1", path: "/var/lib/longhorn/", max: 100, available: 60, scheduled: 30, reserved: 10, schedulable: true, replicas: 2 }]);

// Web Push: decrypt with an independent RFC 8291 implementation (hkdfSync) and verify the VAPID JWT
const crypto = require("crypto"); // eslint-disable-line
const ua = crypto.createECDH("prime256v1"); ua.generateKeys();
const auth = crypto.randomBytes(16), msg = JSON.stringify({ title: "🌡️ hot", body: "x".repeat(500) });
const record = A.encryptPush(msg, ua.getPublicKey().toString("base64url"), auth.toString("base64url"));
const salt = record.subarray(0, 16), rs = record.readUInt32BE(16), idlen = record[20], asPub = record.subarray(21, 21 + idlen), ct = record.subarray(21 + idlen);
assert.deepStrictEqual([rs, idlen], [4096, 65]);
const ikm = Buffer.from(crypto.hkdfSync("sha256", ua.computeSecret(asPub), auth, Buffer.concat([Buffer.from("WebPush: info\0"), ua.getPublicKey(), asPub]), 32));
const cek = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16));
const nonce = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12));
const dec = crypto.createDecipheriv("aes-128-gcm", cek, nonce); dec.setAuthTag(ct.subarray(-16));
const plain = Buffer.concat([dec.update(ct.subarray(0, -16)), dec.final()]);
assert.strictEqual(plain[plain.length - 1], 2, "last-record delimiter");
assert.strictEqual(plain.subarray(0, -1).toString(), msg);
const vapid = A.newVapid(), hdr = A.vapidAuth("https://web.push.apple.com/QAB12", vapid, 1e12);
const [, jwt, k] = hdr.match(/^vapid t=([^,]+), k=(.+)$/), [h64, c64, s64] = jwt.split(".");
assert.strictEqual(k, vapid.publicKey);
const claims = JSON.parse(Buffer.from(c64, "base64url"));
assert.deepStrictEqual([claims.aud, claims.exp, /^https:|^mailto:/.test(claims.sub)], ["https://web.push.apple.com", 1e9 + 43200, true]);
const pubKey = crypto.createPublicKey({ key: { kty: "EC", crv: "P-256", x: Buffer.from(k, "base64url").subarray(1, 33).toString("base64url"), y: Buffer.from(k, "base64url").subarray(33).toString("base64url") }, format: "jwk" });
assert.ok(crypto.verify("sha256", Buffer.from(`${h64}.${c64}`), { key: pubKey, dsaEncoding: "ieee-p1363" }, Buffer.from(s64, "base64url")), "VAPID signature");
const keys = { p256dh: ua.getPublicKey().toString("base64url"), auth: auth.toString("base64url") };
assert.ok(A.validSubscription({ endpoint: "https://web.push.apple.com/QAB", keys }));
for (const e of ["https://evil.example/push", "http://web.push.apple.com/x", "https://web.push.apple.com.evil.io/x", "nope"]) assert.ok(!A.validSubscription({ endpoint: e, keys }), e);
assert.ok(!A.validSubscription({ endpoint: "https://web.push.apple.com/x", keys: { p256dh: "AAAA", auth: keys.auth } }));

// Alertmanager group -> notification
const am = A.alertMessage({ status: "firing", groupKey: "{}:{alertname=\"TowerTemperatureHigh\"}", groupLabels: { alertname: "TowerTemperatureHigh" }, commonLabels: { severity: "warning", category: "temperature" },
  alerts: [1, 2, 3, 4].map(i => ({ status: "firing", labels: { host: `n${i}` }, annotations: { summary: `${80 + i} °C` } })) });
assert.deepStrictEqual([am.category, am.title, am.body.split("\n")], ["temperature", "🌡️ TowerTemperatureHigh", ["n1: 81 °C", "n2: 82 °C", "n3: 83 °C", "+1 more"]]);
const crit = A.alertMessage({ status: "resolved", groupLabels: { alertname: "KubePodCrashLooping" }, commonLabels: { severity: "critical" }, alerts: [{ status: "resolved", labels: { namespace: "media", pod: "lidarr-1" }, annotations: { description: "back" } }] });
assert.deepStrictEqual([crit.category, crit.title, crit.body], ["critical", "✅ Resolved: KubePodCrashLooping", "media/lidarr-1: back"]);
assert.strictEqual(A.alertMessage({ alerts: [] }).category, "warning");
const mv = A.actionMessage("sacha", "move", "Deployment media/lidarr", { from: "a", to: "b" });
assert.deepStrictEqual([mv.category, mv.title, mv.body], ["actions", "🔀 Moved media/lidarr", "Deployment media/lidarr from a to b, by sacha"]);

// APNs: provider token and payload
const p8 = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const pt = A.apnsJwt("TEAM123456", "KEY1234567", p8.privateKey, 1e12).split(".");
assert.deepStrictEqual(JSON.parse(Buffer.from(pt[0], "base64url")), { alg: "ES256", kid: "KEY1234567" });
assert.deepStrictEqual(JSON.parse(Buffer.from(pt[1], "base64url")), { iss: "TEAM123456", iat: 1e9 });
assert.ok(crypto.verify("sha256", Buffer.from(`${pt[0]}.${pt[1]}`), { key: p8.publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(pt[2], "base64url")));
assert.deepStrictEqual(A.apnsPayload(am).aps.alert, { title: am.title, body: am.body });
assert.ok(A.apnsDead(410) && A.apnsDead(400, "BadDeviceToken") && !A.apnsDead(400, "PayloadTooLarge") && !A.apnsDead(500));
// VPN: whitelisted fields only (no private/preshared keys), online = handshake <= 5 min
const vNow = 2e12, vv = A.vpnView([
  { if: "wg0", type: "interface", ifname: "HomeVPN", "listen-port": "51820", "public-key": "PUB0", "private-key": "SECRET", status: "up" },
  { if: "wg0", type: "peer", name: "phone", "public-key": "P1", "preshared-key": "PSK", endpoint: "1.2.3.4:5555", "allowed-ips": "10.0.0.2/32", "latest-handshake": String(vNow / 1000 - 60), "transfer-rx": "100", "transfer-tx": "200", "persistent-keepalive": "off" },
  { if: "wg0", type: "peer", name: "laptop", "public-key": "P2", endpoint: "(none)", "allowed-ips": "(none)", "latest-handshake": "0", "transfer-rx": "0", "transfer-tx": "0" },
], vNow);
assert.ok(!JSON.stringify(vv).includes("SECRET") && !JSON.stringify(vv).includes("PSK"), "no private keys");
assert.deepStrictEqual(vv.interfaces[0], { if: "wg0", name: "HomeVPN", listenPort: 51820, publicKey: "PUB0", up: true, peers: 2 });
assert.deepStrictEqual(vv.peers.map(p => [p.name, p.online, p.endpoint, p.allowedIps.length, p.handshake]), [["phone", true, "1.2.3.4:5555", 1, vNow - 60000], ["laptop", false, null, 0, null]]);

// ---------- Minecraft ----------
assert.deepStrictEqual(A.parsePack("curseforge", "https://www.curseforge.com/minecraft/modpacks/all-the-mods-10/files/6543210"), { slug: "all-the-mods-10", version: "6543210" });
assert.deepStrictEqual(A.parsePack("curseforge", "all-the-mods-10"), { slug: "all-the-mods-10", version: "" });
assert.deepStrictEqual(A.parsePack("curseforge", "https://www.curseforge.com/minecraft/modpacks/atm10", "123"), { slug: "atm10", version: "123" });
assert.deepStrictEqual(A.parsePack("curseforge", "atm10", "0.1.4"), { slug: "atm10", version: "0.1.4" });
assert.ok(A.parsePack("curseforge", "atm10", "v1 2; rm").error, "CF version: file id or filename part");
{ const e = Object.fromEntries(A.buildMinecraft({ name: "ob", source: "curseforge", pack: "project-oneblock", version: "0.1.4", whitelist: "Steve" }, "t").statefulset.spec.template.spec.containers[0].env.map(x => [x.name, x.value]));
  assert.strictEqual(e.CF_FILENAME_MATCHER, "0.1.4"); assert.strictEqual(e.CF_FILE_ID, undefined); }
{ const sv = A.buildMinecraft({ name: "ob", source: "modrinth", pack: "cobblemon-fabric", whitelist: "Steve" }, "t").service.metadata.annotations;
  assert.strictEqual(sv["mc-router.itzg.me/autoScaleDown"], "false", "no sleep before the first boot"); assert.strictEqual(sv["tower.sachaguerin.fr/first-boot"], "true"); }
assert.ok(A.parsePack("curseforge", "ATM 10; rm").error);
assert.deepStrictEqual(A.parsePack("modrinth", "https://modrinth.com/modpack/cobblemon-fabric/version/1.6.1"), { slug: "cobblemon-fabric", version: "1.6.1" });
assert.deepStrictEqual(A.parsePack("modrinth", "fabulously-optimized", "6.*"), { slug: "fabulously-optimized", version: "6.*" });
assert.ok(A.parsePack("ftb", "x").error);
assert.deepStrictEqual(A.parsePlayers("Steve, alex\nsteve  Notch_42"), ["Steve", "alex", "Notch_42"]);
assert.ok(A.parsePlayers("ok_name, b@d").error);
assert.deepStrictEqual(A.parsePlayers(""), []);

let mc = A.buildMinecraft({ name: "atm10", source: "curseforge", pack: "https://www.curseforge.com/minecraft/modpacks/all-the-mods-10/files/42", memory: 12, whitelist: "Steve", ops: "Alex" }, "sacha");
assert.ok(!mc.error, mc.error);
assert.strictEqual(mc.statefulset.metadata.name, mc.statefulset.spec.serviceName, "mc-router auto-scale: StatefulSet name == serviceName");
assert.strictEqual(mc.service.metadata.name, "atm10");
assert.strictEqual(mc.service.spec.ports[0].name, "minecraft", "mc-router picks the port named minecraft");
assert.strictEqual(mc.service.metadata.annotations["mc-router.itzg.me/externalServerName"], "atm10.mc.home.sachaguerin.fr,atm10.mc.sachaguerin.fr");
const env = Object.fromEntries(mc.statefulset.spec.template.spec.containers[0].env.map(e => [e.name, e.value ?? e.valueFrom]));
assert.strictEqual(env.TYPE, "AUTO_CURSEFORGE"); assert.strictEqual(env.CF_SLUG, "all-the-mods-10"); assert.strictEqual(env.CF_FILE_ID, "42");
assert.strictEqual(env.MEMORY, "12G"); assert.strictEqual(env.ENFORCE_WHITELIST, "TRUE"); assert.strictEqual(env.ONLINE_MODE, "TRUE");
assert.deepStrictEqual(env.WHITELIST, { configMapKeyRef: { name: "atm10-players", key: "whitelist" } });
assert.ok(env.RCON_PASSWORD.secretKeyRef, "RCON password from the secret, never inline");
assert.strictEqual(mc.configmap.data.whitelist, "Steve,Alex", "ops are whitelisted too");
assert.strictEqual(mc.statefulset.spec.template.spec.containers[0].image, "itzg/minecraft-server:java21");
assert.strictEqual(mc.statefulset.spec.template.spec.containers[0].resources.limits.memory, `${12 * 1024 + 3072}Mi`);
assert.strictEqual(mc.pvc.metadata.name, "atm10-data");
const mr = A.buildMinecraft({ name: "cobble", source: "modrinth", pack: "cobblemon-fabric", whitelist: "Steve", java: "17" }, "u");
const envr = Object.fromEntries(mr.statefulset.spec.template.spec.containers[0].env.map(e => [e.name, e.value]));
assert.strictEqual(envr.TYPE, "MODRINTH"); assert.strictEqual(envr.MODRINTH_MODPACK, "cobblemon-fabric"); assert.ok(!("MODRINTH_VERSION" in envr) && !("CF_SLUG" in envr));
for (const badMc of [{ name: "x", source: "curseforge", pack: "atm10" }, { name: "Bad Name", source: "curseforge", pack: "atm10", whitelist: "Steve" },
  { name: "mc-router", source: "curseforge", pack: "atm10", whitelist: "Steve" }, { name: "a", source: "curseforge", pack: "atm10", whitelist: "Steve", memory: 64 },
  { name: "a", source: "curseforge", pack: "atm10", whitelist: "Steve", java: "8" }, { name: "a", source: "curseforge", pack: "atm10", whitelist: "Steve", motd: "x\ny" }])
  assert.ok(A.buildMinecraft(badMc, "u").error, JSON.stringify(badMc));

const rp = A.rconParse(Buffer.concat([A.rconPacket(7, 0, "hello"), A.rconPacket(8, 2, ""), A.rconPacket(9, 0, "par")]).subarray(0, 14 + 5 + 14 + 10));
assert.deepStrictEqual(rp.packets.map(p => [p.id, p.type, p.body]), [[7, 0, "hello"], [8, 2, ""]]);
assert.strictEqual(rp.rest.length, 10, "a partial packet waits for more bytes");
assert.deepStrictEqual(A.parseList("There are 2 of a max of 20 players online: Steve, Alex"), { online: 2, max: 20, names: ["Steve", "Alex"] });
assert.deepStrictEqual(A.parseList("There are 0 of a max of 20 players online: "), { online: 0, max: 20, names: [] });
assert.strictEqual(A.parseList("Unknown command"), null);
const sts = (replicas, ready) => ({ metadata: { name: "atm10", annotations: { "tower.sachaguerin.fr/minecraft": '{"slug":"atm10","memory":8}' } }, spec: { replicas }, status: { readyReplicas: ready } });
const svcOff = { metadata: { annotations: { "mc-router.itzg.me/autoScaleUp": "false" } } };
assert.strictEqual(A.mcView(sts(0, 0), {}, null, null).state, "asleep");
assert.strictEqual(A.mcView(sts(0, 0), svcOff, null, null).state, "stopped");
assert.strictEqual(A.mcView(sts(1, 1), {}, null, null).state, "online");
assert.strictEqual(A.mcView(sts(1, 0), {}, { status: { containerStatuses: [{ name: "mc", restartCount: 3, state: { waiting: { reason: "CrashLoopBackOff" } } }] } }, null).state, "failing");
assert.strictEqual(A.mcView(sts(1, 0), {}, null, { data: { whitelist: "Steve,Alex", ops: "" } }).whitelist.length, 2);
// server packs: a minimal zip writer (deflate) to feed inspectServerPack real files
{
  const zlib = require("zlib"), os = require("os"), path = require("path"), fs = require("fs");
  const crc32 = b => { let c, crc = 0xffffffff; for (const x of b) { c = (crc ^ x) & 0xff; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; crc = (crc >>> 8) ^ c; } return (crc ^ 0xffffffff) >>> 0; };
  const mkzip = files => {
    const locals = [], cds = []; let off = 0;
    for (const [name, content] of Object.entries(files)) {
      const raw = Buffer.from(content), data = zlib.deflateRawSync(raw), n = Buffer.from(name), crc = crc32(raw);
      const h = Buffer.alloc(30); h.writeUInt32LE(0x04034b50, 0); h.writeUInt16LE(20, 4); h.writeUInt16LE(8, 8); h.writeUInt32LE(crc, 14); h.writeUInt32LE(data.length, 18); h.writeUInt32LE(raw.length, 22); h.writeUInt16LE(n.length, 26);
      const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(20, 6); c.writeUInt16LE(8, 10); c.writeUInt32LE(crc, 16); c.writeUInt32LE(data.length, 20); c.writeUInt32LE(raw.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(off, 42);
      locals.push(h, n, data); cds.push(c, n); off += 30 + n.length + data.length;
    }
    const cd = Buffer.concat(cds), e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(cds.length / 2, 8); e.writeUInt16LE(cds.length / 2, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(off, 16);
    return Buffer.concat([...locals, cd, e]);
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tower-sp-")), zf = (n, files) => { const f = path.join(dir, n); fs.writeFileSync(f, mkzip(files)); return f; };
  (async () => {
    // NeoForge pack with a top folder, the version only in the start script
    let d = await A.inspectServerPack(zf("neo.zip", { "Pack-0.1.4/mods/a.jar": "x", "Pack-0.1.4/mods/b.jar": "y", "Pack-0.1.4/startserver.sh": "#!/bin/sh\nNEOFORGE_VERSION=21.1.77\njava -jar neoforge-${NEOFORGE_VERSION}-installer.jar" }));
    assert.deepStrictEqual([d.loader, d.mc, d.loaderVersion, d.java, d.mods], ["neoforge", "1.21.1", "21.1.77", "21", 2]);
    // ServerStarter variables.txt (ATM style)
    d = await A.inspectServerPack(zf("atm.zip", { "variables.txt": "MINECRAFT_VERSION=1.20.1\nMODLOADER=Forge\nMODLOADER_VERSION=47.2.0\n", "mods/x.jar": "x" }));
    assert.deepStrictEqual([d.loader, d.mc, d.loaderVersion, d.java], ["forge", "1.20.1", "47.2.0", "17"]);
    // Fabric from library paths
    d = await A.inspectServerPack(zf("fab.zip", { "libraries/net/fabricmc/fabric-loader/0.16.10/fabric-loader-0.16.10.jar": "x", "libraries/net/fabricmc/intermediary/1.21.1/i.jar": "y", "mods/m.jar": "z" }));
    assert.deepStrictEqual([d.loader, d.mc, d.loaderVersion], ["fabric", "1.21.1", "0.16.10"]);
    // a client export: manifest.json, and no mods folder -> refused
    await assert.rejects(A.inspectServerPack(zf("client.zip", { "manifest.json": '{"minecraft":{"version":"1.21.1","modLoaders":[{"id":"neoforge-21.1.77","primary":true}]}}', "overrides/config/a.toml": "" })), /no mods\//);
    fs.writeFileSync(path.join(dir, "bad.zip"), "hello"); await assert.rejects(A.inspectServerPack(path.join(dir, "bad.zip")), /Not a zip/);
    // forge installer jar name
    assert.deepStrictEqual(A.detectServerPack(["forge-1.20.1-47.3.0-installer.jar", "mods/a.jar"], {}).loaderVersion, "47.3.0");
    // spec + container
    const mcs = A.buildMinecraft({ name: "ob", source: "serverpack", pack: "Project-OneBlock-ServerPack-0.1.4.zip", loader: "neoforge", mc: "1.21.1", loaderVersion: "21.1.77", whitelist: "Steve" }, "t");
    assert.ok(!mcs.error, mcs.error);
    const c = mcs.statefulset.spec.template.spec.containers[0], e = Object.fromEntries(c.env.map(x => [x.name, x.value]));
    assert.deepStrictEqual([e.TYPE, e.VERSION, e.NEOFORGE_VERSION, e.GENERIC_PACK], ["NEOFORGE", "1.21.1", "21.1.77", "/packs/ob.zip"]);
    assert.ok(c.volumeMounts.some(v => v.mountPath === "/packs" && v.subPath === "_packs" && v.readOnly));
    assert.strictEqual(mcs.spec.slug, "Project-OneBlock-ServerPack-0.1.4");
    assert.ok(A.buildMinecraft({ name: "ob", source: "serverpack", loader: "bukkit", mc: "1.21.1", whitelist: "Steve" }, "t").error);
    assert.ok(A.buildMinecraft({ name: "upload", source: "serverpack", loader: "fabric", mc: "1.21.1", whitelist: "Steve" }, "t").error);
    assert.deepStrictEqual(["1.21.1", "1.20.4", "1.16.5", "26.1"].map(A.javaFor), ["21", "17", "8", "25"]);
    // world saves
    let w = await A.inspectWorld(zf("w1.zip", { "My World/level.dat": "x", "My World/region/r.0.0.mca": "yy", "My World/DIM-1/level.dat": "z" }));
    assert.deepStrictEqual([w.folder, w.files, w.unpacked], ["My World", 3, 4]);
    w = await A.inspectWorld(zf("w2.zip", { "level.dat": "x", "region/r.0.0.mca": "y" })); assert.strictEqual(w.folder, "(zip root)");
    await assert.rejects(A.inspectWorld(zf("w3.zip", { "mods/a.jar": "x" })), /No level\.dat/);
    const sts = A.buildMinecraft({ name: "ob", source: "modrinth", pack: "cobblemon-fabric", whitelist: "Steve" }, "t").statefulset.spec.template.spec;
    const wi = sts.initContainers.find(c => c.name === "world-import");
    assert.ok(wi && wi.volumeMounts.some(v => v.mountPath === "/imports" && v.subPath === "_worlds" && !v.readOnly));
    // run the import script for real on temp dirs (paths swapped)
    const { execFileSync } = require("child_process"), root = path.join(dir, "srv"), data = path.join(root, "data"), imp = path.join(root, "imports");
    fs.mkdirSync(path.join(data, "world"), { recursive: true }); fs.writeFileSync(path.join(data, "world", "old.txt"), "old"); fs.mkdirSync(imp);
    fs.copyFileSync(path.join(dir, "w1.zip"), path.join(imp, "ob.zip"));
    const script = wi.command[2].replaceAll("/data", data).replaceAll("/imports", imp);
    const out = execFileSync("bash", ["-c", script]).toString();
    assert.match(out, /world import: done/);
    assert.ok(fs.existsSync(path.join(data, "world", "level.dat")) && fs.existsSync(path.join(data, "world", "DIM-1", "level.dat")));
    assert.ok(fs.existsSync(path.join(data, "world.before-import", "old.txt")) && !fs.existsSync(path.join(imp, "ob.zip")) && !fs.existsSync(path.join(data, ".world-import")));
    assert.strictEqual(execFileSync("bash", ["-c", script]).toString(), "", "no zip: nothing to do");
    fs.copyFileSync(path.join(dir, "w3.zip"), path.join(imp, "ob.zip"));
    assert.match(execFileSync("bash", ["-c", script]).toString(), /no level\.dat/); assert.ok(fs.existsSync(path.join(imp, "ob.zip.failed")) && fs.existsSync(path.join(data, "world", "level.dat")));
    // backups: restic jobs + the restore script, run for real with a fake restic
    const lj = A.resticJob("ob", "snapshots", "true", false), rj = A.resticJob("ob", "restore", A.restoreScript("abcd1234"), true);
    assert.strictEqual(lj.metadata.name, "ob-snapshots"); assert.ok(!lj.spec.template.spec.volumes.some(v => v.persistentVolumeClaim));
    assert.ok(lj.spec.template.spec.containers[0].volumeMounts[0].readOnly && lj.spec.template.spec.volumes[0].nfs.server);
    assert.strictEqual(rj.spec.template.spec.volumes[1].persistentVolumeClaim.claimName, "ob-data");
    { const d2 = path.join(dir, "rs"), data = path.join(d2, "data"), bin = path.join(d2, "bin");
      fs.mkdirSync(path.join(data, "world"), { recursive: true }); fs.writeFileSync(path.join(data, "world", "cur.txt"), "now"); fs.mkdirSync(bin);
      // fake restic: "restore <id> --target T --include /data/world" -> T/data/world/old.txt
      fs.writeFileSync(path.join(bin, "restic"), `#!/bin/sh\nwhile [ "$1" != "--target" ]; do shift; done\nmkdir -p "$2${data}/world" && echo old > "$2${data}/world/old.txt"\n`, { mode: 0o755 });
      const sc = A.restoreScript("abcd1234").replaceAll("/data", data);
      const o = execFileSync("sh", ["-c", sc], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } }).toString();
      assert.match(o, /restore: done/);
      assert.ok(fs.existsSync(path.join(data, "world", "old.txt")) && fs.existsSync(path.join(data, "world.before-restore", "cur.txt")) && !fs.existsSync(path.join(data, ".restore")));
    }
    fs.rmSync(dir, { recursive: true, force: true });
    console.log("serverpack tests OK");
  })().catch(e => { console.error(e); process.exit(1); });
}
// security: agents, alerts, manual active response
{
  const ag = [{ id: "003", name: "laptop", group: ["windows"], status: "active" }, { id: "001", name: "talosmaster", group: ["servers"], status: "active" },
    { id: "004", name: "mac", group: ["macos"], status: "disconnected" }, { id: "002", name: "opnsense", group: ["opnsense"], status: "active" }];
  const v = (action, agent, arg) => A.validateSecurityAction({ action, agent, arg }, ag);
  assert.deepStrictEqual(v("isolate", "003"), { command: "tower-isolate", agentId: "003", args: [] });
  assert.ok(v("isolate", "001").error, "servers cannot be isolated");
  assert.ok(v("kill", "001", "4242").error, "servers are detection only");
  assert.ok(v("isolate", "002").error, "opnsense cannot be isolated");
  assert.ok(v("kill", "002", "4242").error, "no kill on opnsense");
  assert.match(v("release", "004").error, /disconnected/);
  assert.strictEqual(v("release", "004").status, 409);
  assert.strictEqual(v("isolate", "999").status, 404);
  assert.deepStrictEqual(v("kill", "003", "4242").args, ["4242"]);
  assert.deepStrictEqual(v("kill", "003", "evil.exe").args, ["evil.exe"]);
  for (const bad of ["1", "4", "a;b", "../x", "..", "-9", "", "x".repeat(65), "99999999999"]) assert.ok(v("kill", "003", bad).error, bad);
  assert.deepStrictEqual(v("unblock", "002", "203.0.113.9").args, ["203.0.113.9"]);
  assert.ok(v("unblock", "003", "203.0.113.999").error);
  for (const bad of ["rm", "constructor", "toString", undefined, ["isolate"]]) assert.ok(v(bad, "003").error, String(bad));
  assert.ok(A.validateSecurityAction(null, ag).error);
  const now = Date.parse("2026-12-21T11:00:00Z"), hit = { "@timestamp": "2026-12-21T10:00:00Z", agent: { name: "laptop" }, rule: { level: 12, id: "5763", description: "brute" }, data: { srcip: "203.0.113.9" } };
  const s = A.securityView(ag, [hit], now);
  assert.deepStrictEqual(s.agents.find(a => a.name === "laptop").counts, { critical: 1, warning: 0 });
  assert.deepStrictEqual(s.alerts[0], { time: "2026-12-21T10:00:00Z", agent: "laptop", level: 12, rule: "5763", description: "brute", srcip: "203.0.113.9" });
  assert.strictEqual(s.agents.at(-1).name, "mac", "offline agents last");
  assert.deepStrictEqual(s.agents.find(a => a.name === "talosmaster").actions, []);
  assert.deepStrictEqual(A.securityView(ag, [hit], now, { laptop: { critical: 7, warning: 3 } }).agents.find(a => a.name === "laptop").counts, { critical: 7, warning: 3 }, "totals beat the 50 listed");
  assert.strictEqual(A.securitySearch().post_filter, undefined);
  assert.deepStrictEqual(A.securitySearch("truenas").post_filter, { term: { "agent.name": "truenas" } });
  assert.strictEqual(A.securitySearch().query.bool.filter[1].range["rule.level"].gte, 7);
  assert.strictEqual(A.securitySearch("truenas").query.bool.filter[1].range["rule.level"].gte, 3);
  assert.strictEqual(A.securityView([{ name: "truenas", group: ["servers"], os: { name: "Amazon Linux" } }]).agents[0].os, null, "container OS is not the machine's");
  assert.match(A.actionMessage("astria", "security-kill", "laptop", { arg: "4242" }).body, /laptop: 4242, by astria/);
}
console.log("api.test OK");
