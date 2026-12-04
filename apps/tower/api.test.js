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
console.log("api.test OK");
