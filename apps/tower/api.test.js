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
console.log("api.test OK");
