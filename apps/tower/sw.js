// Service worker de Tower Control : affiche les notifications Web Push (alertes, températures, actions)
"use strict";
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("push", e => {
  let m = {};
  try { m = e.data ? e.data.json() : {}; } catch { m = { body: e.data && e.data.text() }; }
  e.waitUntil(Promise.all([
    self.registration.showNotification(m.title || "Tower Control", {
      body: m.body || "", tag: m.tag || undefined, renotify: !!m.tag, icon: "/icon-180.png", badge: "/icon-180.png", data: { url: m.url || "/" },
    }),
    // une page Tower ouverte l'affiche aussi (toast)
    self.clients.matchAll({ type: "window" }).then(cs => cs.forEach(c => c.postMessage({ push: m }))),
  ]));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  const url = new URL(e.notification.data?.url || "/", self.location.origin).href;
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(list => {
    const open = list.find(c => c.url.startsWith(self.location.origin));
    return open ? open.focus().then(c => c.navigate ? c.navigate(url) : c) : self.clients.openWindow(url);
  }));
});
