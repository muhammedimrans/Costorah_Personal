// Costorah service worker: shows a notification when a laptop asks for your OK. Pushes carry nothing; this asks
// the cloud what is waiting, with your own session. The lock screen shows only the device and the tool.
"use strict";
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("push", (e) => {
  e.waitUntil((async () => {
    let title = "Costorah: an agent needs your OK";
    let body = "Open Costorah to approve or deny.";
    try {
      const r = await fetch("/v1/approvals", { credentials: "same-origin" });
      if (r.ok) {
        const p = (await r.json()).pending || [];
        if (p.length === 1) { title = "Costorah: " + p[0].device + " needs your OK"; body = p[0].tool + ". Open to approve or deny."; }
        else if (p.length > 1) { title = "Costorah: " + p.length + " requests need your OK"; }
        else { title = "Costorah"; body = "Nothing is waiting any more."; }
      }
    } catch (_) {}
    await self.registration.showNotification(title, { body, tag: "costorah-approval", renotify: true, requireInteraction: true, icon: "/icon-192.png", badge: "/badge-96.png" });
  })());
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: "window" });
    for (const c of all) { if ("focus" in c) { c.navigate("/approve"); return c.focus(); } }
    return self.clients.openWindow("/approve");
  })());
});
