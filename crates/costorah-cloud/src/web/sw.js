// Costorah service worker: shows a notification when a laptop asks for your OK. Pushes carry nothing; this asks
// the cloud what is waiting, with your own session. The lock screen shows only the name of the laptop.
"use strict";
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("push", (e) => {
  e.waitUntil((async () => {
    let title = "Costorah: an agent needs your OK";
    let body = "Open Costorah to approve or deny.";
    let tag = "costorah-approval", url = "/approve", stay = true;
    try {
      const r = await fetch("/v1/approvals", { credentials: "same-origin" });
      if (r.ok) {
        const p = (await r.json()).pending || [];
        if (p.length === 1) { title = "Costorah: " + p[0].device + " needs your OK"; body = "Open to see what it is, then approve or deny."; }
        else if (p.length > 1) { title = "Costorah: " + p.length + " requests need your OK"; }
        else {
          title = "Costorah"; body = "Nothing is waiting any more.";
          const u = await fetch("/v1/undo", { credentials: "same-origin" });
          const gone = u.ok ? ((await u.json()).files || []).filter((f) => f.news) : [];
          if (gone.length) {
            title = "Costorah: " + (gone.length === 1 ? "a file was" : gone.length + " files were") + " deleted on " + gone[0].device;
            body = "You were not asked about it. Open to put " + (gone.length === 1 ? "it" : "them") + " back.";
            tag = "costorah-undo"; url = "/#/undo"; stay = false;
          } else {
            const m = await fetch("/v1/me", { credentials: "same-origin" });
            const keys = m.ok ? (await m.json()).passkeys || [] : [];
            if (keys.some((k) => k.leaves_at)) {
              title = "Costorah: a passkey is being removed"; body = "Was it you? Open to check, or to keep it.";
              tag = "costorah-passkey"; url = "/#/overview";
            } else if (keys.some((k) => k.waits_until)) {
              title = "Costorah: a passkey was added"; body = "Someone signed in with a code by e-mail and added it. Was it you? Open to check.";
              tag = "costorah-passkey"; url = "/#/overview";
            }
          }
        }
      }
    } catch (_) {}
    await self.registration.showNotification(title, { body, tag, data: { url }, renotify: true, requireInteraction: stay, icon: "/icon-192.png", badge: "/badge-96.png" });
  })());
});
self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const url = (e.notification.data && e.notification.data.url) || "/approve";
    const all = await self.clients.matchAll({ type: "window" });
    for (const c of all) { if ("focus" in c) { c.navigate(url); return c.focus(); } }
    return self.clients.openWindow(url);
  })());
});
