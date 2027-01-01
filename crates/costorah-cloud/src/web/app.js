// Costorah web app. No framework and no third-party code. Every value from the server is put on the page as text.
"use strict";

const $ = (id) => document.getElementById(id);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));
const b64u = {
  dec(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;
  },
  enc(buf) {
    let s = "";
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
};

let toastTimer = null;
function say(text, err) {
  const m = $("msg");
  m.textContent = text || "";
  m.className = "toast" + (err ? " err" : "");
  clearTimeout(toastTimer);
  if (text) toastTimer = setTimeout(() => { m.textContent = ""; }, err ? 9000 : 5000);
}

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (body !== undefined) {
    opt.headers["content-type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  let r = await fetch(path, opt);
  let v = {};
  try { v = await r.json(); } catch (_) {}
  // some changes need a sign-in from the last few minutes: ask for the passkey here, then try once more
  if (r.status === 403 && v.sign_in_again && me) {
    if (me.passkeys.length) await passkeySession(me.email); else await firstPasskey();
    r = await fetch(path, opt);
    v = {};
    try { v = await r.json(); } catch (_) {}
  }
  if (!r.ok) { const e = new Error(v.error || ("HTTP " + r.status)); e.status = r.status; throw e; }
  return v;
}

// A small helper to build elements: el("li", {class: "x"}, "text", child, ...). Text is always set as text.
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : String(k));
  return e;
}

// WebAuthn JSON (base64url) <-> browser objects
// Where to look for a passkey: this device first, then a phone. Without this, Windows asks for a USB key.
const HINTS = ["client-device", "hybrid"];
function withHints(pk) {
  const usb = (pk.allowCredentials || []).some((c) => (c.transports || []).includes("usb"));
  if (!usb) pk.hints = HINTS;
}
const NO_PASSKEY = "No passkey was used. If your passkey is on your phone, choose your phone in the window and scan the code. Or get a sign-in code by e-mail.";
async function getPasskey(options) {
  try { return await navigator.credentials.get(options); }
  catch (e) { throw e && e.name === "NotAllowedError" ? new Error(NO_PASSKEY) : e; }
}
function creationOptions(o) {
  const pk = structuredClone(o.publicKey);
  pk.challenge = b64u.dec(pk.challenge);
  pk.user.id = b64u.dec(pk.user.id);
  (pk.excludeCredentials || []).forEach((c) => (c.id = b64u.dec(c.id)));
  pk.hints = HINTS;
  return { publicKey: pk };
}
function requestOptions(o) {
  const pk = structuredClone(o.publicKey);
  pk.challenge = b64u.dec(pk.challenge);
  (pk.allowCredentials || []).forEach((c) => (c.id = b64u.dec(c.id)));
  withHints(pk);
  return { publicKey: pk };
}
function regJSON(c) {
  return {
    id: c.id, rawId: b64u.enc(c.rawId), type: c.type,
    response: { attestationObject: b64u.enc(c.response.attestationObject), clientDataJSON: b64u.enc(c.response.clientDataJSON),
      transports: c.response.getTransports ? c.response.getTransports() : [] },
    extensions: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
  };
}
function authJSON(c) {
  return {
    id: c.id, rawId: b64u.enc(c.rawId), type: c.type,
    response: { authenticatorData: b64u.enc(c.response.authenticatorData), clientDataJSON: b64u.enc(c.response.clientDataJSON),
      signature: b64u.enc(c.response.signature), userHandle: c.response.userHandle ? b64u.enc(c.response.userHandle) : null },
    extensions: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
  };
}
function deviceName() {
  const ua = navigator.userAgent;
  if (/iPhone|iPad/.test(ua)) return "iPhone or iPad";
  if (/Android/.test(ua)) return "Android phone";
  if (/Mac/.test(ua)) return "Mac";
  if (/Windows/.test(ua)) return "Windows PC";
  return "This device";
}

// ---------- theme: follows the device until the person picks one ----------

function applyTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
function currentTheme() {
  const t = document.documentElement.dataset.theme;
  if (t) return t;
  return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}
function toggleTheme() {
  const next = currentTheme() === "dark" ? "light" : "dark";
  applyTheme(next);
  try { localStorage.setItem("costorah-theme", next); } catch (_) {}
}
try { applyTheme(localStorage.getItem("costorah-theme")); } catch (_) {}

// ---------- page state ----------

let me = null;
let policy = null;          // what the server has: {rules, limits, version}
let billing = null;
let pushOn = false;         // this browser has a push subscription
let formsLoaded = false;    // the rule and limit forms show a policy from the server (edits compare against it)
const ONLINE_SECS = 180;    // laptops check in every minute; three missed check-ins reads as offline

function show(id) {
  for (const s of ["welcome", "device", "home"]) $(s).hidden = s !== id;
}

const VIEWS = ["overview", "approvals", "undo", "laptops", "rules", "account"];
function currentView() {
  if (location.pathname === "/approve" && !location.hash) return "approvals";
  const m = /^#\/([a-z]+)/.exec(location.hash);
  return m && VIEWS.includes(m[1]) ? m[1] : "overview";
}
function showView() {
  const v = currentView();
  if (v !== "rules" && policyDirty()) {
    // keep unsaved edits visible rather than losing them on a tab switch
    say("You have unsaved changes to your rules. Save or undo them first.", true);
    location.hash = "#/rules";
    return;
  }
  for (const s of $$("[data-view]")) s.hidden = s.dataset.view !== v;
  for (const a of $$("[data-nav]")) {
    if (a.dataset.nav === v) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  const tab = document.querySelector('.tabs [aria-current="page"]');
  if (tab && tab.scrollIntoView) tab.scrollIntoView({ block: "nearest", inline: "nearest" });
}

function greeting(email) {
  const h = new Date().getHours();
  const part = h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
  const n = (email || "").split("@")[0].split(/[._+-]/)[0];
  return n ? part + ", " + n.charAt(0).toUpperCase() + n.slice(1) : part;
}

function loginCommand() {
  return "aineb-agent login --server " + location.origin;
}

async function refresh() {
  try { me = await api("GET", "/v1/me"); } catch (_) { me = null; }
  for (const w of $$("[data-who]")) w.textContent = me ? me.email : "";
  const onDevicePage = location.pathname === "/device";
  if (!me) {
    for (const id of ["code-form", "key-step", "mail-form", "recover-form"]) $(id).hidden = true;
    $("signin-form").hidden = false;
    authTitle();
    show("welcome");
    return;
  }
  if (onDevicePage) {
    show("device");
    const code = new URLSearchParams(location.search).get("code");
    if (code) { $("user-code").value = code; lookupDevice(); }
    return;
  }
  show("home");
  showView();
  $("greeting").textContent = greeting(me.email);
  for (const c of $$("[data-login-cmd]")) c.textContent = loginCommand();
  renderDevices(me.devices);
  renderPasskeys(me.passkeys);
  $("no-key").hidden = !!me.passkeys.length;
  $("by-mail").hidden = !me.by_mail || !me.passkeys.length;
  if (me.by_mail) {
    const until = Math.min(...me.passkeys.map((p) => p.waits_until || Infinity));
    $("by-mail-title").textContent = me.new_passkey ? "Your new passkey still waits" : "You signed in with a code by e-mail";
    $("by-mail-text").textContent = me.new_passkey && isFinite(until)
      ? "It counts fully from " + when(until) + ". Until then you can look around and stop your agents. To use it at once, confirm it with a passkey you had before."
      : "You can look around and stop your agents. Reading requests, approving a step, your rules and your laptops need your passkey. Not at hand? Add one on this device: it counts fully after 24 hours, or at once when you confirm it with a passkey you have.";
    $("by-mail-key").textContent = me.new_passkey ? "Use another passkey" : "Use my passkey";
    $("by-mail-add").hidden = !!me.new_passkey;
  }
  renderWaiting(me);
  await checkReader();
  $("mail-login").checked = !!me.email_login;
  $("mail-login").disabled = !me.passkeys.length;
  $("sessions").textContent = me.sessions > 1
    ? "Signed in on this browser and " + (me.sessions - 1) + " other" + (me.sessions > 2 ? "s" : "") + "."
    : "Signed in on this browser only.";
  loadCodesLeft();
  await checkPush();
  renderSetup();
  try {
    policy = await api("GET", "/v1/policy");
    if (!policyDirty()) loadPolicyIntoForms(policy);
    renderRuleSummary();
  } catch (e) { say(e.message, true); }
  loadApprovals();
  try {
    const u = await api("GET", "/v1/usage");
    $("usage").textContent = u.devices + " laptops (" + u.devices_active_7d + " seen this week), " + u.passkeys + " passkeys.";
  } catch (_) {}
  loadBilling();
}

// ---------- laptops ----------

function isOnline(d) {
  return !!d.last_seen && Date.now() / 1000 - d.last_seen < ONLINE_SECS;
}
function seenText(d) {
  if (!d.last_seen) return "never seen";
  if (isOnline(d)) return "online now";
  return "last seen " + new Date(d.last_seen * 1000).toLocaleString();
}

// Up to 0.1.5 a Windows laptop called itself "other", and no other system had a release.
const SYSTEMS = { windows: "Windows", other: "Windows", macos: "Mac", linux: "Linux" };
const systemName = (p) => SYSTEMS[p] || p;

function renderDevices(list) {
  const ul = $("devices");
  ul.replaceChildren();
  if (!list.length) ul.append(el("li", { class: "empty" }, "No laptops yet. Run the command below on your laptop to connect it."));
  for (const d of list) {
    const dot = el("span", { class: "dot" + (isOnline(d) ? " on" : ""), title: seenText(d) });
    const txt = el("div", { class: "txt" },
      el("span", { class: "name", text: d.name }),
      el("span", { class: "sub", text: systemName(d.platform) + " · " + seenText(d) }),
      el("span", { class: "sub mono", text: "key " + d.fingerprint }));
    const ren = el("button", { type: "button", class: "btn btn-quiet", text: "Rename", onclick: async () => {
      const n = prompt("New name", d.name);
      if (n) { try { await api("PATCH", "/v1/devices/" + encodeURIComponent(d.id), { name: n }); } catch (e) { say(e.message, true); } refresh(); }
    } });
    const rm = el("button", { type: "button", class: "btn btn-quiet danger", text: "Remove", onclick: async () => {
      if (confirm("Remove " + d.name + " from your account? It keeps its own protection, but the kill switch, your web rules and phone approvals no longer reach it.")) {
        try { await api("DELETE", "/v1/devices/" + encodeURIComponent(d.id)); } catch (e) { say(e.message, true); }
        refresh();
      }
    } });
    ul.append(el("li", {}, dot, txt, el("div", { class: "acts" }, ren, rm)));
  }

  // overview card and the side menu
  const ov = $("ov-laptops");
  ov.replaceChildren();
  if (!list.length) ov.append(el("li", { class: "empty" }, "No laptops yet. Step 1 above connects one."));
  for (const d of list.slice(0, 4)) {
    ov.append(el("li", {},
      el("span", { class: "dot" + (isOnline(d) ? " on" : "") }),
      el("span", { class: "txt" }, el("span", { class: "name", text: d.name }), el("span", { class: "sub", text: seenText(d) }))));
  }
  if (list.length > 4) ov.append(el("li", { class: "empty" }, "and " + (list.length - 4) + " more"));
  const online = list.filter((d) => isOnline(d)).length;
  $("ov-online").textContent = String(online);
  $("ov-online-sub").textContent = list.length ? "of " + list.length + (list.length === 1 ? " laptop" : " laptops") + " on your account" : "Connect a laptop to start";
  for (const b of $$("[data-online-big]")) b.textContent = list.length ? online + " of " + list.length + " online" : "No laptops yet";
  for (const b of $$("[data-online-bar]")) b.style.width = (list.length ? (100 * online) / list.length : 0) + "%";
}

function renderPasskeys(list) {
  const pk = $("passkeys");
  pk.replaceChildren();
  for (const p of list) {
    let sub = "added " + new Date(p.created_at * 1000).toLocaleDateString();
    if (p.leaves_at) sub += " · being removed, gone " + when(p.leaves_at) + " · approves nothing";
    else if (p.waits_until) sub += " with a code by e-mail · counts fully from " + when(p.waits_until);
    else if (p.added_by_mail) sub += " with a code by e-mail · not confirmed: cannot remove passkeys or delete the account";
    else if (!p.can_approve) sub += " · signs in only, cannot approve";
    // each laptop trusts the passkeys there were when it was connected; a later one waits for the person there
    else if (list.length > 1) sub += " · approves on laptops that trust it (aineb-agent approvers)";
    const txt = el("span", { class: "txt" },
      el("span", { class: "name", text: p.name }),
      el("span", { class: "sub", text: sub }),
      p.fingerprint ? el("span", { class: "sub mono", text: "fingerprint " + p.fingerprint }) : null);
    // the last one cannot be removed: nobody could sign in any more
    const keep = p.leaves_at && me.owner ? el("button", { type: "button", class: "btn btn-plain", text: "Keep", "aria-label": "Keep " + p.name, onclick: () => keepPasskey(p) }) : null;
    const yes = p.added_by_mail && me.owner ? el("button", { type: "button", class: "btn btn-plain", text: "Confirm", "aria-label": "Confirm " + p.name, onclick: () => confirmPasskey(p) }) : null;
    const rm = list.length > 1 ? el("button", { type: "button", class: "btn btn-quiet danger", text: p.leaves_at ? "Remove now" : "Remove", "aria-label": (p.leaves_at ? "Remove now: " : "Remove ") + p.name, onclick: () => removePasskey(p) }) : null;
    pk.append(el("li", {}, txt, rm || yes || keep ? el("div", { class: "acts" }, keep, yes, rm) : null));
  }
}

function when(t) {
  return new Date(t * 1000).toLocaleString([], { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
}

// The owner's own browser tells about a passkey that a code by e-mail added: theirs, or a stranger's in the mailbox?
function renderWaiting(me) {
  const leaving = me.passkeys.filter((p) => p.leaves_at);
  $("leaving-keys").hidden = !leaving.length;
  $("leaving-keys-list").replaceChildren(...leaving.map((p) => el("li", {},
    el("span", { class: "txt" }, el("span", { class: "name", text: p.name }), el("span", { class: "sub", text: "gone " + when(p.leaves_at) })),
    me.owner ? el("div", { class: "acts" }, el("button", { type: "button", class: "btn btn-go", text: "Keep it", "aria-label": "Keep " + p.name, onclick: () => keepPasskey(p) })) : null)));
  const list = me.owner ? me.passkeys.filter((p) => p.added_by_mail) : [];
  $("new-keys").hidden = !list.length;
  $("new-keys-list").replaceChildren(...list.map((p) => el("li", {},
    el("span", { class: "txt" }, el("span", { class: "name", text: p.name }), el("span", { class: "sub", text: p.waits_until ? "opens rules, laptops and approvals from " + when(p.waits_until) : "opens rules, laptops and approvals" })),
    el("div", { class: "acts" },
      el("button", { type: "button", class: "btn btn-go", text: "It is mine", "aria-label": p.name + " is mine", onclick: () => confirmPasskey(p) }),
      el("button", { type: "button", class: "btn btn-quiet danger", text: "Not mine, remove", "aria-label": p.name + " is not mine, remove it", onclick: () => removePasskey(p) })))));
}

async function keepPasskey(p) {
  say("");
  try {
    await api("POST", "/v1/passkeys/" + encodeURIComponent(p.cred_id) + "/keep", {});
    await refresh();
    say(p.name + " stays. If you did not start its removal, look for passkeys you do not know and remove them.");
  } catch (e) { say(e.message, true); }
}

async function confirmPasskey(p) {
  say("");
  if (!confirm("Did you add " + p.name + " yourself? It can then approve steps and change your rules and laptops.")) return;
  try {
    await api("POST", "/v1/passkeys/" + encodeURIComponent(p.cred_id) + "/confirm", {});
    await refresh();
    say("Confirmed. To let it approve on a laptop, confirm it there too: aineb-agent approvers");
  } catch (e) { say(e.message, true); }
}

// ---------- setup checklist ----------

async function checkPush() {
  pushOn = false;
  try {
    if ("serviceWorker" in navigator && "PushManager" in window) {
      const reg = await navigator.serviceWorker.getRegistration("/");
      pushOn = !!(reg && (await reg.pushManager.getSubscription()));
    }
  } catch (_) {}
}

function renderSetup() {
  const steps = [
    ["step-laptop", me.devices.length > 0],
    ["step-phone", pushOn],
    ["step-passkey", me.passkeys.length > 1],
  ];
  let done = 0;
  for (const [id, ok] of steps) { $(id).classList.toggle("done", ok); if (ok) done++; }
  $("setup-count").textContent = done + " of " + steps.length + " done";
  $("setup-bar").style.width = (100 * done) / steps.length + "%";
  $("setup").hidden = done === steps.length;
}

// ---------- plan ----------

// one paid plan in two sizes: "pro" has 3 laptops, "power" 10
const PLAN_NAMES = { free: "Free", pro: "Pro", power: "Pro", unlimited: "Unlimited" };
const PLANS_PAGE = "https://costorah.com/plans";

async function loadBilling() {
  let b;
  try { b = await api("GET", "/v1/billing"); } catch (_) { return; }
  billing = b;
  const phoneNote = $$("[data-phone-plan]");
  $("key-row").hidden = !b.enabled;
  if (!b.enabled) {
    $("plan").textContent = "This server has no billing set up, so every feature is on.";
    $("plan-buttons").hidden = true;
    $("ov-plan").textContent = "All features";
    $("ov-plan-sub").textContent = "No billing on this server";
    $("ov-plan-text").textContent = "Phone approvals and every laptop limit are on.";
    for (const n of phoneNote) n.hidden = true;
    return;
  }
  const name = PLAN_NAMES[b.plan] || b.plan;
  const day = b.until ? new Date(b.until * 1000).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" }) : "";
  const laptops = b.devices.used + (b.devices.limit === null ? " laptops, no limit" : " of " + b.devices.limit + " laptops");
  let t = name + " plan: " + laptops;
  t += b.phone ? ", phone approvals on." : ". Phone approvals are not in this plan.";
  if (b.status === "past_due") t += " Your last payment did not go through; Stripe will try again.";
  if (b.why === "trial") t += " These are your free days. They end on " + day + "; then your account is on Free unless you choose a plan. Nothing is charged by itself.";
  else if (day && b.why === "key") t += " It ends on " + day + ".";
  else if (day && b.why === "paid") t += " Renews or ends " + day + ".";
  if (b.test_mode) t += " (Test mode: no real charges.)";
  $("plan").textContent = t;
  $("plan-buttons").hidden = false;
  const offered = b.offered || [], paid = b.why === "paid" || (b.why === "key" && !b.until);
  $("buy-pro").hidden = paid || !offered.includes("pro");
  $("buy-power").hidden = paid || !offered.includes("power");
  $("see-plans").hidden = paid;
  $("see-plans").href = PLANS_PAGE;
  $("manage-billing").hidden = !b.can_manage;
  $("ov-plan").textContent = name;
  $("ov-plan-sub").textContent = b.test_mode ? "Test mode" : b.status === "past_due" ? "Payment did not go through" : b.why === "trial" ? "Free until " + day : "Your plan";
  $("ov-plan-text").textContent = laptops + ". " + (b.phone ? "Phone approvals are on." : "Phone approvals are not in this plan.");
  for (const n of phoneNote) {
    n.hidden = !!b.phone;
    n.textContent = "Phone approvals are not in your plan. Alerts still tell you when a laptop asks.";
  }
}

async function useKey(ev) {
  ev.preventDefault();
  const key = $("plan-key").value.trim();
  if (!key) return;
  try {
    const r = await api("POST", "/v1/billing/key", { key });
    $("plan-key").value = "";
    say("Done. Your account has " + (PLAN_NAMES[r.plan] || r.plan) + " now.");
    await loadBilling();
  } catch (e) { say(e.message, true); }
}

async function goTo(path, body) {
  try {
    const r = await api("POST", path, body);
    if (typeof r.url === "string" && r.url.startsWith("https://")) location.assign(r.url);
  } catch (e) { say(e.message, true); }
}

// ---------- sign in, sign up, connect a laptop ----------

async function passkeySession(email) {
  const s = await api("POST", "/v1/login/start", { email });
  const cred = await getPasskey(requestOptions(s.options));
  await api("POST", "/v1/login/finish", { ceremony: s.ceremony, credential: authJSON(cred) });
}

async function signIn(ev) {
  ev.preventDefault();
  say("");
  try {
    await passkeySession($("email").value);
    await refresh();
  } catch (e) { say(e.message, true); }
}

// "Send a new code" opens again after a minute, which is what the server allows.
let againTimer = 0;
function waitForNext() {
  const open = Date.now() + 61000;
  clearInterval(againTimer);
  const tick = () => {
    const left = Math.ceil((open - Date.now()) / 1000);
    for (const b of $$("[data-again]")) {
      b.disabled = left > 0;
      b.textContent = left > 0 ? "Send a new code (in " + left + " s)" : "Send a new code";
    }
    if (left <= 0) clearInterval(againTimer);
  };
  againTimer = setInterval(tick, 1000);
  tick();
}

function authTitle(text) {
  $("auth-title").textContent = text || "Sign in";
  $("auth-sub").hidden = !!text;
}

function mailMode(on) {
  $("signin-form").hidden = on;
  $("mail-form").hidden = !on;
}

async function mailSend() {
  say("");
  if (!$("email").reportValidity()) return;
  try {
    await api("POST", "/v1/login/email/start", { email: $("email").value });
    $("mail-email").textContent = $("email").value;
    $("mail-code").value = "";
    waitForNext();
    mailMode(true);
    $("mail-code").focus();
  } catch (e) { say(e.message, true); }
}

async function mailFinish(ev) {
  ev.preventDefault();
  say("");
  try {
    await api("POST", "/v1/login/email/finish", { email: $("email").value, code: $("mail-code").value });
    $("mail-code").value = "";
    mailMode(false);
    await refresh();
  } catch (e) { say(e.message, true); }
}

// Adding a passkey needs a code from the last 10 minutes: sign out here and ask for a new one.
async function newCodeFirst() {
  const email = me.email;
  if (!confirm("Your code is more than 10 minutes old. Sign in again with a new code, then add the passkey?")) return;
  try {
    await api("POST", "/v1/logout", {});
    await refresh();
    $("email").value = email;
    say("Get a new sign-in code by e-mail, then add the passkey.");
  } catch (e) { say(e.message, true); }
}

async function usePasskey() {
  say("");
  try { await passkeySession(me.email); await refresh(); } catch (e) { say(e.message, true); }
}

async function mailLogin(ev) {
  const on = ev.target.checked;
  try {
    await api("POST", "/v1/account/email-login", { on });
    say(on ? "You can sign in with a code by e-mail now." : "Only a passkey signs in now. Browsers signed in by e-mail were signed out, and passkeys added that way that you had not confirmed were removed.");
    await refresh();
  } catch (e) { ev.target.checked = !on; say(e.message, true); }
}

function inviteCode() {
  const v = $("invite").value.trim();
  return v ? v : undefined;
}

async function loadSignupMode() {
  try {
    const m = await api("GET", "/v1/signup/mode");
    $("invite-row").hidden = m.mode !== "invite";
    $("signup").hidden = m.mode === "closed";
  } catch (e) { /* older server: plain sign-up */ }
}

async function signUpEmail() {
  say("");
  const email = $("email").value;
  if (!$("email").reportValidity()) return;
  try {
    await api("POST", "/v1/signup/email", { email, invite: inviteCode() });
    $("code-email").textContent = email;
    $("signin-form").hidden = true;
    authTitle("Create your account");
    $("code-form").hidden = false;
    $("code").value = "";
    waitForNext();
    $("code").focus();
  } catch (e) { say(e.message, true); }
}

async function signUpCode(ev) {
  ev.preventDefault();
  say("");
  try {
    await api("POST", "/v1/signup/verify", { email: $("email").value, code: $("code").value, invite: inviteCode() });
    $("code").value = "";
    $("code-form").hidden = true;
    authTitle("Your account is ready");
    $("key-step").hidden = false;
    $("key-now").focus();
  } catch (e) { say(e.message, true); }
}

// The account's first passkey, right after signing up or later. This browser is then signed in with it.
async function createPasskey(options) {
  try { return await navigator.credentials.create(options); }
  catch (e) {
    throw e && e.name === "NotAllowedError" ? new Error("No passkey was made. Try again and choose this device or your phone. If Windows asks for a USB key, switch on a PIN first: Settings > Accounts > Sign-in options.") : e;
  }
}
let newCodesToShow = null;
function showNewCodes() {
  showCodes(newCodesToShow);
  newCodesToShow = null;
}
async function firstPasskey() {
  const s = await api("POST", "/v1/passkeys/start", {});
  const cred = await createPasskey(creationOptions(s.options));
  const r = await api("POST", "/v1/passkeys/finish", { ceremony: s.ceremony, credential: regJSON(cred), name: deviceName() });
  me = await api("GET", "/v1/me");
  $("no-key").hidden = true;
  // the codes stand on the overview; the page that connects a laptop goes there when it is done
  newCodesToShow = r.recovery_codes;
  if (location.pathname !== "/device") { location.hash = "#/overview"; showNewCodes(); }
}
async function makeFirst(signingUp) {
  say("");
  try {
    await firstPasskey();
    location.hash = "#/overview";
    await refresh();
    say(signingUp ? "Welcome. Your passkey is ready." : "Your passkey is ready.");
  } catch (e) { say(e.message, true); }
}

// ---------- recovery codes, and recovering an account without a passkey ----------

function showCodes(codes) {
  if (!codes || !codes.length) return;
  $("codes-list").textContent = codes.join("\n");
  $("codes-show").hidden = false;
  $("codes-show").scrollIntoView({ block: "start" });
}

async function loadCodesLeft() {
  try {
    const r = await api("GET", "/v1/recovery");
    $("codes-left").textContent = r.left
      ? r.left + " of " + r.total + " codes left."
      : "No recovery codes left. Make new ones now, so you can get back in if you lose your passkeys.";
  } catch (_) { $("codes-left").textContent = ""; }
}

async function newCodes() {
  say("");
  if (!confirm("Make new recovery codes? The old ones stop working.")) return;
  try {
    const r = await api("POST", "/v1/recovery/codes", {});
    location.hash = "#/overview";
    showCodes(r.codes);
    loadCodesLeft();
  } catch (e) { say(e.message, true); }
}

function recoverMode(on) {
  $("signin-form").hidden = on;
  $("code-form").hidden = true;
  $("recover-form").hidden = !on;
  if (on) { $("rec-email").value = $("email").value; $("rec-email").focus(); }
}

async function recoverSend() {
  say("");
  if (!$("rec-email").reportValidity()) return;
  try {
    await api("POST", "/v1/recover/start", { email: $("rec-email").value });
    say("If this address has an account with recovery codes left, a code is on its way.");
    $("rec-code").focus();
  } catch (e) { say(e.message, true); }
}

async function recoverFinish(ev) {
  ev.preventDefault();
  say("");
  try {
    const s = await api("POST", "/v1/recover/verify", { email: $("rec-email").value, code: $("rec-code").value, recovery_code: $("rec-recovery").value });
    const cred = await createPasskey(creationOptions(s.options));
    const r = await api("POST", "/v1/recover/finish", { ceremony: s.ceremony, credential: regJSON(cred), name: deviceName(), keep_passkeys: $("rec-keep").checked });
    recoverMode(false);
    $("rec-code").value = ""; $("rec-recovery").value = ""; $("rec-keep").checked = false;
    location.hash = "#/account";
    await refresh();
    say("You are back in with a new passkey. " + (r.passkeys_removed ? "The old ones no longer work. " : "") + r.codes_left + " recovery codes are left. Confirm the new passkey on each laptop with: aineb-agent approvers");
  } catch (e) { say(e.message, true); }
}

async function lookupDevice(ev) {
  if (ev) ev.preventDefault();
  say("");
  try {
    const d = await api("GET", "/v1/device/pending?code=" + encodeURIComponent($("user-code").value));
    $("dev-name").textContent = d.name;
    $("dev-platform").textContent = systemName(d.platform);
    $("dev-fp").textContent = d.fingerprint;
    $("device-info").hidden = false;
  } catch (e) { $("device-info").hidden = true; say(e.message, true); }
}

async function answerDevice(approve) {
  try {
    await api("POST", "/v1/device/approve", { user_code: $("user-code").value, approve });
    $("device-info").hidden = true;
    if (newCodesToShow) {
      history.replaceState(null, "", "/#/overview");
      await refresh();
      showNewCodes();
    }
    say(approve ? "Approved. Your terminal will finish in a few seconds." : "Denied.");
  } catch (e) { say(e.message, true); }
}

async function removePasskey(p) {
  say("");
  let body = {};
  if (p.leaves_at) {
    const code = prompt("Remove " + p.name + " now, without waiting? Type one of your recovery codes. It is used up.");
    if (!code) return;
    body = { recovery_code: code };
  } else if (!confirm(p.added_by_mail
    ? "Remove " + p.name + " now? It can no longer sign in, and your other browsers are signed out."
    : "Remove " + p.name + "? It approves nothing from now on, and your other browsers are signed out. For 24 hours it can still sign in and stop this, in case somebody else is doing it.\n\nIs the device lost or stolen? Choose OK, then \"Remove now\" with a recovery code.")) return;
  try {
    const r = await api("DELETE", "/v1/passkeys/" + encodeURIComponent(p.cred_id), body);
    await refresh();
    say(r.leaves_at ? "It is gone " + when(r.leaves_at) + ". Until then it approves nothing and can stop its removal." : "Passkey removed. Your other browsers were signed out.");
  } catch (e) { say(e.message, true); }
}

async function endSessions() {
  say("");
  if (!confirm("Sign out every other browser? This one stays signed in.")) return;
  try {
    const r = await api("POST", "/v1/sessions/end", {});
    await refresh();
    say(r.signed_out ? "Signed out: " + r.signed_out + "." : "No other browser was signed in.");
  } catch (e) { say(e.message, true); }
}

async function deleteAccount() {
  say("");
  const typed = prompt("This deletes your account and everything in it: passkeys, laptops, rules, requests and recovery codes. A paid plan ends now. It cannot be undone.\n\nType " + me.email + " to go ahead.");
  if (typed === null) return;
  try {
    await api("DELETE", "/v1/account", { email: typed });
    policy = null;
    formsLoaded = false;
    await refresh();
    say("Your account was deleted. Your laptops keep their own protection.");
  } catch (e) { say(e.message, true); }
}

async function addPasskey() {
  say("");
  // signed in with a code: it counts for 10 minutes, then a new one is needed
  if (me && me.by_mail && !me.new_passkey && !me.code_fresh && me.passkeys.length) return newCodeFirst();
  try {
    const s = await api("POST", "/v1/passkeys/start", {});
    const cred = await createPasskey(creationOptions(s.options));
    const r = await api("POST", "/v1/passkeys/finish", { ceremony: s.ceremony, credential: regJSON(cred), name: deviceName() });
    await refresh();
    const added = me && me.passkeys.find((p) => p.cred_id === r.cred_id);
    if (r.waits_until) {
      say("Passkey added. You can sign in with it now. It counts fully from " + when(r.waits_until) + ", or as soon as you confirm it with a passkey you had before.");
    } else if (added && added.can_approve) {
      say("Passkey added. To let it approve on a laptop, confirm it there: aineb-agent approvers confirm " + added.fingerprint);
    } else {
      say("Passkey added.");
    }
  } catch (e) { say(e.message, true); }
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); say("Copied."); }
  catch (_) { say("Copy did not work here. Select the text and copy it yourself.", true); }
}

// ---------- rules and spending limits ----------
//
// The forms build the same JSON the server always took ({rules, limits}); nothing about the API changes. A rule's
// "match" is a regular expression. "contains" writes the typed text with every special character escaped, so
// "prod-db.example.com" matches only that text; "matches pattern" passes the pattern as typed.

const TOOLS = [
  ["*", "Any tool"],
  ["Bash", "Shell commands"],
  ["Read", "Reading files"],
  ["Write", "Writing files"],
  ["Edit", "Editing files"],
  ["WebFetch", "Fetching web pages"],
  ["WebSearch", "Web searches"],
  ["mcp__*", "Any MCP tool"],
  ["", "Another tool…"],
];
const SUBJECT = { Bash: "the command", Read: "the file path", Write: "the file path", Edit: "the file path", WebFetch: "the web address", WebSearch: "the search" };
const ACTIONS = [["deny", "Block"], ["ask", "Ask me first"], ["allow", "Allow without asking"]];
const LIMIT_TOOLS = [["mcp__stripe__*", "Stripe tools"], ["*", "Any tool"], ["", "Another tool…"]];

const RULE_PRESETS = [
  ["Ask before git push", { tool: "Bash", match: "^git push\\b", action: "ask", reason: "Check pushes before they leave the laptop" }],
  ["Ask before publishing packages", { tool: "Bash", match: "\\b(npm|pnpm|yarn|cargo) publish\\b", action: "ask", reason: "Publishing is public and hard to undo" }],
  ["Ask before terraform apply or kubectl delete", { tool: "Bash", match: "\\b(terraform (apply|destroy)|kubectl delete)\\b", action: "ask", reason: "Changes real infrastructure" }],
  ["Block .env files", { tool: "*", match: "(^|[\\s/\"'])\\.env(\\.[a-z]+)?\\b", action: "deny", reason: "Keep secrets away from agents" }],
  ["Ask before any Stripe action", { tool: "mcp__stripe__*", action: "ask", reason: "Money moves" }],
];
const LIMIT_PRESETS = [
  ["Stripe: 5 per payment, 20 a day", { tool: "mcp__stripe__*", per_call: 5, per_day: 20, currency: "USD", minor_units: true }],
  ["Any tool: 10 per payment, 50 a day", { tool: "*", per_call: 10, per_day: 50, currency: "USD" }],
];

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// The plain text a pattern stands for, if it is only escaped text; null if it uses pattern features.
function plainText(p) {
  let out = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "\\") { const n = p[i + 1]; if (n === undefined || !/[.*+?^${}()|[\]\\]/.test(n)) return null; out += n; i++; }
    else if (/[.*+?^${}()|[\]]/.test(c)) return null;
    else out += c;
  }
  return out;
}

function options(select, list, value) {
  for (const [v, label] of list) select.append(el("option", { value: v, text: label }));
  select.value = value;
}

function ruleRow(r) {
  const known = TOOLS.some(([v]) => v && v === r.tool);
  const action = el("select", { "aria-label": "What to do" });
  options(action, ACTIONS, r.action || "deny");
  const tool = el("select", { "aria-label": "Which tool" });
  options(tool, TOOLS, known ? r.tool : (r.tool ? "" : "Bash"));
  const other = el("input", { placeholder: "Exact tool name, or a prefix ending in *", value: known ? "" : (r.tool || ""), spellcheck: "false", autocapitalize: "off" });
  const plain = r.match === undefined || r.match === "" ? "" : plainText(r.match);
  const mode = el("select", { "aria-label": "How to match" });
  options(mode, [["contains", "contains"], ["pattern", "matches pattern"]], plain === null ? "pattern" : "contains");
  const text = el("input", { value: plain === null ? r.match : plain, spellcheck: "false", autocapitalize: "off", autocomplete: "off" });
  const reason = el("input", { placeholder: "Why (shown to the agent and in the log)", value: r.reason || "" });
  const rm = el("button", { type: "button", class: "icon-btn rm", "aria-label": "Remove this rule" });
  rm.innerHTML = '<svg class="ic"><use href="#i-x"/></svg>';
  const otherLabel = el("label", { class: "full" }, "Tool name", other);
  const textLabel = el("label", { class: "wide" }, el("span", {}), text);
  const row = el("div", { class: "rule-row" },
    el("label", {}, "Do this", action),
    el("label", {}, "For", tool),
    el("label", {}, "When", mode),
    textLabel,
    rm,
    otherLabel,
    el("label", { class: "full" }, "Reason (optional)", reason));
  const sync = () => {
    otherLabel.hidden = tool.value !== "";
    const subj = SUBJECT[tool.value] || "what the call acts on";
    textLabel.firstChild.textContent = mode.value === "contains" ? subj + " contains" : subj + " matches";
    text.placeholder = mode.value === "contains" ? "Leave empty for every call" : "A regular expression";
  };
  tool.addEventListener("change", sync);
  mode.addEventListener("change", sync);
  rm.addEventListener("click", () => { row.remove(); policyChanged(); });
  row.addEventListener("input", policyChanged);
  row.addEventListener("change", policyChanged);
  row.read = () => {
    const t = tool.value === "" ? other.value.trim() : tool.value;
    const out = { tool: t, action: action.value };
    const v = text.value;
    if (v.trim() !== "") out.match = mode.value === "contains" ? escapeRe(v) : v;
    if (reason.value.trim()) out.reason = reason.value.trim();
    return out;
  };
  sync();
  return row;
}

function limitRow(l) {
  const known = LIMIT_TOOLS.some(([v]) => v && v === l.tool);
  const tool = el("select", { "aria-label": "Which tool" });
  options(tool, LIMIT_TOOLS, known ? l.tool : (l.tool ? "" : "mcp__stripe__*"));
  const other = el("input", { placeholder: "Exact tool name, or a prefix ending in *", value: known ? "" : (l.tool || ""), spellcheck: "false", autocapitalize: "off" });
  const perCall = el("input", { type: "number", min: "0", step: "any", inputmode: "decimal", value: l.per_call ?? "" });
  const perDay = el("input", { type: "number", min: "0", step: "any", inputmode: "decimal", value: l.per_day ?? "" });
  const cur = el("input", { maxlength: "3", value: l.currency || "USD", autocapitalize: "characters", spellcheck: "false" });
  const cents = el("input", { type: "checkbox" });
  cents.checked = !!l.minor_units;
  const rm = el("button", { type: "button", class: "icon-btn rm", "aria-label": "Remove this limit" });
  rm.innerHTML = '<svg class="ic"><use href="#i-x"/></svg>';
  const otherLabel = el("label", { class: "full" }, "Tool name", other);
  const row = el("div", { class: "limit-row" },
    el("label", {}, "For", tool),
    el("label", {}, "Most per payment", perCall),
    el("label", {}, "Most per day", perDay),
    el("label", { class: "cur" }, "Currency", cur),
    rm,
    otherLabel,
    el("label", { class: "full check" }, cents, "This tool sends amounts in cents (Stripe does)"));
  const sync = () => { otherLabel.hidden = tool.value !== ""; };
  tool.addEventListener("change", sync);
  rm.addEventListener("click", () => { row.remove(); policyChanged(); });
  row.addEventListener("input", policyChanged);
  row.addEventListener("change", policyChanged);
  row.read = () => {
    const out = { tool: tool.value === "" ? other.value.trim() : tool.value, per_call: Number(perCall.value), per_day: Number(perDay.value) };
    if (perCall.value === "") out.per_call = NaN;
    if (perDay.value === "") out.per_day = NaN;
    if (cur.value.trim()) out.currency = cur.value.trim().toUpperCase();
    if (cents.checked) out.minor_units = true;
    return out;
  };
  sync();
  return row;
}

function emptyNote(text) { return el("p", { class: "empty", text }); }

function renderRows() {
  for (const [box, cls, note] of [[$("rule-rows"), "rule-row", "No rules yet. Your laptops still use their built-in protection."], [$("limit-rows"), "limit-row", "No spending limits yet."]]) {
    const has = box.querySelector("." + cls);
    const n = box.querySelector(".empty");
    if (!has && !n) box.append(emptyNote(note));
    if (has && n) n.remove();
  }
}

function loadPolicyIntoForms(p) {
  formsLoaded = true;
  $("rule-rows").replaceChildren(...(p.rules || []).map(ruleRow));
  $("limit-rows").replaceChildren(...(p.limits || []).map(limitRow));
  renderRows();
  $("policy-json").value = JSON.stringify({ rules: p.rules || [], limits: p.limits || [] }, null, 2);
  setPolicyState();
}

// Rules and limits with their fields in one order, so a saved policy and the same policy read back from the forms
// compare equal.
function canon(p) {
  const pick = (o, keys) => { const r = {}; for (const k of keys) if (o[k] !== undefined) r[k] = o[k]; return r; };
  return {
    rules: (p.rules || []).map((r) => pick(r, ["tool", "match", "action", "reason"])),
    limits: (p.limits || []).map((l) => pick(l, ["tool", "per_call", "per_day", "currency", "minor_units"])),
  };
}

function readForms() {
  return canon({
    rules: $$("#rule-rows .rule-row").map((r) => r.read()),
    limits: $$("#limit-rows .limit-row").map((r) => r.read()),
  });
}

function policyDirty() {
  if (!policy || !formsLoaded) return false;
  const now = readForms();
  return JSON.stringify(canon(now)) !== JSON.stringify(canon(policy));
}

function setPolicyState() {
  const dirty = policyDirty();
  $("discard-policy").hidden = !dirty;
  document.querySelector(".savebar").classList.toggle("dirty", dirty);
  $("policy-state").textContent = dirty ? "Unsaved changes" : policy ? "Saved · version " + policy.version : "";
}

function policyChanged() {
  renderRows();
  setPolicyState();
  $("policy-json").value = JSON.stringify(readForms(), null, 2);
}

function checkPolicy(p) {
  for (const [i, r] of p.rules.entries()) {
    if (!r.tool) return "Rule " + (i + 1) + ": type a tool name.";
    if (r.match !== undefined) { try { new RegExp(r.match); } catch (e) { return "Rule " + (i + 1) + ": the pattern does not work (" + e.message + ")."; } }
  }
  for (const [i, l] of p.limits.entries()) {
    if (!l.tool) return "Limit " + (i + 1) + ": type a tool name.";
    if (!Number.isFinite(l.per_call) || l.per_call < 0 || !Number.isFinite(l.per_day) || l.per_day < 0) return "Limit " + (i + 1) + ": give both amounts as numbers of 0 or more.";
    if (l.currency && !/^[A-Z]{3}$/.test(l.currency)) return "Limit " + (i + 1) + ": the currency is a 3-letter code, like USD or INR.";
  }
  return null;
}

async function savePolicy() {
  say("");
  const p = readForms();
  const problem = checkPolicy(p);
  if (problem) { say(problem, true); return; }
  try {
    const r = await api("PUT", "/v1/policy", p);
    policy = { rules: p.rules, limits: p.limits, version: r.version };
    loadPolicyIntoForms(policy);
    renderRuleSummary();
    say("Saved. Your laptops pick it up within a minute.");
  } catch (e) { say(e.message, true); }
}

function useJson() {
  let v;
  try { v = JSON.parse($("policy-json").value || "{}"); } catch (e) { say("That is not valid JSON: " + e.message, true); return; }
  if (Array.isArray(v)) v = { rules: v };
  if (!v || typeof v !== "object" || (v.rules && !Array.isArray(v.rules)) || (v.limits && !Array.isArray(v.limits))) {
    say("Use an object with a rules list and a limits list.", true);
    return;
  }
  $("rule-rows").replaceChildren(...(v.rules || []).map(ruleRow));
  $("limit-rows").replaceChildren(...(v.limits || []).map(limitRow));
  policyChanged();
  say("Put into the forms. Press Save to keep it.");
}

function renderRuleSummary() {
  const rules = (policy && policy.rules) || [];
  const limits = (policy && policy.limits) || [];
  $("ov-rules").textContent = String(rules.length);
  $("ov-rules-word").textContent = rules.length === 1 ? "rule" : "rules";
  const chips = $("ov-rule-chips");
  chips.replaceChildren();
  const count = (a) => rules.filter((r) => r.action === a).length;
  if (count("deny")) chips.append(el("span", { class: "chip chip-red", text: count("deny") + " block" }));
  if (count("ask")) chips.append(el("span", { class: "chip chip-orange", text: count("ask") + " ask first" }));
  if (count("allow")) chips.append(el("span", { class: "chip chip-lime", text: count("allow") + " allow" }));
  chips.append(el("span", { class: "chip", text: limits.length + (limits.length === 1 ? " spending limit" : " spending limits") }));
  $("ov-rules-text").textContent = rules.length || limits.length
    ? "Saved as version " + policy.version + ". Laptops pick up changes within a minute."
    : "None yet, and that is fine: the built-in rules already block things like reading SSH keys or rm -rf ~.";
}

// ---------- reading what the laptops encrypted ----------

// Tool, summary and file names come encrypted for this browser's own key (sealed.js). A passkey signs for that key once; each
// laptop checks the signature and hands its phone key over, encrypted too.
let reader = null;          // this browser's key pair, when it has one
let readerKnown = false;    // a passkey signed for it, and the server still lists it
const texts = new Map();    // what was opened, so that it is not opened again every few seconds

async function checkReader() {
  readerKnown = false;
  try {
    reader = await Sealed.load(me.account);
    if (reader) readerKnown = (await api("POST", "/v1/readers/here", { id: reader.id })).known;
  } catch (_) {}
  renderLock();
}

function signers() {
  return me.passkeys.filter((p) => p.can_approve && !p.waits_until && !p.leaves_at).map((p) => p.cred_id);
}

async function unlock() {
  say("");
  try {
    if (!reader) reader = await Sealed.make(me.account);
    const key = Sealed.enc(reader.pub);
    const assertion = await passkeySign(await sha256(["costorah-reader-v1", me.account, key]), me.rp_id, signers());
    await api("POST", "/v1/readers", { key, name: deviceName(), assertion });
    readerKnown = true;
    say("This browser can read them now. Each laptop shares its key within seconds when it is online.");
  } catch (e) { say(e.message, true); }
  renderLock();
  loadApprovals();
  loadUndo();
}

const readerQuery = () => (reader && readerKnown ? "?reader=" + encodeURIComponent(reader.id) : "");

// Fill in `names` of `x` from its encrypted text. Without a key for it, `x.locked` is set.
async function reveal(x, sealed, place, names) {
  if (!sealed) return;
  const at = place.join("/") + "/" + sealed.slice(0, 40);
  let t = texts.get(at);
  if (t === undefined) {
    t = await Sealed.open(reader, x.device_id, sealed, place);
    if (t !== null) texts.set(at, t);
  }
  if (t === null) { x.locked = true; return; }
  if (typeof names === "string") { x[names] = t; return; }
  try { const v = JSON.parse(t); for (const n of names) x[n] = String(v[n] || ""); } catch (_) { x.locked = true; }
}

let lockedOn = new Set();   // laptops whose texts this browser cannot read
function renderLock() {
  const can = me && signers().length > 0, laptops = me ? me.devices.length : 0;
  const wait = me ? me.devices.filter((d) => lockedOn.has(d.id)) : [];
  const open = me ? me.devices.filter((d) => !d.seals) : [], some = laptops > open.length;
  const show = laptops > 0 && (readerKnown ? wait.length > 0 : can && some || lockedOn.size > 0);
  // say it only where it is true: a laptop with a version before 0.1.6 sends these texts readable
  for (const n of $$("[data-sealed-note]")) {
    n.hidden = !laptops;
    n.textContent = !open.length ? "Your laptops encrypt this for your browsers. Our server can't read it."
      : open.map((d) => d.name).join(", ") + (open.length > 1 ? " run" : " runs") + " an older version, which does not encrypt this yet. Update Costorah there: aineb-agent update";
  }
  for (const s of $$("[data-locked]")) s.hidden = !show;
  if (!show) return;
  const names = wait.map((d) => d.name).join(", ");
  const title = readerKnown ? "Waiting for " + names : "This browser can't read the requests yet";
  const text = readerKnown ? "Older or new texts from " + names + " open as soon as that laptop is online and shares its key with this browser. If it asks you to confirm a passkey first, run aineb-agent approvers there."
    : can ? "Your laptops encrypt what an agent wants and the names of deleted files. Your passkey unlocks them for this browser, once."
    : "Your laptops encrypt what an agent wants and the names of deleted files. You need a passkey that counts to read them here.";
  for (const t of $$("[data-locked-title]")) t.textContent = title;
  for (const t of $$("[data-locked-text]")) t.textContent = text;
  for (const b of $$("[data-unlock]")) b.hidden = readerKnown || !can;
}

// ---------- phone control (Phase 4) ----------

let approvals = null;

async function sha256(parts) {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(parts.join("\n")));
}

// Sign `challenge` with one of the account's passkeys. The passkey must check the person (PIN, face, fingerprint).
async function passkeySign(challenge, rpId, credentials) {
  if (!(credentials || []).length) throw new Error("Make your passkey first, under Account and plan.");
  const pk = { challenge, rpId, userVerification: "required", timeout: 60000,
    allowCredentials: credentials.map((id) => {
      const known = ((me && me.passkeys) || []).find((k) => k.cred_id === id);
      const c = { type: "public-key", id: b64u.dec(id) };
      if (known && known.transports) c.transports = known.transports;
      return c;
    }) };
  withHints(pk);
  const c = await getPasskey({ publicKey: pk });
  return { cred_id: b64u.enc(c.rawId), authenticator_data: b64u.enc(c.response.authenticatorData),
    client_data_json: b64u.enc(c.response.clientDataJSON), signature: b64u.enc(c.response.signature) };
}

function ago(t) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - t));
  if (s < 90) return s + " s ago";
  if (s < 5400) return Math.round(s / 60) + " min ago";
  if (s < 172800) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}

const STATUS = { approved: ["Approved", "chip-lime"], denied: ["Denied", "chip-red"], expired: ["Timed out", ""], cancelled: ["Cancelled", ""] };

const wants = (p) => (p.locked ? " asks for your OK" : " wants to run " + p.tool);

function renderApprovals(v) {
  const ul = $("pending");
  ul.replaceChildren();
  $("no-approver").hidden = v.can_approve;
  if (!v.pending.length) ul.append(el("li", { class: "empty" }, "Nothing is waiting. When a laptop asks, the request appears here within seconds."));
  for (const p of v.pending) {
    const ok = el("button", { type: "button", class: "btn btn-go", text: "Approve with passkey", disabled: !v.can_approve || p.locked, onclick: () => answer(p, "approve") });
    const no = el("button", { type: "button", class: "btn btn-plain", text: "Deny", onclick: () => answer(p, "deny") });
    ul.append(el("li", {},
      el("div", { class: "req-head" }, el("strong", { text: p.device + wants(p) }), el("span", { class: "hint", text: ago(p.created_at) })),
      p.locked ? el("p", { class: "hint", text: "Encrypted. Unlock this browser to read it. You can deny it without reading it." }) : el("code", { text: p.summary }),
      el("div", { class: "row" }, ok, no)));
  }
  const h = $("history");
  h.replaceChildren();
  if (!v.history.length) h.append(el("li", { class: "empty" }, "No requests yet."));
  for (const p of v.history) {
    const [label, cls] = STATUS[p.status] || [p.status, ""];
    h.append(el("li", {},
      el("span", { class: "what", text: p.device + " · " + (p.locked ? "encrypted" : p.tool), title: p.locked ? null : p.summary }),
      el("span", { class: "chip " + cls, text: label }),
      el("span", { class: "when", text: new Date(p.created_at * 1000).toLocaleString() })));
  }

  // kill switch, badges, overview
  const on = !!(v.kill && v.kill.on);
  for (const b of $$("[data-kill-on]")) b.hidden = on;
  for (const b of $$("[data-kill-off]")) b.hidden = !on;
  for (const s of $$("[data-protect-short]")) s.textContent = on ? "Stopped" : "On";
  for (const s of $$("[data-switch]")) s.classList.toggle("off", on);
  for (const s of $$("[data-protect-text]")) s.textContent = on ? "All agents are stopped" : v.pending.length ? v.pending.length + " waiting for you" : "Nothing needs you";
  const n = v.pending.length;
  for (const b of $$("[data-badge]")) { b.hidden = !n; b.textContent = String(n); }
  $("ov-waiting").textContent = String(n);
  $("ov-waiting-word").textContent = n === 1 ? "request" : "requests";
  const day = v.history.filter((p) => Date.now() / 1000 - p.created_at < 86400);
  const chips = $("ov-history-chips");
  chips.replaceChildren();
  const c = (s) => day.filter((p) => p.status === s).length;
  if (!day.length) chips.append(el("span", { class: "chip", text: "No requests in the last day" }));
  if (c("approved")) chips.append(el("span", { class: "chip chip-lime", text: c("approved") + " approved today" }));
  if (c("denied")) chips.append(el("span", { class: "chip chip-red", text: c("denied") + " denied" }));
  if (c("expired")) chips.append(el("span", { class: "chip", text: c("expired") + " timed out" }));
  if (n) {
    const oldest = v.pending[v.pending.length - 1];
    $("ov-waiting-text").textContent = "Oldest: " + oldest.device + wants(oldest) + ", asked " + ago(oldest.created_at) + ".";
  } else {
    $("ov-waiting-text").textContent = on ? "Agents are stopped on all your laptops." : "Nothing is waiting. New requests appear here within seconds.";
  }
}

async function loadApprovals() {
  if (!me || $("home").hidden) return;
  try {
    const v = await api("GET", "/v1/approvals" + readerQuery());
    if (reader) await Sealed.learn(reader, v.keys);
    for (const p of [...v.pending, ...v.history]) await reveal(p, p.sealed, ["approval", p.device_id, p.id, p.action_hash], ["tool", "summary"]);
    approvals = v;
    noteLocked("a", [...v.pending, ...v.history]);
    renderApprovals(v);
  } catch (_) {}
}

const lockedIn = { a: [], u: [] };
function noteLocked(where, list) {
  lockedIn[where] = list.filter((x) => x.locked).map((x) => x.device_id);
  lockedOn = new Set([...lockedIn.a, ...lockedIn.u]);
  renderLock();
}

async function answer(p, decision) {
  say("");
  try {
    let assertion;
    if (decision === "approve") {
      const ch = await sha256(["costorah-approval-v1", p.device_id, p.id, p.action_hash, "approve"]);
      assertion = await passkeySign(ch, approvals.rp_id, approvals.credentials);
    }
    await api("POST", "/v1/approvals/" + encodeURIComponent(p.id), { decision, assertion });
    say(decision === "approve" ? "Approved. The agent goes ahead." : "Denied. The agent was told no.");
  } catch (e) { say(e.message, true); }
  loadApprovals();
}

// ---------- deleted files ----------

let undo = null;                 // what the server lists
const undoPicked = new Set();    // offers with a tick
let undoShown = "";
const undoKey = (f) => f.device_id + "/" + f.offer;
const undoFree = (f) => !f.locked && f.listed && (f.state === "offered" || f.state === "failed");

async function loadUndo() {
  if (!me || $("home").hidden) return;
  let v;
  try {
    v = await api("GET", "/v1/undo" + readerQuery());
    if (reader) await Sealed.learn(reader, v.keys);
    for (const f of v.files) {
      await reveal(f, f.sealed, ["undo", f.device_id, f.offer, ""], ["file", "project", "agent"]);
      if (f.locked) f.file = "Encrypted name";
      await reveal(f, f.sealed_why, ["why", f.device_id, f.offer, ""], "why");
    }
  } catch (_) { return; }
  undo = v;
  noteLocked("u", v.files);
  undo.skew = undo.now - Math.floor(Date.now() / 1000);   // a phone's clock may be off
  renderUndo();
}

// The same as an approval: a card for each laptop, project and agent, with a yes (passkey) and a no.
let undoCardsShown = "";
function undoKept() { try { return new Set(JSON.parse(localStorage.getItem("costorah-undo-kept")) || []); } catch (_) { return new Set(); } }
function undoKeep(files) {
  const k = [...undoKept(), ...files.map(undoKey)].slice(-500);
  try { localStorage.setItem("costorah-undo-kept", JSON.stringify(k)); } catch (_) {}
  renderUndo();
}
function renderUndoCards(files) {
  const kept = undoKept(), groups = new Map();
  for (const f of files) {
    if (f.locked || undo.now - f.ts > 86400 || f.state === "back" || kept.has(undoKey(f)) || !(undoFree(f) || f.state === "asked")) continue;
    const k = JSON.stringify([f.device_id, f.project, f.agent]);
    groups.set(k, (groups.get(k) || []).concat(f));
  }
  $("undo-cards").hidden = !groups.size;
  const print = JSON.stringify([...groups.values()].map((g) => g.map((f) => [f.offer, f.state, f.why]).concat(ago(g[0].ts)))) + undo.can_approve;
  if (print === undoCardsShown) return;
  undoCardsShown = print;
  $("undo-reqs").replaceChildren(...[...groups.values()].map((g) => {
    const free = g.filter(undoFree), n = g.length, failed = g.find((f) => f.state === "failed" && f.why);
    return el("li", {},
      el("div", { class: "req-head" }, el("strong", { text: (g[0].agent || "An agent") + " deleted " + (n === 1 ? "a file" : n + " files") + " on " + g[0].device }), el("span", { class: "hint", text: ago(g[0].ts) })),
      el("code", { text: g.slice(0, 8).map((f) => (f.project ? f.project + ": " : "") + f.file).join("\n") + (n > 8 ? "\nand " + (n - 8) + " more" : "") }),
      failed ? el("p", { class: "hint", text: "Not put back: " + failed.why }) : null,
      free.length ? el("div", { class: "row" },
        el("button", { type: "button", class: "btn btn-go", text: "Put back with passkey", disabled: !undo.can_approve, onclick: (e) => { e.target.disabled = true; undoSign(free); } }),
        el("button", { type: "button", class: "btn btn-plain", text: "Keep deleted", onclick: () => undoKeep(free) }))
        : el("span", { class: "chip chip-orange", text: "Asked the laptop" }));
  }));
}

function undoSeen() { try { return Number(localStorage.getItem("costorah-undo-seen")) || 0; } catch (_) { return 0; } }

function renderUndo() {
  if (!undo) return;
  const files = undo.files, free = files.filter(undoFree), open = currentView() === "undo";
  for (const k of Array.from(undoPicked)) if (!free.some((f) => undoKey(f) === k)) undoPicked.delete(k);
  if (open && files.length) { try { localStorage.setItem("costorah-undo-seen", String(Math.max(undoSeen(), files[0].ts))); } catch (_) {} }
  const fresh = free.filter((f) => f.ts > undoSeen()).length;
  for (const b of $$("[data-undo-badge]")) { b.hidden = !fresh; b.textContent = String(fresh); }
  renderUndoCards(files);
  $("ov-undo").hidden = !free.length;
  $("ov-undo-list").replaceChildren(...free.slice(0, 4).map((f) => el("li", {}, el("span", { class: "undo-name", text: f.file }), el("span", { class: "quiet", text: ago(f.ts) }))));

  $("undo-count").textContent = !free.length ? "Nothing to put back" : free.length === 1 ? "1 file can be put back" : free.length + " files can be put back";
  $("undo-sub").textContent = files.length ? "" : "When an agent deletes files on a laptop, they are listed here within seconds.";
  $("undo-all").hidden = free.length < 2;
  $("undo-all").textContent = undoPicked.size === free.length && free.length ? "Select none" : "Select all";
  // the rows are only drawn again when something changed, so that a tick is not lost under the finger
  const print = JSON.stringify(files.map((f) => [f.offer, f.state, f.why, f.listed, f.locked, ago(f.ts)]));
  if (print !== undoShown) {
    undoShown = print;
    const many = new Set(files.map((f) => f.device_id)).size > 1;
    $("undo-files").replaceChildren(...files.map((f) => {
      const id = "u-" + f.offer.slice(0, 16), can = undoFree(f);
      const box = el("input", { type: "checkbox", id, disabled: !can, onchange: (e) => { if (e.target.checked) undoPicked.add(undoKey(f)); else undoPicked.delete(undoKey(f)); undoButton(); } });
      box.checked = undoPicked.has(undoKey(f));
      const off = f.last_seen && undo.now - f.last_seen > ONLINE_SECS;
      const state = f.state === "asked" ? el("span", { class: "chip chip-orange", text: off ? "Waiting for the laptop to come online" : "Asked the laptop" })
        : f.state === "back" ? el("span", { class: "chip chip-lime", text: "File is back" })
        : f.state === "failed" ? el("span", { class: "chip chip-red", text: "Not put back" }) : null;
      return el("li", {}, el("label", { for: id, class: can ? "" : "off" }, can ? box : null,
        el("span", { class: "undo-text" }, el("span", { class: "undo-name", text: f.file }),
          el("span", { class: "quiet", text: [f.project, f.agent, many ? f.device : "", ago(f.ts)].filter(Boolean).join(", ") }),
          f.state === "failed" && f.why ? el("span", { class: "quiet", text: f.why }) : null), state));
    }));
  }
  undoButton();
}

function undoButton() {
  const n = undoPicked.size, free = undo ? undo.files.filter(undoFree).length : 0;
  $("undo-bar").hidden = !free;
  $("undo-go").disabled = !n || !undo.can_approve;
  $("undo-go").textContent = undo && !undo.can_approve ? "Add a passkey that can approve first" : !n ? "Select files to put back" : "Put " + n + (n === 1 ? " file" : " files") + " back with passkey";
  $("undo-all").textContent = n && n === free ? "Select none" : "Select all";
}

function undoAll() {
  const free = undo.files.filter(undoFree), all = undoPicked.size === free.length;
  undoPicked.clear();
  if (!all) for (const f of free) undoPicked.add(undoKey(f));
  for (const f of free) { const b = $("u-" + f.offer.slice(0, 16)); if (b) b.checked = undoPicked.has(undoKey(f)); }
  undoButton();
}

function undoGo() {
  $("undo-go").disabled = true;
  return undoSign(undo.files.filter((f) => undoPicked.has(undoKey(f))));
}

async function undoSign(files) {
  say("");
  const by = new Map();
  for (const f of files) by.set(f.device_id, (by.get(f.device_id) || []).concat(f.offer));
  try {
    // one passkey check for each laptop: the signature names that laptop and exactly these files
    for (const [device, offers] of by) {
      offers.sort();
      const at = Math.floor(Date.now() / 1000) + undo.skew;
      const ch = await sha256(["costorah-undo-v1", device, String(at), offers.join(",")]);
      const assertion = await passkeySign(ch, undo.rp_id, undo.credentials);
      await api("POST", "/v1/undo", { device_id: device, offers, asked_at: at, assertion });
      for (const o of offers) undoPicked.delete(device + "/" + o);
    }
    say("Asked the laptop to put the files back.");
  } catch (e) { say(e.message, true); }
  undoShown = undoCardsShown = "";
  loadUndo();
}

async function killOn() {
  if (!confirm("Stop every AI agent on all your laptops now? Turning them back on needs your passkey.")) return;
  try { await api("POST", "/v1/kill", { on: true }); say("Stopping agents on all your laptops."); } catch (e) { say(e.message, true); }
  loadApprovals();
}

async function killOff() {
  try {
    const k = await api("GET", "/v1/kill");
    const ch = await sha256(["costorah-kill-off-v1", k.account, String(k.next_seq)]);
    const assertion = await passkeySign(ch, k.rp_id, k.credentials);
    await api("POST", "/v1/kill", { on: false, assertion });
    say("Agents may run again on all your laptops.");
  } catch (e) { say(e.message, true); }
  loadApprovals();
}

async function enablePush() {
  say("");
  if (!("serviceWorker" in navigator) || !("PushManager" in window)) {
    say("This browser can't receive notifications here. On an iPhone, add Costorah to your home screen and open it from there.", true);
    return;
  }
  try {
    const reg = await navigator.serviceWorker.register("/sw.js");
    if ((await Notification.requestPermission()) !== "granted") { say("Notifications are turned off for this site.", true); return; }
    const { key } = await api("GET", "/v1/push/key");
    const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64u.dec(key) });
    await api("POST", "/v1/push/subscribe", { endpoint: sub.endpoint });
    say("Notifications are on for this device.");
    pushOn = true;
    if (me) renderSetup();
  } catch (e) { say(e.message, true); }
}

async function logout() {
  // the next person at this browser finds no key in it
  if (reader && me) {
    try { await api("DELETE", "/v1/readers/" + encodeURIComponent(reader.id)); } catch (_) {}
    await Sealed.forget(me.account);
  }
  reader = null;
  readerKnown = false;
  texts.clear();
  try { await api("POST", "/v1/logout"); } catch (_) {}
  policy = null;
  formsLoaded = false;
  $("rule-rows").replaceChildren();
  $("limit-rows").replaceChildren();
  refresh();
}

document.addEventListener("DOMContentLoaded", () => {
  for (const b of $$("[data-kill-on]")) b.addEventListener("click", killOn);
  for (const b of $$("[data-kill-off]")) b.addEventListener("click", killOff);
  for (const b of $$("[data-push]")) b.addEventListener("click", enablePush);
  for (const b of $$("[data-unlock]")) b.addEventListener("click", unlock);
  for (const b of $$("[data-add-passkey]")) b.addEventListener("click", addPasskey);
  for (const b of $$("[data-logout]")) b.addEventListener("click", logout);
  for (const b of $$("[data-theme-toggle]")) b.addEventListener("click", toggleTheme);
  for (const b of $$("[data-copy-login]")) b.addEventListener("click", () => copyText(loginCommand()));
  for (const b of $$("[data-copy]")) b.addEventListener("click", () => copyText($(b.dataset.copy).textContent));
  $("buy-pro").addEventListener("click", () => goTo("/v1/billing/checkout", { plan: "pro" }));
  $("buy-power").addEventListener("click", () => goTo("/v1/billing/checkout", { plan: "power" }));
  $("key-row").addEventListener("submit", useKey);
  $("manage-billing").addEventListener("click", () => goTo("/v1/billing/portal", {}));
  const rp = $("rule-presets");
  for (const [label, rule] of RULE_PRESETS) rp.append(el("button", { type: "button", class: "chip", text: "+ " + label, onclick: () => { $("rule-rows").append(ruleRow(rule)); policyChanged(); } }));
  const lp = $("limit-presets");
  for (const [label, lim] of LIMIT_PRESETS) lp.append(el("button", { type: "button", class: "chip", text: "+ " + label, onclick: () => { $("limit-rows").append(limitRow(lim)); policyChanged(); } }));
  $("add-rule").addEventListener("click", () => { const r = ruleRow({ tool: "Bash", action: "ask" }); $("rule-rows").append(r); policyChanged(); r.querySelector("input:not([hidden])").focus(); });
  $("add-limit").addEventListener("click", () => { $("limit-rows").append(limitRow({ tool: "mcp__stripe__*", currency: "USD", minor_units: true })); policyChanged(); });
  $("save-policy").addEventListener("click", savePolicy);
  $("discard-policy").addEventListener("click", () => { if (policy) loadPolicyIntoForms(policy); });
  $("use-json").addEventListener("click", useJson);
  window.addEventListener("hashchange", showView);
  window.addEventListener("beforeunload", (e) => { if (policyDirty()) { e.preventDefault(); e.returnValue = ""; } });
  const billingParam = new URLSearchParams(location.search).get("billing");
  if (billingParam === "done") say("Thanks. Your plan changes as soon as Stripe confirms the payment.");
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
  let beat = 0;
  setInterval(() => {
    if (document.visibilityState !== "visible") return;
    loadApprovals();
    if (currentView() === "undo" || currentView() === "approvals" || beat++ % 5 === 0) loadUndo();
  }, 3000);
  document.addEventListener("visibilitychange", () => { loadApprovals(); loadUndo(); });
  window.addEventListener("hashchange", loadUndo);
  $("undo-all").addEventListener("click", undoAll);
  $("undo-go").addEventListener("click", undoGo);
  const inv = new URLSearchParams(location.search).get("invite");
  if (inv) $("invite").value = inv;
  loadSignupMode();
  $("signin-form").addEventListener("submit", signIn);
  $("signup").addEventListener("click", signUpEmail);
  $("code-form").addEventListener("submit", signUpCode);
  $("sessions-end").addEventListener("click", endSessions);
  $("account-delete").addEventListener("click", deleteAccount);
  $("recover-open").addEventListener("click", () => recoverMode(true));
  $("mail-send").addEventListener("click", mailSend);
  $("mail-form").addEventListener("submit", mailFinish);
  $("mail-again").addEventListener("click", mailSend);
  $("code-again").addEventListener("click", signUpEmail);
  $("code-close").addEventListener("click", () => { $("code-form").hidden = true; $("signin-form").hidden = false; authTitle(); });
  $("key-now").addEventListener("click", () => makeFirst(true));
  $("key-later").addEventListener("click", () => { location.hash = "#/overview"; refresh(); });
  $("no-key-make").addEventListener("click", () => makeFirst(false));
  $("mail-close").addEventListener("click", () => mailMode(false));
  $("by-mail-key").addEventListener("click", usePasskey);
  $("by-mail-add").addEventListener("click", addPasskey);
  $("mail-login").addEventListener("change", mailLogin);
  $("recover-close").addEventListener("click", () => recoverMode(false));
  $("rec-send").addEventListener("click", recoverSend);
  $("recover-form").addEventListener("submit", recoverFinish);
  $("codes-done").addEventListener("click", () => { $("codes-show").hidden = true; $("codes-list").textContent = ""; });
  $("codes-new").addEventListener("click", newCodes);
  $("device-form").addEventListener("submit", lookupDevice);
  $("dev-approve").addEventListener("click", () => answerDevice(true));
  $("dev-deny").addEventListener("click", () => answerDevice(false));
  if (!window.PublicKeyCredential) say("This browser does not support passkeys.", true);
  refresh();
});
