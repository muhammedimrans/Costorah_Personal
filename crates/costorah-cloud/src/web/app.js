// Costorah web app. No framework and no third-party code. Every value from the server is put on the page as text.
"use strict";

const $ = (id) => document.getElementById(id);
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

function say(text, err) {
  const m = $("msg");
  m.textContent = text || "";
  m.className = err ? "err" : "";
}

async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: "same-origin" };
  if (body !== undefined) {
    opt.headers["content-type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  let v = {};
  try { v = await r.json(); } catch (_) {}
  if (!r.ok) { const e = new Error(v.error || ("HTTP " + r.status)); e.status = r.status; throw e; }
  return v;
}

// WebAuthn JSON (base64url) <-> browser objects
function creationOptions(o) {
  const pk = structuredClone(o.publicKey);
  pk.challenge = b64u.dec(pk.challenge);
  pk.user.id = b64u.dec(pk.user.id);
  (pk.excludeCredentials || []).forEach((c) => (c.id = b64u.dec(c.id)));
  return { publicKey: pk };
}
function requestOptions(o) {
  const pk = structuredClone(o.publicKey);
  pk.challenge = b64u.dec(pk.challenge);
  (pk.allowCredentials || []).forEach((c) => (c.id = b64u.dec(c.id)));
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

let me = null;

function show(id) {
  for (const s of ["welcome", "device", "home"]) $(s).hidden = s !== id;
}

async function refresh() {
  try { me = await api("GET", "/v1/me"); } catch (_) { me = null; }
  $("who").textContent = me ? me.email : "";
  $("logout").hidden = !me;
  const onDevicePage = location.pathname === "/device";
  if (!me) { show("welcome"); return; }
  if (onDevicePage) {
    show("device");
    const code = new URLSearchParams(location.search).get("code");
    if (code) { $("user-code").value = code; lookupDevice(); }
    return;
  }
  show("home");
  $("origin").textContent = location.origin;
  renderDevices(me.devices);
  const pk = $("passkeys");
  pk.replaceChildren();
  for (const p of me.passkeys) {
    const li = document.createElement("li");
    li.textContent = p.name + " (added " + new Date(p.created_at * 1000).toLocaleDateString() + ")";
    pk.append(li);
  }
  const pol = await api("GET", "/v1/policy");
  $("rules").value = JSON.stringify(pol.rules || [], null, 2);
  $("limits").value = JSON.stringify(pol.limits || [], null, 2);
  $("policy-version").textContent = "version " + pol.version;
  const u = await api("GET", "/v1/usage");
  $("usage").textContent = u.devices + " devices (" + u.devices_active_7d + " seen this week), " + u.passkeys + " passkeys.";
}

function renderDevices(list) {
  const ul = $("devices");
  ul.replaceChildren();
  if (!list.length) { const li = document.createElement("li"); li.textContent = "No laptops yet."; ul.append(li); }
  for (const d of list) {
    const li = document.createElement("li");
    const t = document.createElement("span");
    t.className = "grow";
    const seen = d.last_seen ? "seen " + new Date(d.last_seen * 1000).toLocaleString() : "never seen";
    t.textContent = d.name + " · " + d.platform + " · " + seen + (d.paused ? " · paused" : "") + " · key " + d.fingerprint;
    const ren = document.createElement("button"); ren.className = "link"; ren.textContent = "Rename";
    ren.onclick = async () => { const n = prompt("New name", d.name); if (n) { await api("PATCH", "/v1/devices/" + encodeURIComponent(d.id), { name: n }); refresh(); } };
    const pause = document.createElement("button"); pause.className = "link"; pause.textContent = d.paused ? "Resume" : "Pause";
    pause.onclick = async () => { await api("PATCH", "/v1/devices/" + encodeURIComponent(d.id), { paused: !d.paused }); refresh(); };
    const rm = document.createElement("button"); rm.className = "link"; rm.textContent = "Remove";
    rm.onclick = async () => { if (confirm("Remove " + d.name + " from your account? It keeps its local protection.")) { await api("DELETE", "/v1/devices/" + encodeURIComponent(d.id)); refresh(); } };
    li.append(t, ren, pause, rm);
    ul.append(li);
  }
}

async function signIn(ev) {
  ev.preventDefault();
  say("");
  try {
    const email = $("email").value;
    const s = await api("POST", "/v1/login/start", { email });
    const cred = await navigator.credentials.get(requestOptions(s.options));
    await api("POST", "/v1/login/finish", { ceremony: s.ceremony, credential: authJSON(cred) });
    await refresh();
  } catch (e) { say(e.message, true); }
}

async function signUpEmail() {
  say("");
  const email = $("email").value;
  if (!$("email").reportValidity()) return;
  try {
    await api("POST", "/v1/signup/email", { email });
    $("code-email").textContent = email;
    $("signin-form").hidden = true;
    $("code-form").hidden = false;
    $("code").focus();
  } catch (e) { say(e.message, true); }
}

async function signUpCode(ev) {
  ev.preventDefault();
  say("");
  try {
    const s = await api("POST", "/v1/signup/verify", { email: $("email").value, code: $("code").value });
    const cred = await navigator.credentials.create(creationOptions(s.options));
    await api("POST", "/v1/signup/finish", { ceremony: s.ceremony, credential: regJSON(cred), name: deviceName() });
    say("Account created.");
    await refresh();
  } catch (e) { say(e.message, true); }
}

async function lookupDevice(ev) {
  if (ev) ev.preventDefault();
  say("");
  try {
    const d = await api("GET", "/v1/device/pending?code=" + encodeURIComponent($("user-code").value));
    $("dev-name").textContent = d.name;
    $("dev-platform").textContent = d.platform;
    $("dev-fp").textContent = d.fingerprint;
    $("device-info").hidden = false;
  } catch (e) { $("device-info").hidden = true; say(e.message, true); }
}

async function answerDevice(approve) {
  try {
    await api("POST", "/v1/device/approve", { user_code: $("user-code").value, approve });
    $("device-info").hidden = true;
    say(approve ? "Approved. Your terminal will finish in a few seconds." : "Denied.");
  } catch (e) { say(e.message, true); }
}

async function savePolicy() {
  say("");
  let rules, limits;
  try { rules = JSON.parse($("rules").value || "[]"); limits = JSON.parse($("limits").value || "[]"); }
  catch (e) { say("Rules and limits must be JSON lists: " + e.message, true); return; }
  try {
    const r = await api("PUT", "/v1/policy", { rules, limits });
    $("policy-version").textContent = "version " + r.version;
    say("Saved. Your devices pick it up within a minute.");
  } catch (e) { say(e.message, true); }
}

async function addPasskey() {
  try {
    const s = await api("POST", "/v1/passkeys/start", {});
    const cred = await navigator.credentials.create(creationOptions(s.options));
    await api("POST", "/v1/passkeys/finish", { ceremony: s.ceremony, credential: regJSON(cred), name: deviceName() });
    say("Passkey added.");
    refresh();
  } catch (e) { say(e.message, true); }
}

document.addEventListener("DOMContentLoaded", () => {
  $("signin-form").addEventListener("submit", signIn);
  $("signup").addEventListener("click", signUpEmail);
  $("code-form").addEventListener("submit", signUpCode);
  $("device-form").addEventListener("submit", lookupDevice);
  $("dev-approve").addEventListener("click", () => answerDevice(true));
  $("dev-deny").addEventListener("click", () => answerDevice(false));
  $("save-policy").addEventListener("click", savePolicy);
  $("add-passkey").addEventListener("click", addPasskey);
  $("logout").addEventListener("click", async () => { await api("POST", "/v1/logout"); refresh(); });
  if (!window.PublicKeyCredential) say("This browser does not support passkeys.", true);
  refresh();
});
