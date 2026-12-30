// Reads what a laptop encrypted for this browser (crates/aineb-core/src/sealed.rs is the other side). The server only passes
// it on. Everything here is the browser's own cryptography (Web Crypto); the parts are put together as RFC 9180 (HPKE) says:
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, base mode, one message.
"use strict";

const Sealed = (() => {
  const S = () => globalThis.crypto.subtle;
  const EC = { name: "ECDH", namedCurve: "P-256" };
  const utf = (s) => new TextEncoder().encode(s);
  const cat = (...parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  };
  const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const NONE = new Uint8Array(0);

  async function hmac(key, data) {
    // an empty key is the same as zeros, and not every browser takes an empty one
    const k = await S().importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await S().sign("HMAC", k, data));
  }
  const KEM = cat(utf("KEM"), [0, 0x10]);
  const HPKE = cat(utf("HPKE"), [0, 0x10, 0, 1, 0, 2]);
  const extract = (suite, salt, label, ikm) => hmac(salt, cat(utf("HPKE-v1"), suite, utf(label), ikm));
  // (never more than one block of 32 bytes here)
  const expand = async (suite, prk, label, info, n) => (await hmac(prk, cat([0, n], utf("HPKE-v1"), suite, utf(label), info, [1]))).slice(0, n);

  // The phone key out of its wrapping: bytes.
  async function unwrap(pair, pub, wrapped, info) {
    const from = dec(wrapped.enc);
    const peer = await S().importKey("raw", from, EC, false, []);
    const dh = new Uint8Array(await S().deriveBits({ name: "ECDH", public: peer }, pair.privateKey, 256));
    const shared = await expand(KEM, await extract(KEM, NONE, "eae_prk", dh), "shared_secret", cat(from, pub), 32);
    const context = cat([0], await extract(HPKE, NONE, "psk_id_hash", NONE), await extract(HPKE, NONE, "info_hash", utf(info)));
    const secret = await extract(HPKE, shared, "secret", NONE);
    const key = await S().importKey("raw", await expand(HPKE, secret, "key", context, 32), "AES-GCM", false, ["decrypt"]);
    const nonce = await expand(HPKE, secret, "base_nonce", context, 12);
    return new Uint8Array(await S().decrypt({ name: "AES-GCM", iv: nonce }, key, dec(wrapped.ct)));
  }

  // ---------- this browser's key pair: kept in IndexedDB, the private half cannot be read out, also not by this page

  const memory = new Map();   // when the browser keeps nothing (a private window)
  function store(mode, act) {
    return new Promise((ok, no) => {
      const r = indexedDB.open("costorah", 1);
      r.onupgradeneeded = () => r.result.createObjectStore("readers");
      r.onerror = () => no(r.error);
      r.onsuccess = () => {
        const db = r.result, t = db.transaction("readers", mode), q = act(t.objectStore("readers"));
        t.oncomplete = () => { db.close(); ok(q.result); };
        t.onerror = t.onabort = () => { db.close(); no(t.error); };
      };
    });
  }
  async function idOf(pub) {
    return enc(new Uint8Array(await S().digest("SHA-256", utf(enc(pub)))).slice(0, 16));
  }
  async function load(account) {
    let r = null;
    try { r = await store("readonly", (s) => s.get(account)); } catch (_) {}
    return r || memory.get(account) || null;
  }
  async function make(account) {
    const pair = await S().generateKey(EC, false, ["deriveBits"]);
    const pub = new Uint8Array(await S().exportKey("raw", pair.publicKey));
    const me = { pair, pub, id: await idOf(pub) };
    memory.set(account, me);
    try { await store("readwrite", (s) => s.put(me, account)); } catch (_) {}
    return me;
  }
  async function forget(account) {
    memory.delete(account);
    try { await store("readwrite", (s) => s.delete(account)); } catch (_) {}
  }

  // ---------- reading

  // The laptops' phone keys that are for this browser, unwrapped once: "device/number" -> key.
  const phoneKeys = new Map();
  async function learn(reader, wraps) {
    for (const w of wraps || []) {
      const at = reader.id + "/" + w.device_id + "/" + w.no;
      if (phoneKeys.has(at)) continue;
      try {
        const raw = await unwrap(reader.pair, reader.pub, w, "costorah-phone-key-v1\n" + w.device_id + "\n" + w.no);
        phoneKeys.set(at, await S().importKey("raw", raw, "AES-GCM", false, ["decrypt"]));
      } catch (_) { phoneKeys.set(at, null); }
    }
  }
  // The text, or null when this browser has no key for it or it does not belong here.
  async function open(reader, device, sealed, place) {
    const [no, body] = String(sealed).split(".");
    const key = reader && phoneKeys.get(reader.id + "/" + device + "/" + no);
    if (!key || !body) return null;
    try {
      const raw = dec(body);
      const t = await S().decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: utf(["costorah-seal-v1", ...place].join("\n")) }, key, raw.slice(12));
      return new TextDecoder().decode(t);
    } catch (_) { return null; }
  }

  return { load, make, forget, learn, open, unwrap, idOf, enc };
})();
if (typeof module !== "undefined") module.exports = Sealed;
