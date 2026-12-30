// The page's own program opens what the laptop's program encrypted (crates/aineb-core/tests/data/sealed.json, made by
// crates/aineb-core/src/sealed.rs). Run: node --test crates/costorah-cloud/tests/sealed.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const Sealed = require("../src/web/sealed.js");
const v = require("../../aineb-core/tests/data/sealed.json");

const bytes = (s) => new Uint8Array(Buffer.from(s, "base64url"));
async function browser(pub, priv) {
  const p = bytes(pub), url = (b) => Buffer.from(b).toString("base64url");
  const jwk = { kty: "EC", crv: "P-256", x: url(p.slice(1, 33)), y: url(p.slice(33)), d: priv };
  const privateKey = await crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  return { pair: { privateKey }, pub: p, id: await Sealed.idOf(p) };
}
const wraps = [{ device_id: v.device, no: v.no, enc: v.wrapped.enc, ct: v.wrapped.ct }];

test("the browser reads what the laptop wrote", async () => {
  const me = await browser(v.public, v.private);
  assert.equal(me.id, v.wrapped.reader);
  assert.equal(Buffer.from(await Sealed.unwrap(me.pair, me.pub, v.wrapped, "costorah-phone-key-v1\ndev_1\n5")).toString("base64url"), v.phone_key);
  await Sealed.learn(me, wraps);
  for (const t of v.texts) assert.equal(await Sealed.open(me, v.device, t.sealed, t.place), t.text);
});

test("nothing opens in the wrong place, after a change, or in another browser", async () => {
  const me = await browser(v.public, v.private);
  await Sealed.learn(me, wraps);
  const t = v.texts[0];
  assert.equal(await Sealed.open(me, v.device, t.sealed, ["approval", v.device, "req_2", "ab"]), null);
  assert.equal(await Sealed.open(me, v.device, t.sealed, ["approval", v.device, "req_1", "ac"]), null);
  assert.equal(await Sealed.open(me, "dev_2", t.sealed, t.place), null);
  const c = t.sealed[40] === "A" ? "B" : "A";
  assert.equal(await Sealed.open(me, v.device, t.sealed.slice(0, 40) + c + t.sealed.slice(41), t.place), null);
  for (const bad of ["", "5", "5.", "9." + t.sealed.slice(2), "5.!!"]) assert.equal(await Sealed.open(me, v.device, bad, t.place), null);
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const other = { pair, pub, id: await Sealed.idOf(pub) };
  await Sealed.learn(other, wraps);
  assert.equal(await Sealed.open(other, v.device, t.sealed, t.place), null);
});
