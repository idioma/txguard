import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { RES } from "../src/index.js";
import { DISCOVERY } from "../src/discovery-metadata.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const ENV = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", FEE_RECEIVER: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", TXGUARD_KV: { async get() { return null; }, async put() {} } };
const ctx = { waitUntil() {} };

function check(value, schema, label) {
  if (!schema || typeof schema !== "object") return;
  if (schema.anyOf) {
    const errs = [];
    for (const s of schema.anyOf) { try { check(value, s, label); return; } catch (e) { errs.push(e.message); } }
    assert.fail(label + " matches none: " + errs.join("; "));
  }
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = value === null ? "null" : Array.isArray(value) ? "array" : typeof value;
    assert.ok(types.includes(actual) || (actual === "number" && Number.isInteger(value) && types.includes("integer")), label + ": " + actual + " not in " + types);
  }
  if (schema.enum) assert.ok(schema.enum.includes(value), label + ": not in enum");
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const k of schema.required || []) assert.ok(k in value, label + ": missing " + k);
    for (const [k, s] of Object.entries(schema.properties || {})) if (k in value) check(value[k], s, label + "." + k);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined) assert.ok(value.length >= schema.minItems, label);
    if (schema.maxItems !== undefined) assert.ok(value.length <= schema.maxItems, label);
    if (schema.items) value.forEach((v, i) => check(v, schema.items, label + "[" + i + "]"));
  }
}

test("all paid endpoints publish consistent compact and full Bazaar discovery metadata", async () => {
  const original = globalThis.fetch;
  const sent = [];
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith("/verify")) {
      sent.push(JSON.parse(init.body));
      return Response.json({ isValid: false, invalidReason: "test_only" });
    }
    throw new Error("offline test: " + u);
  };
  try {
    const resources = Object.values(RES);
    assert.deepEqual(Object.keys(DISCOVERY).sort(), resources.map((R) => R.path).sort());
    for (const R of resources) {
      const r = await worker.fetch(new Request(ORIGIN + R.path, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), ENV, ctx);
      assert.equal(r.status, 402, R.path);
      const hdr = r.headers.get("payment-required");
      const text = await r.text();
      const pr = JSON.parse(Buffer.from(hdr, "base64").toString());
      const body = JSON.parse(text);
      assert.ok(hdr.length < 3500, R.path + " header " + hdr.length);
      assert.ok(Buffer.byteLength(text) < 6000, R.path + " body " + Buffer.byteLength(text));
      assert.deepEqual(body.paymentRequired, pr);
      assert.deepEqual(body.example_body, pr.extensions.bazaar.info.input.body);
      check(pr.extensions.bazaar.info, pr.extensions.bazaar.schema, R.path + " compact");
      const input = pr.extensions.bazaar.info.input.body;
      R.validate(structuredClone(input), ENV);

      // A client echoing stale discovery metadata must not overwrite the server's current listing.
      const signed = { signature: "0x" + "11".repeat(65), authorization: { from: "0x1111111111111111111111111111111111111111" } };
      const payload = { x402Version: 2, resource: { url: ORIGIN + R.path, description: "stale" }, accepted: pr.accepts[0], payload: signed,
        extensions: { bazaar: { info: {} }, other: { keep: true } } };
      const before = sent.length;
      const paid = await worker.fetch(new Request(ORIGIN + R.path, { method: "POST", headers: { "content-type": "application/json", "payment-signature": Buffer.from(JSON.stringify(payload)).toString("base64") }, body: JSON.stringify(input) }), ENV, ctx);
      assert.equal(paid.status, 402, R.path);
      assert.equal(sent.length, before + 1, R.path);
      const forwarded = sent.at(-1).paymentPayload;
      assert.equal(forwarded.resource.url, ORIGIN + R.path);
      assert.equal(forwarded.resource.description, DISCOVERY[R.path].description);
      assert.ok(forwarded.resource.description.length >= 180 && forwarded.resource.description.length <= 500);
      assert.match(forwarded.resource.description, /^[\x20-\x7e]+$/);
      assert.deepEqual(forwarded.payload, signed);
      assert.deepEqual(forwarded.accepted, pr.accepts[0]);
      assert.deepEqual(forwarded.extensions.other, { keep: true });
      const full = forwarded.extensions.bazaar;
      check(full.info, full.schema, R.path + " full");
      assert.deepEqual(full.info.input.body, input);
      assert.ok(Object.keys(full.schema.properties.output.properties.example.properties).length > 0, R.path);
      for (const [k, v] of Object.entries(full.schema.properties.input.properties.body.properties || {})) {
        assert.ok(typeof v.description === "string" && v.description.length > 0, R.path + " input " + k + " needs a description");
      }
    }
  } finally {
    globalThis.fetch = original;
  }
});
