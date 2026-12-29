import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const ENV = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", TXGUARD_KV: { async get() { return null; }, async put() {} } };
const ctx = { waitUntil() {} };

test("x402 discovery examples contain complete, valid calldata for preflight and guard reports", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => { throw new Error("offline test"); };
  try {
    for (const [path, freePath] of [["/v1/preflight", "/v1/verdict"], ["/v1/guard-report", "/v1/guard"]]) {
      for (const method of ["GET", "POST"]) {
        const r = await worker.fetch(new Request(ORIGIN + path, { method, headers: { "content-type": "application/json" }, ...(method === "POST" ? { body: "{}" } : {}) }), ENV, ctx);
        assert.equal(r.status, 402);
        const hdr = r.headers.get("payment-required");
        const txt = await r.text();
        const body = JSON.parse(txt);
        const pr = JSON.parse(Buffer.from(hdr, "base64").toString());
        const example = pr.extensions.bazaar.info.input.body;
        assert.deepEqual(body.example_body, example);
        assert.deepEqual(body.paymentRequired.extensions.bazaar.info.input.body, example);
        const tx = example.tx || example;
        assert.match(tx.data, /^0x095ea7b3[0-9a-f]{128}$/i, path + " must advertise complete approve calldata");
        assert.equal(tx.data.slice(-64), "f".repeat(64));
        assert.ok(hdr.length < 2500, path + " header " + hdr.length);
        assert.ok(txt.length < 4000, path + " body " + txt.length);
        const free = await worker.fetch(new Request(ORIGIN + freePath, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(example) }), ENV, ctx);
        const freeBody = await free.text();
        assert.notEqual(free.status, 400, freePath + " rejected discovery example: " + freeBody.slice(0, 300));
      }
    }
  } finally {
    globalThis.fetch = original;
  }
});
