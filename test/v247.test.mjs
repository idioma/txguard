import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const ENV = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60" };

test("v2.49.0 /v1/starter-pass returns valid 402 at 0.10 USDC (<= x402-fetch v1 default maxValue) on GET and POST", async () => {
  for (const method of ["GET", "POST"]) {
    const req = new Request(ORIGIN + "/v1/starter-pass", {
      method,
      headers: method === "POST" ? { "content-type": "application/json" } : {},
      body: method === "POST" ? JSON.stringify({ label: "ci-agent" }) : undefined,
    });
    const res = await worker.fetch(req, ENV, { waitUntil() {} });
    assert.equal(res.status, 402);
    const hdr = res.headers.get("payment-required");
    assert.ok(hdr && hdr.length < 2500, "PAYMENT-REQUIRED header present and slim");
    const pr2 = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    assert.equal(pr2.x402Version, 2);
    assert.equal(pr2.accepts[0].amount, "100000");
    assert.ok(BigInt(pr2.accepts[0].amount) <= 100000n, "fits legacy x402-fetch v1 0.10 USDC default maxValue");
    assert.equal(pr2.resource.url, ORIGIN + "/v1/starter-pass");
    assert.ok(pr2.extensions?.bazaar?.info?.discoverable === true);
    const body = await res.json();
    assert.equal(body.accepts[0].maxAmountRequired, "100000");
  }
});

test("v2.49.0 /v1/credit-pass 402 documents legacy x402-fetch v1 maxValue override and starter-pass", async () => {
  const res = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), ENV, { waitUntil() {} });
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.match(body.x402FetchV1Hint, /BigInt\(1_000_000\)/);
  assert.match(body.x402FetchV1Hint, /\/v1\/starter-pass/);
});

test("v2.49.0 /.well-known/x402, /v1/pricing, /v1/x402-quickstart and /openapi.json expose /v1/starter-pass", async () => {
  const [wk, pr, qs, oa] = await Promise.all([
    worker.fetch(new Request(ORIGIN + "/.well-known/x402"), ENV, { waitUntil() {} }).then((r) => r.json()),
    worker.fetch(new Request(ORIGIN + "/v1/pricing"), ENV, { waitUntil() {} }).then((r) => r.json()),
    worker.fetch(new Request(ORIGIN + "/v1/x402-quickstart"), ENV, { waitUntil() {} }).then((r) => r.json()),
    worker.fetch(new Request(ORIGIN + "/openapi.json"), ENV, { waitUntil() {} }).then((r) => r.json()),
  ]);
  const urls = wk.resources.filter((x) => typeof x === "string");
  const objs = wk.resources.filter((x) => x && typeof x === "object");
  assert.equal(urls.length, 14);
  assert.equal(objs.length, 14);
  assert.ok(urls.includes(ORIGIN + "/v1/starter-pass"));
  const spObj = objs.find((o) => o.url === ORIGIN + "/v1/starter-pass");
  assert.equal(spObj.accepts[0].amount, "100000");
  assert.equal(pr.creditPass.starterTier.priceUsdc, "0.10");
  assert.equal(pr.creditPass.starterTier.creditsIssued, 12);
  assert.equal(qs.creditPass.starterTier.priceUsdc, "0.10");
  assert.equal(qs.creditPass.starterTier.credits, 12);
  assert.ok(oa.paths["/v1/starter-pass"]?.post);
});

test("v2.49.0 /v1/starter-pass issues 12 credits and tops up existingKey with mocked facilitator", async () => {
  const kvMap = new Map();
  const mockKv = {
    async get(k, type) { const v = kvMap.get(k); if (v === undefined) return null; return type === "json" ? JSON.parse(v) : v; },
    async put(k, v) { kvMap.set(k, v); },
    async delete(k) { kvMap.delete(k); },
  };
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    const u = String(url);
    if (u.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true, payer: "0x1111111111111111111111111111111111111111" }), { status: 200 });
    if (u.endsWith("/settle")) return new Response(JSON.stringify({ success: true, transaction: "0xabc123", network: "eip155:8453", payer: "0x1111111111111111111111111111111111111111" }), { status: 200 });
    return origFetch(url, opts);
  };
  try {
    const env = { ...ENV, TXGUARD_KV: mockKv };
    const fakePay = Buffer.from(JSON.stringify({ x402Version: 2, payload: { authorization: {} } })).toString("base64");
    const r1 = await worker.fetch(new Request(ORIGIN + "/v1/starter-pass", { method: "POST", headers: { "content-type": "application/json", "payment-signature": fakePay }, body: JSON.stringify({ label: "bot1" }) }), env, { waitUntil() {} });
    assert.equal(r1.status, 200);
    const j1 = await r1.json();
    assert.equal(j1.ok, true);
    assert.equal(j1.tier, "starter");
    assert.equal(j1.credits, 12);
    assert.equal(j1.creditsAdded, 12);
    assert.ok(j1.apiKey.startsWith("txg_"));

    const r2 = await worker.fetch(new Request(ORIGIN + "/v1/starter-pass", { method: "POST", headers: { "content-type": "application/json", "payment-signature": fakePay }, body: JSON.stringify({ existingKey: j1.apiKey }) }), env, { waitUntil() {} });
    assert.equal(r2.status, 200);
    const j2 = await r2.json();
    assert.equal(j2.toppedUp, true);
    assert.equal(j2.credits, 24);
    assert.equal(j2.creditsAdded, 12);
  } finally {
    globalThis.fetch = origFetch;
  }
});
