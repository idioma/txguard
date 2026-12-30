// v2.51.0: complete public discovery metadata and actionable free-to-paid upgrades.
import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { RES } from "../src/index.js";
import { DISCOVERY, fullDiscovery } from "../src/discovery-metadata.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const ENV = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", TXGUARD_KV: { async get() { return null; }, async put() {} } };
const ctx = { waitUntil() {} };
const byPath = (p) => Object.values(RES).find((R) => R.path === new URL(p, ORIGIN).pathname);
async function post(path, body) {
  return worker.fetch(new Request(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "x-own-test": "1" }, body: JSON.stringify(body) }), ENV, ctx);
}
async function offline(fn) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    let q; try { q = JSON.parse(init?.body || "null"); } catch {}
    const reply = (x) => ({ jsonrpc: "2.0", id: x.id ?? 1, result: x.method === "eth_chainId" ? "0x2105" : x.method === "eth_getCode" ? "0x" : "0x0" });
    if (Array.isArray(q)) return Response.json(q.map(reply));
    if (q && q.jsonrpc) return Response.json(reply(q));
    throw new Error("offline test");
  };
  try { return await fn(); } finally { globalThis.fetch = original; }
}

test("public 402 responses carry complete discovery metadata and prepaid options", async () => {
  await offline(async () => {
    for (const R of Object.values(RES)) {
      const r = await post(R.path, R.example);
      assert.equal(r.status, 402, R.path);
      const pr = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString());
      const body = await r.json();
      assert.ok(pr.resource.description.length >= DISCOVERY[R.path].short.length - 30, R.path);
      assert.deepEqual(body.paymentRequired, pr);
      assert.ok(r.headers.get("payment-required").length < 3500, R.path);
      const full = fullDiscovery(R, pr);
      const input = pr.extensions.bazaar.schema.properties.input.properties.body.properties || {};
      const fullInput = full.extensions.bazaar.schema.properties.input.properties.body.properties || {};
      for (const [k, v] of Object.entries(fullInput)) {
        if ((full.extensions.bazaar.schema.properties.input.properties.body.required || []).includes(k)) assert.ok(input[k], R.path + " lists required input " + k);
        if (["/v1/typed-data-report", "/v1/guard-report"].includes(R.path) && v.properties && ["typedData", "tx"].includes(k)) {
          assert.deepEqual(Object.keys(input[k].properties || {}), Object.keys(v.properties), R.path + " nested " + k);
        }
      }
      if (R.noCredits) assert.equal(body.prepaid, undefined);
      else {
        assert.equal(body.prepaid.starterPass, ORIGIN + "/v1/starter-pass");
        assert.equal(body.prepaid.credits, 12);
      }
    }
  });
});

const typed = {
  chain: "base",
  typedData: {
    domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    primaryType: "Permit",
    message: { owner: "0x1111111111111111111111111111111111111111", spender: "0x000000000000000000000000000000000000dead", value: "1000000", nonce: "0", deadline: "1999999999" }
  }
};

test("free HTTP and MCP checks return a validated upgrade request and lower-cost options", async () => {
  await offline(async () => {
    const cases = [
      ["/v1/token-check", "token_check", { chain: "base", tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }],
      ["/v1/address-check", "address_check", { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }],
      ["/v1/typed-data-check", "typed_data_check", typed],
      ["/v1/x402-check", "x402_check", { chain: "base", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", authorization: { from: "0x1111111111111111111111111111111111111111", to: "0x2222222222222222222222222222222222222222", value: "10000", validAfter: "0", validBefore: "1999999999", nonce: "0x" + "11".repeat(32) } }]
    ];
    for (const [path, tool, input] of cases) {
      const http = await post(path, input);
      const hf = await http.json();
      const mcp = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: tool, arguments: input } });
      const mf = (await mcp.json()).result;
      assert.equal(http.status, 200, path + " " + JSON.stringify(hf));
      assert.ok(!mf.isError, tool + " " + JSON.stringify(mf));
      for (const report of [hf, mf.structuredContent]) {
        const u = report.upgrade;
        assert.deepEqual(u.body, input, path);
        const target = byPath(u.endpoint);
        assert.doesNotThrow(() => target.validate(structuredClone(u.body)), path);
        assert.equal(u.amountAtomic, String(target.price || "10000"), path);
        assert.equal(u.starterPass.endpoint, ORIGIN + "/v1/starter-pass");
        assert.equal(u.starterPass.credits, 12);
        if (path === "/v1/token-check" || path === "/v1/address-check") {
          assert.equal(u.lowerCostAlternative.priceUsdc, "0.005");
          const cheap = byPath(u.lowerCostAlternative.endpoint);
          assert.doesNotThrow(() => cheap.validate(structuredClone(u.lowerCostAlternative.body)));
        } else assert.equal(u.lowerCostAlternative, undefined);
      }
    }
  });
});

test("upgrade hints omit oversized copied inputs and payment credentials", async () => {
  await offline(async () => {
    const big = { ...typed, note: "x".repeat(5000) };
    const a = await (await post("/v1/typed-data-check", big)).json();
    assert.equal(a.upgrade.body, undefined);
    assert.equal(a.upgrade.endpoint, ORIGIN + "/v1/typed-data-report");
    const b = await (await post("/v1/typed-data-check", { ...typed, txguard_key: "txg_do_not_echo", x402_payment: "payment_do_not_echo" })).json();
    assert.deepEqual(b.upgrade.body, typed);
    assert.ok(!JSON.stringify(b.upgrade).includes("do_not_echo"));
  });
});
