// v2.45.0: KV write-quota protection — batched telemetry (one key, flushed at most once/min) and
// Credit Pass refuses BEFORE settlement when KV cannot store the key.
import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker, { flushTelemetryNow } from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const TEST_WALLET = "0x1111111111111111111111111111111111111111";
const origFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = origFetch; });
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

function makeEnv({ failWrites = false } = {}) {
  const kv = new Map();
  const puts = [];
  return {
    kv, puts,
    PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
    TXGUARD_KV: {
      async get(k) { return kv.get(k) ?? null; },
      async put(k, v) { if (failWrites) throw new Error("KV put() limit exceeded for the day."); puts.push(k); kv.set(k, String(v)); },
    },
    ASSETS: { async fetch() { return new Response("asset", { status: 200 }); } },
  };
}
const fakeSig = () => Buffer.from(JSON.stringify({ x402Version: 2, scheme: "exact", network: "eip155:8453", payload: { authorization: { from: TEST_WALLET } } })).toString("base64");

describe("v2.45.0 KV write quota protection", () => {
  it("telemetry aggregates into a single KV key and counts 402 challenges", async () => {
    const env = makeEnv();
    for (let i = 0; i < 3; i++) {
      const r = await worker.fetch(new Request(ORIGIN + "/v1/preflight", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), env, ctx);
      assert.equal(r.status, 402);
    }
    await flushTelemetryNow(env);
    const blob = JSON.parse(env.kv.get("c:telemetry:v2") || "{}");
    assert.equal(blob["402:total"], 3);
    assert.equal(blob["402:/v1/preflight"], 3);
    assert.equal(env.puts.filter((k) => k.startsWith("c:402:") || k.startsWith("c:ua:")).length, 0, "no per-counter KV writes");
    const st = await (await worker.fetch(new Request(ORIGIN + "/stats"), env, ctx)).json();
    assert.equal(st.conversion.challenges402, 3);
    assert.equal(st.byEndpoint.challenges402["/v1/preflight"], 3);
  });

  it("legacy per-key telemetry counters are still added to /stats", async () => {
    const env = makeEnv();
    env.kv.set("c:402:total", "82");
    env.kv.set("c:telemetry:v2", JSON.stringify({ "402:total": 5 }));
    const st = await (await worker.fetch(new Request(ORIGIN + "/stats"), env, ctx)).json();
    assert.equal(st.conversion.challenges402, 87);
  });

  it("credit-pass with a valid payment returns 503 and does NOT settle when KV writes fail", async () => {
    const env = makeEnv({ failWrites: true });
    let settled = 0;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("facilitator.payai.network/verify")) return new Response(JSON.stringify({ isValid: true, payer: TEST_WALLET }), { status: 200 });
      if (u.includes("facilitator.payai.network/settle")) { settled++; return new Response(JSON.stringify({ success: true, transaction: "0x" + "ab".repeat(32) }), { status: 200 }); }
      return new Response("{}", { status: 200 });
    };
    const r = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", { method: "POST", headers: { "content-type": "application/json", "payment-signature": fakeSig() }, body: "{}" }), env, ctx);
    assert.equal(r.status, 503);
    const j = await r.json();
    assert.equal(j.charged, false);
    assert.match(j.error, /NOT settled/);
    assert.equal(settled, 0);
  });

  it("credit-pass still issues a key when KV writes succeed", async () => {
    const env = makeEnv();
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("facilitator.payai.network/verify")) return new Response(JSON.stringify({ isValid: true, payer: TEST_WALLET }), { status: 200 });
      if (u.includes("facilitator.payai.network/settle")) return new Response(JSON.stringify({ success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453", payer: TEST_WALLET }), { status: 200 });
      return new Response("{}", { status: 200 });
    };
    const r = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", { method: "POST", headers: { "content-type": "application/json", "payment-signature": fakeSig() }, body: "{}" }), env, ctx);
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.match(j.apiKey, /^txg_[0-9a-f]{32}$/);
    assert.equal(j.credits, 150);
  });

  it("/health reports 2.52.11", async () => {
    const r = await worker.fetch(new Request(ORIGIN + "/health"), makeEnv(), ctx);
    assert.equal((await r.json()).version, "2.52.11");
  });
});
