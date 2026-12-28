// v2.45.0: counters, telemetry, de-dup and Credit Pass records move to D1 because the KV daily write quota
// (1,000/day, free plan) was exhausted and froze /stats.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, { flushTelemetryNow } from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

// Minimal in-memory D1 mock supporting the statements used by src/index.js.
function makeD1() {
  const counters = new Map(); const docs = new Map();
  const exec = (sql, args) => {
    if (/^CREATE TABLE/.test(sql)) return { results: [] };
    if (sql.startsWith("INSERT INTO counters")) { counters.set(args[0], (counters.get(args[0]) || 0) + args[1]); return { results: [] }; }
    if (sql.startsWith("SELECT k, v FROM counters")) return { results: [...counters].map(([k, v]) => ({ k, v })) };
    if (sql.startsWith("SELECT v, exp FROM docs")) { const r = docs.get(args[0]); return { first: r ? { ...r } : null }; }
    if (sql.startsWith("INSERT INTO docs")) { docs.set(args[0], { v: args[1], exp: args[2] }); return { results: [] }; }
    throw new Error("unsupported sql " + sql);
  };
  return {
    counters, docs,
    prepare(sql) { const st = { sql, args: [], bind(...a) { st.args = a; return st; }, async run() { return exec(sql, st.args); }, async all() { return exec(sql, st.args); }, async first() { return exec(sql, st.args).first ?? null; } }; return st; },
    async batch(sts) { return sts.map((st) => exec(st.sql, st.args)); },
  };
}
function makeEnv({ d1 = true } = {}) {
  const kv = new Map([["c:free_checks", "657"]]);
  return {
    kv,
    PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
    TXGUARD_KV: { async get(k) { return kv.get(k) ?? null; }, async put() { throw new Error("KV put() limit exceeded for the day. [code: 10048]"); } },
    ...(d1 ? { TXGUARD_DB: makeD1() } : {}),
    ASSETS: { async fetch() { return new Response("asset", { status: 200 }); } },
  };
}
const stats = async (env) => (await worker.fetch(new Request(ORIGIN + "/stats"), env, ctx)).json();

describe("v2.45.0 D1 counters survive KV write-quota exhaustion", () => {
  it("free checks increment even when every KV write fails", async () => {
    const env = makeEnv();
    const r = await worker.fetch(new Request(ORIGIN + "/v1/token-check", { method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.9" }, body: JSON.stringify({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }) }), env, ctx);
    assert.equal(r.status, 200);
    await new Promise((res) => setTimeout(res, 50));
    const s = await stats(env);
    assert.equal(s.freeChecks, 658);
    assert.equal(env.kv.get("c:free_checks"), "657");
  });
  it("402 telemetry is flushed to D1 and merged into /stats", async () => {
    const env = makeEnv();
    const r = await worker.fetch(new Request(ORIGIN + "/v1/preflight", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), env, ctx);
    assert.equal(r.status, 402);
    await flushTelemetryNow(env);
    const s = await stats(env);
    assert.equal(s.conversion.challenges402, 1);
    assert.equal(s.byEndpoint.challenges402["/v1/preflight"], 1);
  });
  it("without D1 the KV fallback still works as before (no crash)", async () => {
    const env = makeEnv({ d1: false });
    const s = await stats(env);
    assert.equal(s.freeChecks, 657);
  });
});
