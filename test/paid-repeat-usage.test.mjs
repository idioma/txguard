import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { generatePrivateKey } from "viem/accounts";
import worker, { RES, CHAINS } from "../src/index.js";

const ORIGIN = "https://txguard.app";
const PAYER = "0x1111111111111111111111111111111111111111";
const TOKEN = "0x2222222222222222222222222222222222222222";
const original = globalThis.fetch;
afterEach(() => { globalThis.fetch = original; });
const sig = () => Buffer.from(JSON.stringify({ x402Version: 2, scheme: "exact", network: "eip155:8453", payload: { authorization: { from: PAYER } } })).toString("base64");

function setup() {
  const kv = new Map();
  return {
    PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
    TXGUARD_SIGNER_KEY: generatePrivateKey(),
    TXGUARD_KV: {
      async get(k) { return kv.get(k) ?? null; },
      async put(k, v) { kv.set(k, String(v)); },
      async delete(k) { kv.delete(k); }
    }
  };
}
const rpcHosts = new Set(Object.values(CHAINS).flatMap(c => c.rpc || []));
function mock({ down = false, settle = true } = {}) {
  const state = { settle: 0 };
  globalThis.fetch = async (input, init) => {
    const u = typeof input === "string" ? input : input.url || String(input);
    if (u.endsWith("/verify")) return Response.json({ isValid: true, payer: PAYER });
    if (u.endsWith("/settle")) {
      state.settle++;
      return Response.json(settle ? { success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453", payer: PAYER } : { success: false, errorReason: "test failure" });
    }
    if (down) return new Response("unavailable", { status: 503 });
    if (u.includes("api.gopluslabs.io")) {
      return Response.json({ code: 1, result: u.includes("address_security") ? { sanctioned: "0" } : { [TOKEN]: { is_honeypot: "0", buy_tax: "0", sell_tax: "0" } } });
    }
    if (u.includes("dexscreener.com")) return Response.json({ pairs: [{ chainId: "base", baseToken: { address: TOKEN }, liquidity: { usd: 100000 }, volume: { h24: 10000 }, txns: { h24: { buys: 10, sells: 10 } } }] });
    if (rpcHosts.has(u) && init?.body) {
      const b = JSON.parse(init.body);
      const answer = q => ({ jsonrpc: "2.0", id: q.id, result: q.method === "eth_getCode" ? "0x6080" : "0x0" });
      return Response.json(Array.isArray(b) ? b.map(answer) : answer(b));
    }
    return new Response("{}", { status: 503 });
  };
  return state;
}
async function post(env, path, body, headers = {}) {
  const pending = [];
  const r = await worker.fetch(new Request(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) }), env, { waitUntil(p) { pending.push(Promise.resolve(p).catch(() => {})); } });
  const text = await r.text();
  await Promise.all(pending);
  return { status: r.status, data: JSON.parse(text) };
}
function canon(v) {
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (v && typeof v === "object") return "{" + Object.keys(v).sort().map(k => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  return JSON.stringify(v);
}

test("paid TxGuard reports include one repeat-use pointer and preserve signed reports", async () => {
  const env = setup();
  mock();
  const unpaid = await post(env, "/v1/pump-check", { chain: "base", token: TOKEN });
  assert.equal(unpaid.status, 402);
  assert.equal(unpaid.data.repeatUsage, undefined);

  for (const [path, body, batch] of [
    ["/v1/pump-check", { chain: "base", token: TOKEN }, "/v1/batch-token-verdict"],
    ["/v1/address-screen", { chain: "base", address: TOKEN }, "/v1/batch-guard-report"]
  ]) {
    const r = await post(env, path, body, { "payment-signature": sig() });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    const h = r.data.repeatUsage;
    assert.equal(h.starterPass.url, ORIGIN + "/v1/starter-pass");
    assert.equal(h.starterPass.credits, 12);
    assert.equal(h.creditPass.url, ORIGIN + "/v1/credit-pass");
    assert.equal(h.creditPass.credits, 150);
    assert.ok(h.batch.some(b => b.url === ORIGIN + batch));
    assert.ok(Object.values(RES).some(x => ORIGIN + x.path === h.deeperReport.url));
    assert.equal(r.data.dataCoverage.complete, true, JSON.stringify(r.data));
    const { attestation, billing, ...report } = r.data;
    const hash = createHash("sha256").update(canon(report)).digest("hex");
    assert.equal(attestation.reportHash.replace(/^(sha256:|0x)/, ""), hash);
    assert.equal(billing.paid, true);
  }

  const pass = await post(env, "/v1/starter-pass", {}, { "payment-signature": sig() });
  assert.equal(pass.status, 200);
  assert.equal(pass.data.repeatUsage, undefined);
  const credit = await post(env, "/v1/pump-check", { chain: "base", token: TOKEN }, { "x-txguard-key": pass.data.apiKey });
  assert.equal(credit.status, 200);
  assert.equal(credit.data.billing.method, "credit-pass");
  assert.equal(credit.data.repeatUsage.creditHeader, "X-TxGuard-Key");

  mock({ settle: false });
  const failed = await post(env, "/v1/address-screen", { chain: "base", address: TOKEN }, { "payment-signature": sig() });
  assert.equal(failed.status, 402);
  assert.equal(failed.data.repeatUsage, undefined);
});

test("fast paid reports disclose missing source data", async () => {
  const env = setup();
  mock({ down: true });
  const token = "0x3333333333333333333333333333333333333333";
  const pump = await post(env, "/v1/pump-check", { chain: "base", token }, { "payment-signature": sig() });
  assert.equal(pump.status, 200);
  assert.equal(pump.data.dataCoverage.complete, false);
  assert.deepEqual(pump.data.dataCoverage.unavailable, ["onChain", "contractSecurity", "market"]);
  assert.match(pump.data.reasons.join(" "), /unavailable/);

  const screen = await post(env, "/v1/address-screen", { chain: "base", address: token }, { "payment-signature": sig() });
  assert.equal(screen.status, 200);
  assert.deepEqual(screen.data.dataCoverage.unavailable, ["reputation", "onChain"]);
  assert.match(screen.data.reasons.join(" "), /unavailable/);

  const sol = await RES.addressScreen.run({ chain: "solana", address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" }, env);
  assert.equal(sol.dataCoverage.checked.reputation, false);
});
