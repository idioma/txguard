// v2.49.1: payment failure diagnostics, compatibility fallback on verify, payload normalization.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.js";
import { callFacilitator, isCompatRejection, decodePayment, paymentVersion, normalizePayment } from "../src/cdp-facilitator.js";
import { buildFailure, sanitizeDetail } from "../src/payment-failures.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev", PATH = "/v1/pump-check";
const CDP = "https://api.cdp.coinbase.com/platform/v2/x402", PAYAI = "https://facilitator.payai.network";
const PAYTO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", PAYER = "0x1111111111111111111111111111111111111111";
const kp = await webcrypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const pkcs8 = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", kp.privateKey)), pub = new Uint8Array(await webcrypto.subtle.exportKey("raw", kp.publicKey));
const secret = Buffer.concat([Buffer.from(pkcs8.slice(16)), Buffer.from(pub)]).toString("base64");
const ENV = { PAY_TO: PAYTO, FEE_RECEIVER: PAYTO, CDP_ENABLED: "1", CDP_API_KEY_ID: "fake-id", CDP_API_KEY_SECRET: secret, FACILITATORS: CDP + "," + PAYAI };
const BODY = '{"chain":"base","token":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}';
const real = globalThis.fetch;
afterEach(() => { globalThis.fetch = real; });
const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
function d1() {
  const db = new DatabaseSync(":memory:");
  const prepare = (sql) => { const st = { args: [], bind(...a) { st.args = a; return st; }, exec() { const q = db.prepare(sql); if (/^\s*SELECT/i.test(sql)) return { results: q.all(...st.args) }; const r = q.run(...st.args); return { results: [], meta: { changes: Number(r.changes) } }; }, async run() { return st.exec(); }, async all() { return st.exec(); }, async first() { return st.exec().results[0] ?? null; } }; return st; };
  return { db, prepare, async batch(s) { return s.map((x) => x.exec()); } };
}
function mock(handler) {
  const calls = [];
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (!u.startsWith(CDP + "/") && !u.startsWith(PAYAI + "/")) return real(url, init);
    const f = u.startsWith(CDP) ? "cdp" : "payai", op = u.split("/").pop();
    calls.push({ c: f + "/" + op, body: JSON.parse(init.body) });
    return handler(f, op) || (op === "verify" ? json({ isValid: true, payer: PAYER }) : json({ success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453", payer: PAYER }));
  };
  return calls;
}
async function challenge(env = ENV) {
  const r = await worker.fetch(new Request(ORIGIN + PATH, { method: "POST", headers: { "content-type": "application/json" }, body: BODY }), env);
  return JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString());
}
const pay = (pr, from = PAYER) => ({ x402Version: 2, resource: pr.resource, accepted: pr.accepts[0], payload: { signature: "0x" + "11".repeat(65), authorization: { from, to: PAYTO, value: pr.accepts[0].amount, validAfter: "0", validBefore: "9999999999", nonce: "0x" + "22".repeat(32) } } });
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64");
async function send(headers, env = ENV, body = BODY) {
  const pending = []; const ctx = { waitUntil(p) { pending.push(p); } };
  const r = await worker.fetch(new Request(ORIGIN + PATH, { method: "POST", headers: { "content-type": "application/json", ...headers }, body }), env, ctx);
  await Promise.allSettled(pending); return r;
}

test("only compatibility rejections are eligible for verify fallback", () => {
  for (const r of ["invalid_x402_version", "unsupported_scheme", "invalid_network", "invalid_scheme", "unexpected_verify_error"]) assert.ok(isCompatRejection({ invalidReason: r }), r);
  for (const r of ["insufficient_funds", "invalid_signature", "invalid_exact_evm_payload_signature", "invalid_exact_evm_payload_authorization_valid_before", "invalid_exact_evm_payload_authorization_value", "self_send_not_allowed", "invalid_payload", "kyt_risk_detected"]) assert.ok(!isCompatRejection({ invalidReason: r }), r);
  assert.ok(!isCompatRejection({ invalidReason: "invalid_payload", invalidMessage: "contract call failed: execution reverted" }));
});

test("CDP compatibility rejection -> PayAI verifies and only PayAI settles", async () => {
  const pr = await challenge();
  const calls = mock((f, op) => (f === "cdp" && op === "verify" ? json({ isValid: false, invalidReason: "invalid_x402_version" }, 400) : null));
  const r = await send({ "payment-signature": b64(pay(pr)) });
  assert.equal(r.status, 200, await r.text());
  assert.deepEqual(calls.map((c) => c.c), ["cdp/verify", "payai/verify", "payai/settle"]);
});

test("fallback outage keeps CDP's rejection; settle rejections are never retried", async () => {
  let calls = mock((f) => (f === "cdp" ? json({ isValid: false, invalidReason: "invalid_network" }, 400) : json({}, 503)));
  const j = await callFacilitator(ENV, "verify", {});
  assert.equal(j.invalidReason, "invalid_network"); assert.equal(calls.length, 2);
  calls = mock(() => json({ success: false, errorReason: "invalid_network" }, 400));
  await callFacilitator(ENV, "settle", {}, CDP);
  assert.deepEqual(calls.map((c) => c.c), ["cdp/settle"]);
});

test("normalization fixes representation only", () => {
  const o = { a: "???>>>~~~" };
  assert.deepEqual(decodePayment(Buffer.from(JSON.stringify(o)).toString("base64url")), o);
  assert.equal(paymentVersion({ x402Version: "1" }, true), 1);
  assert.equal(paymentVersion({ scheme: "exact", network: "base" }, true), 1);
  assert.equal(paymentVersion({ accepted: {} }, false), 2);
  const rq = { scheme: "exact", network: "eip155:8453", amount: "5000", asset: "0xA", payTo: "0xB", maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } };
  const p = normalizePayment({ x402Version: "2", accepted: { scheme: "exact", network: "base", amount: 5000, asset: "0xA", payTo: "0xB" }, payload: { signature: "11".repeat(65), authorization: { value: 5000, validAfter: 0, validBefore: "9" } } }, 2, rq);
  assert.equal(p.x402Version, 2); assert.deepEqual(p.accepted, rq);
  assert.equal(p.payload.authorization.value, "5000"); assert.ok(p.payload.signature.startsWith("0x"));
  const q = normalizePayment({ x402Version: 2, accepted: { ...rq, amount: "1", maxTimeoutSeconds: undefined }, payload: {} }, 2, rq);
  assert.equal(q.accepted.amount, "1"); assert.equal(q.accepted.maxTimeoutSeconds, undefined);
});

test("failure records carry no addresses or raw user agents", () => {
  assert.ok(!sanitizeDetail("from " + PAYER + " key txg_abcdef").includes(PAYER));
  const r = buildFailure({ path: PATH, stage: "verify", req: new Request(ORIGIN + PATH, { headers: { "user-agent": "python-httpx/secret" } }), fac: { _facilitator: CDP, _status: 400, invalidReason: "insufficient_funds", invalidMessage: PAYER, payer: PAYER }, payload: { x402Version: 2, accepted: { scheme: "exact", network: "eip155:8453" }, payload: { authorization: { from: PAYER } } }, v: 2 });
  assert.equal(r.client, "python"); assert.equal(r.reason, "insufficient_funds"); assert.equal(r.facilitator, "cdp");
  assert.ok(!JSON.stringify(r).includes(PAYER) && !JSON.stringify(r).includes("secret"));
});

test("/stats aggregates failure reasons and separates own tests", async () => {
  const db = d1(); const env = { ...ENV, TXGUARD_DB: db };
  const pr = await challenge(env);
  mock(() => json({ isValid: false, invalidReason: "insufficient_funds" }, 400));
  assert.equal((await send({ "payment-signature": b64(pay(pr)), "user-agent": "node" }, env)).status, 402);
  assert.equal((await send({ "x-payment": "!!!" }, env)).status, 402);
  assert.equal((await send({ "payment-signature": b64(pay(pr, "0x0f5a5AD5Ad103BB899fF9718611197Fd44e2934f")) }, env)).status, 402);
  const st = (await (await worker.fetch(new Request(ORIGIN + "/stats"), env)).json()).paymentFailures;
  assert.equal(st.total, 2); assert.equal(st.ownTestFailures, 1);
  assert.deepEqual(st.byReason, { insufficient_funds: 1, malformed_payment_header: 1 });
  assert.equal(st.byEndpoint[PATH], 2); assert.equal(st.byFacilitator.cdp, 1);
  const row = db.db.prepare("SELECT * FROM payment_failures WHERE stage='decode'").get();
  assert.equal(row.shape, "not_base64"); assert.equal(row.transport, "post:x-payment");
});
