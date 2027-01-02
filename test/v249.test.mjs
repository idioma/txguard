// v2.49.0: CDP-first facilitator routing with PayAI fallback; settle pinned to the verifying facilitator.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import worker from "../src/index.js";
import { cdpJwt, activeFacilitators, callFacilitator, withBazaarEcho } from "../src/cdp-facilitator.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const CDP = "https://api.cdp.coinbase.com/platform/v2/x402";
const PAYAI = "https://facilitator.payai.network";
const kp = await webcrypto.subtle.generateKey("Ed25519", true, ["sign", "verify"]);
const pkcs8 = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", kp.privateKey)), pub = new Uint8Array(await webcrypto.subtle.exportKey("raw", kp.publicKey));
const secret = Buffer.concat([Buffer.from(pkcs8.slice(16)), Buffer.from(pub)]).toString("base64");
const ENV = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", CDP_ENABLED: "1", CDP_API_KEY_ID: "fake-id", CDP_API_KEY_SECRET: secret, FACILITATORS: CDP + "," + PAYAI };
const real = globalThis.fetch;
afterEach(() => { globalThis.fetch = real; });

test("v2.49.0 CDP JWT is EdDSA, bound to the settle URI and verifies with the public key", async () => {
  const jwt = await cdpJwt(ENV, "POST", "/platform/v2/x402/settle", 1000);
  const [h, b, s] = jwt.split("."); const dec = (x) => JSON.parse(Buffer.from(x, "base64url").toString());
  assert.equal(dec(h).alg, "EdDSA"); assert.equal(dec(h).kid, "fake-id"); assert.equal(dec(b).iss, "cdp");
  assert.deepEqual(dec(b).uris, ["POST api.cdp.coinbase.com/platform/v2/x402/settle"]);
  assert.ok(await webcrypto.subtle.verify("Ed25519", kp.publicKey, Buffer.from(s, "base64url"), new TextEncoder().encode(h + "." + b)));
});

test("v2.49.0 switch: CDP off or secrets missing -> PayAI only", () => {
  assert.deepEqual(activeFacilitators({ ...ENV, CDP_ENABLED: "0" }), [PAYAI]);
  assert.deepEqual(activeFacilitators({ ...ENV, CDP_API_KEY_SECRET: "" }), [PAYAI]);
  assert.deepEqual(activeFacilitators({}), [PAYAI]);
  assert.deepEqual(activeFacilitators(ENV), [CDP, PAYAI]);
});

test("v2.49.0 settle is pinned to the facilitator that verified (no cross-facilitator settle)", async () => {
  const calls = [];
  globalThis.fetch = async (url) => { calls.push(String(url)); return new Response(JSON.stringify({ success: false, errorReason: "unexpected_error" }), { status: 500 }); };
  const j = await callFacilitator(ENV, "settle", {}, CDP);
  assert.equal(j.success, false); assert.deepEqual(calls, [CDP + "/settle"]);
  calls.length = 0;
  await callFacilitator(ENV, "settle", {}, PAYAI);
  assert.deepEqual(calls, [PAYAI + "/settle"]);
});

async function paidCall({ cdpVerify, cdpSettle, echo = true }) {
  const calls = [];
  const body = JSON.stringify({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  const r402 = await worker.fetch(new Request(ORIGIN + "/v1/pump-check", { method: "POST", headers: { "content-type": "application/json" }, body }), ENV);
  const pr = JSON.parse(Buffer.from(r402.headers.get("payment-required"), "base64").toString());
  const payload = { x402Version: 2, resource: pr.resource, accepted: pr.accepts[0], payload: { signature: "0x" + "11".repeat(65), authorization: { from: "0x1111111111111111111111111111111111111111" } }, ...(echo ? { extensions: pr.extensions } : {}) };
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith(CDP + "/") || u.startsWith(PAYAI + "/")) {
      const sent = JSON.parse(init.body);
      calls.push({ u, auth: !!init.headers.authorization, bazaar: !!sent.paymentPayload?.extensions?.bazaar });
      const cdp = u.startsWith(CDP);
      if (u.endsWith("/verify")) {
        const m = cdp ? cdpVerify : "ok";
        if (m === "500") return new Response("{}", { status: 500 });
        if (m === "invalid") return new Response(JSON.stringify({ isValid: false, invalidReason: "invalid_signature" }), { status: 200 });
        return new Response(JSON.stringify({ isValid: true, payer: "0x1111111111111111111111111111111111111111" }), { status: 200 });
      }
      const m = cdp ? cdpSettle : "ok";
      if (m === "500") return new Response("{}", { status: 503 });
      return new Response(JSON.stringify({ success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453" }), { status: 200, headers: cdp ? { "extension-responses": Buffer.from(JSON.stringify({ bazaar: { status: "success" } })).toString("base64") } : {} });
    }
    return real(url, init);
  };
  const res = await worker.fetch(new Request(ORIGIN + "/v1/pump-check", { method: "POST", headers: { "content-type": "application/json", "payment-signature": Buffer.from(JSON.stringify(payload)).toString("base64") }, body }), ENV);
  return { status: res.status, calls, body: await res.json().catch(() => ({})) };
}

test("v2.49.0 paid call verifies and settles on CDP with a signed JWT", async () => {
  const r = await paidCall({});
  assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 300));
  assert.deepEqual(r.calls.map((c) => c.u), [CDP + "/verify", CDP + "/settle"]);
  assert.ok(r.calls.every((c) => c.auth));
});

test("v2.49.0 CDP verify unavailable -> PayAI verifies and PayAI settles", async () => {
  const r = await paidCall({ cdpVerify: "500" });
  assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 300));
  assert.deepEqual(r.calls.map((c) => c.u), [CDP + "/verify", PAYAI + "/verify", PAYAI + "/settle"]);
  assert.equal(r.calls[2].auth, false);
});

test("v2.49.0 CDP definitive rejection is not retried on PayAI", async () => {
  const r = await paidCall({ cdpVerify: "invalid" });
  assert.equal(r.status, 402);
  assert.deepEqual(r.calls.map((c) => c.u), [CDP + "/verify"]);
});

test("v2.49.0 CDP settle failure is not retried on PayAI (same facilitator rule)", async () => {
  const r = await paidCall({ cdpSettle: "500" });
  assert.equal(r.status, 402);
  assert.deepEqual(r.calls.map((c) => c.u), [CDP + "/verify", CDP + "/settle"]);
});

test("v2.49.0 v2 payment without echoed bazaar extension gets the server declaration attached", async () => {
  const r = await paidCall({ echo: false });
  assert.equal(r.status, 200);
  assert.ok(r.calls.every((c) => c.bazaar));
  const p = { x402Version: 1, payload: {} };
  assert.equal(withBazaarEcho(p, { extensions: { bazaar: {} } }), p);
});

test("v2.49.0 /health reports facilitator order", async () => {
  const h = await (await worker.fetch(new Request(ORIGIN + "/health"), ENV)).json();
  assert.equal(h.version, "2.52.11");
  assert.deepEqual(h.facilitators.order, ["cdp", "payai"]);
  const h2 = await (await worker.fetch(new Request(ORIGIN + "/health"), { ...ENV, CDP_ENABLED: "0" })).json();
  assert.deepEqual(h2.facilitators.order, ["payai"]);
});
