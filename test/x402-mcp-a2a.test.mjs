// v2.25.0: x402-MCP transport and A2A x402 extension v0.1 payment settlement & continuation flows.
import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";

const TEST_SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const WALLET = "0x1111111111111111111111111111111111111111";

function makeEnv() {
  const kvStore = new Map();
  return {
    PAY_TO,
    TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY,
    TXGUARD_KV: {
      async get(k) { return kvStore.get(k) ?? null; },
      async put(k, v) { kvStore.set(k, String(v)); },
    },
    ASSETS: { async fetch(req) { return new Response("asset:" + new URL(req.url).pathname, { status: 200 }); } },
  };
}
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
async function call(path, { method = "POST", body, headers = {}, env } = {}) {
  const init = { method, headers: { "content-type": "application/json", ...headers } };
  if (body !== undefined) init.body = typeof body === "string" ? body : JSON.stringify(body);
  return worker.fetch(new Request(ORIGIN + path, init), env, ctx);
}

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

// Facilitator + RPC mock. mode: "ok" | "invalid" | "settle_fail"
function mockChain(mode = "ok", log = []) {
  globalThis.fetch = async (url, init) => {
    const u = url instanceof Request ? url.url : String(url);
    let bodyJson = null;
    try { bodyJson = init?.body ? JSON.parse(String(init.body)) : null; } catch {}
    const J = (o) => new Response(JSON.stringify(o), { status: 200, headers: { "content-type": "application/json" } });
    if (u.includes("facilitator.payai.network/verify")) {
      log.push({ op: "verify", v: bodyJson?.x402Version, payload: bodyJson?.paymentPayload });
      return mode === "invalid" ? J({ isValid: false, invalidReason: "invalid_exact_evm_payload_signature" }) : J({ isValid: true, payer: WALLET });
    }
    if (u.includes("facilitator.payai.network/settle")) {
      log.push({ op: "settle", v: bodyJson?.x402Version });
      return mode === "settle_fail" ? J({ success: false, errorReason: "insufficient_funds", transaction: "" }) : J({ success: true, transaction: "0xsettle", network: "eip155:8453", payer: WALLET });
    }
    if (Array.isArray(bodyJson)) return J(bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: q.method === "eth_getCode" ? "0x" : q.method === "eth_getBalance" ? "0x10" : "0x5" })));
    if (bodyJson?.method === "eth_getBalance") return J({ jsonrpc: "2.0", id: 1, result: "0x10" });
    if (bodyJson?.method === "eth_getTransactionCount") return J({ jsonrpc: "2.0", id: 1, result: "0x5" });
    if (bodyJson?.method === "eth_getCode") return J({ jsonrpc: "2.0", id: 1, result: String(bodyJson.params?.[0]).toLowerCase() === USDC_BASE.toLowerCase() ? "0x6080604052" : "0x" });
    return J({ jsonrpc: "2.0", id: 1, result: "0x" });
  };
}

const PAYLOAD = { x402Version: 2, accepted: { scheme: "exact", network: "eip155:8453" }, payload: { signature: "0x" + "11".repeat(65), authorization: { from: WALLET, to: PAY_TO, value: "10000", validAfter: "0", validBefore: "9999999999", nonce: "0x" + "22".repeat(32) } } };
const ADDR_ARGS = { chain: "base", address: USDC_BASE };
const PAID_TOOLS = ["tx_preflight", "token_verdict", "batch_token_verdict", "address_report", "typed_data_report", "guard_report", "batch_guard_report", "x402_report"];

const mcpCall = (env, name, args, meta) => call("/mcp", { env, body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args, ...(meta ? { _meta: meta } : {}) } } }).then((r) => r.json());

describe("v2.25.0 x402-MCP transport: payment settlement", () => {
  it("unpaid paid tools return isError + PaymentRequired in structuredContent, content[0].text and _meta", async () => {
    const env = makeEnv();
    for (const name of PAID_TOOLS) {
      const j = await mcpCall(env, name, {});
      assert.equal(j.result.isError, true, name);
      const sc = j.result.structuredContent;
      assert.equal(sc.x402Version, 2, name);
      assert.ok(Array.isArray(sc.accepts) && sc.accepts[0].network === "eip155:8453", name);
      assert.equal(JSON.parse(j.result.content[0].text).x402Version, 2, name);
      assert.equal(j.result._meta["x402/payment-required"].x402Version, 2, name);
    }
  });

  it("settles _meta['x402/payment'] via PayAI and returns _meta['x402/payment-response']", async () => {
    const env = makeEnv();
    const log = [];
    mockChain("ok", log);
    const j = await mcpCall(env, "address_report", ADDR_ARGS, { "x402/payment": PAYLOAD });
    assert.ok(!j.result.isError, JSON.stringify(j).slice(0, 400));
    assert.ok(j.result.structuredContent.attestation, "paid report must be signed");
    assert.equal(j.result.structuredContent.billing.paid, true);
    const pr = j.result._meta["x402/payment-response"];
    assert.equal(pr.success, true);
    assert.equal(pr.transaction, "0xsettle");
    assert.equal(pr.payer, WALLET);
    assert.deepEqual(log.map((x) => x.op), ["verify", "settle"]);
    assert.equal(log[0].payload.x402Version, 2);
    assert.equal(log[0].payload.payload.authorization.to, PAY_TO);
  });

  it("accepts base64-encoded _meta['x402/payment'] and object arguments.x402_payment", async () => {
    const env = makeEnv();
    mockChain("ok");
    const b64 = Buffer.from(JSON.stringify(PAYLOAD)).toString("base64");
    const a = await mcpCall(env, "address_report", ADDR_ARGS, { "x402/payment": b64 });
    assert.equal(a.result._meta["x402/payment-response"].success, true);
    const b = await mcpCall(env, "address_report", { ...ADDR_ARGS, x402_payment: PAYLOAD });
    assert.ok(!b.result.isError, JSON.stringify(b).slice(0, 300));
    assert.equal(b.result._meta["x402/payment-response"].success, true);
    assert.equal(b.result.structuredContent.billing.paid, true);
    assert.ok(!("x402_payment" in b.result.structuredContent));
  });

  it("invalid payment returns isError PaymentRequired with the verification reason and does not settle", async () => {
    const env = makeEnv();
    const log = [];
    mockChain("invalid", log);
    const j = await mcpCall(env, "address_report", ADDR_ARGS, { "x402/payment": PAYLOAD });
    assert.equal(j.result.isError, true);
    assert.equal(j.result.structuredContent.x402Version, 2);
    assert.match(j.result.structuredContent.error, /payment invalid/);
    assert.equal(j.result._meta["x402/payment-required"].accepts[0].payTo, PAY_TO);
    assert.deepEqual(log.map((x) => x.op), ["verify"]);
  });

  it("settlement failure returns isError PaymentRequired without the report", async () => {
    const env = makeEnv();
    mockChain("settle_fail");
    const j = await mcpCall(env, "address_report", ADDR_ARGS, { "x402/payment": PAYLOAD });
    assert.equal(j.result.isError, true);
    assert.match(j.result.structuredContent.error, /settlement failed/);
    assert.ok(!("billing" in j.result.structuredContent));
    assert.equal(j.result._meta?.["x402/payment-response"], undefined);
  });

  it("malformed payment string returns an isError tool result", async () => {
    const env = makeEnv();
    mockChain("ok");
    const j = await mcpCall(env, "address_report", { ...ADDR_ARGS, x402_payment: "%%%not-base64%%%" });
    assert.equal(j.result.isError, true);
    assert.match(j.result.structuredContent.error, /malformed/);
  });
});

const a2aSend = (env, message, headers = {}) => call("/a2a", { env, headers, body: { jsonrpc: "2.0", id: 7, method: "message/send", params: { message: { kind: "message", role: "user", messageId: "m" + Math.random(), ...message } } } });
const dataMsg = (data, metadata, taskId) => ({ parts: [{ kind: "data", data }], ...(metadata ? { metadata } : {}), ...(taskId ? { taskId } : {}) });

describe("v2.25.0 A2A x402 extension v0.1: discovery, taskId continuation & settlement", () => {
  it("agent card declares the canonical extension URI and keeps legacy aliases", () => {
    const card = JSON.parse(readFileSync(new URL("../public/.well-known/agent-card.json", import.meta.url), "utf8"));
    assert.equal(card.version, "2.52.11");
    const uris = card.capabilities.extensions.map((e) => e.uri);
    assert.equal(uris[0], "https://github.com/google-a2a/a2a-x402/v0.1");
    assert.ok(uris.includes("https://github.com/google-agentic-commerce/a2a-x402/v0.1"));
    assert.ok(uris.includes("https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.1"));
  });

  it("echoes X-A2A-Extensions when the client activates the x402 extension", async () => {
    const env = makeEnv();
    const r = await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }), { "X-A2A-Extensions": "https://github.com/google-a2a/a2a-x402/v0.1" });
    assert.equal(r.headers.get("X-A2A-Extensions"), "https://github.com/google-a2a/a2a-x402/v0.1");
    const r2 = await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }));
    assert.equal(r2.headers.get("X-A2A-Extensions"), null);
  });

  it("official flow: unpaid -> input-required, then payment with only taskId + metadata completes the SAME task", async () => {
    const env = makeEnv();
    for (const skill of PAID_TOOLS) {
      if (!["address_report", "x402_report"].includes(skill)) continue; // other paid skills need full simulation RPC fixtures; covered by existing suites
      const args = skill === "x402_report" ? { paymentRequired: { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000", asset: USDC_BASE, payTo: PAY_TO }] } }
        : skill.includes("batch_token") ? { items: [{ chain: "base", token: USDC_BASE }] }
        : skill.includes("batch_guard") ? { txs: [{ chain: "base", from: WALLET, to: USDC_BASE, data: "0x", value: "0" }] }
        : skill === "token_verdict" ? { chain: "base", token: USDC_BASE }
        : skill === "typed_data_report" ? { chain: "base", typedData: { domain: {}, types: {}, message: {} } }
        : skill === "address_report" ? ADDR_ARGS
        : { chain: "base", from: WALLET, to: USDC_BASE, data: "0x", value: "0" };
      const first = await (await a2aSend(env, dataMsg({ skill, ...args }))).json();
      assert.equal(first.result.status.state, "input-required", skill + " " + JSON.stringify(first).slice(0, 300));
      assert.equal(first.result.status.message.metadata["x402.payment.status"], "payment-required", skill);
      const tid = first.result.id;
      const log = [];
      mockChain("ok", log);
      const second = await (await a2aSend(env, { taskId: tid, parts: [{ kind: "text", text: "Here is the payment authorization." }], metadata: { "x402.payment.status": "payment-submitted", "x402.payment.payload": PAYLOAD } })).json();
      globalThis.fetch = realFetch;
      const res = second.result;
      assert.ok(res, skill + " " + JSON.stringify(second).slice(0, 300));
      assert.equal(res.id, tid, skill + " must continue the same task");
      assert.equal(res.contextId, first.result.contextId, skill);
      assert.equal(res.status.state, "completed", skill + " " + JSON.stringify(res).slice(0, 500));
      assert.equal(res.status.message.metadata["x402.payment.status"], "payment-completed", skill);
      assert.equal(res.status.message.metadata["x402.payment.receipts"][0].success, true, skill);
      assert.equal(res.status.message.metadata["x402.payment.receipts"][0].transaction, "0xsettle", skill);
      assert.equal(res.artifacts[0].name, skill);
      assert.equal(res.artifacts[0].parts[0].data.billing.paid, true, skill);
      assert.deepEqual(log.map((x) => x.op), ["verify", "settle"], skill);
      const got = await (await call("/a2a", { env, body: { jsonrpc: "2.0", id: 8, method: "tasks/get", params: { id: tid } } })).json();
      assert.equal(got.result.status.state, "completed", skill);
      assert.equal(got.result.status.message.metadata["x402.payment.status"], "payment-completed", skill);
    }
  });

  it("payment submitted with taskId + original data part keeps the task id", async () => {
    const env = makeEnv();
    const first = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }))).json();
    mockChain("ok");
    const second = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }, { "x402.payment.payload": PAYLOAD }, first.result.id))).json();
    assert.equal(second.result.id, first.result.id);
    assert.equal(second.result.status.message.metadata["x402.payment.status"], "payment-completed");
  });

  it("inline payment in one message (metadata payload) settles and reports payment-completed", async () => {
    const env = makeEnv();
    mockChain("ok");
    const j = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }, { "x402.payment.payload": PAYLOAD }))).json();
    assert.equal(j.result.status.state, "completed");
    assert.equal(j.result.status.message.metadata["x402.payment.status"], "payment-completed");
    const k = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS, x402_payment: PAYLOAD }))).json();
    assert.equal(k.result.status.state, "completed", JSON.stringify(k).slice(0, 300));
    assert.equal(k.result.status.message.metadata["x402.payment.status"], "payment-completed");
  });

  it("invalid payment on continuation returns payment-failed with receipts and fresh requirements on the same task", async () => {
    const env = makeEnv();
    const first = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }))).json();
    mockChain("invalid");
    const second = await (await a2aSend(env, { taskId: first.result.id, parts: [{ kind: "text", text: "pay" }], metadata: { "x402.payment.payload": PAYLOAD } })).json();
    const meta = second.result.status.message.metadata;
    assert.equal(second.result.id, first.result.id);
    assert.equal(second.result.status.state, "input-required");
    assert.equal(meta["x402.payment.status"], "payment-failed");
    assert.equal(meta["x402.payment.error"], "INVALID_SIGNATURE");
    assert.equal(meta["x402.payment.receipts"][0].success, false);
    assert.equal(meta["x402.payment.required"].x402Version, 2);
  });

  it("settlement failure on continuation returns payment-failed SETTLEMENT_FAILED", async () => {
    const env = makeEnv();
    const first = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }))).json();
    mockChain("settle_fail");
    const second = await (await a2aSend(env, { taskId: first.result.id, parts: [{ kind: "text", text: "pay" }], metadata: { "x402.payment.payload": PAYLOAD } })).json();
    const meta = second.result.status.message.metadata;
    assert.equal(meta["x402.payment.status"], "payment-failed");
    assert.equal(meta["x402.payment.error"], "INSUFFICIENT_FUNDS");
  });

  it("client payment-rejected cancels the input-required task", async () => {
    const env = makeEnv();
    const first = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }))).json();
    const second = await (await a2aSend(env, { taskId: first.result.id, parts: [{ kind: "text", text: "no" }], metadata: { "x402.payment.status": "payment-rejected" } })).json();
    assert.equal(second.result.id, first.result.id);
    assert.equal(second.result.status.state, "canceled");
    assert.equal(second.result.status.message.metadata["x402.payment.status"], "payment-rejected");
  });

  it("unknown taskId with payment and no data returns -32001; completed task cannot be paid again", async () => {
    const env = makeEnv();
    const miss = await (await a2aSend(env, { taskId: "task_does_not_exist", parts: [{ kind: "text", text: "pay" }], metadata: { "x402.payment.payload": PAYLOAD } })).json();
    assert.equal(miss.error.code, -32001);
    const first = await (await a2aSend(env, dataMsg({ skill: "address_report", ...ADDR_ARGS }))).json();
    mockChain("ok");
    await a2aSend(env, { taskId: first.result.id, parts: [{ kind: "text", text: "pay" }], metadata: { "x402.payment.payload": PAYLOAD } });
    const again = await (await a2aSend(env, { taskId: first.result.id, parts: [{ kind: "text", text: "pay" }], metadata: { "x402.payment.payload": PAYLOAD } })).json();
    assert.equal(again.error.code, -32602);
  });

  it("plain text help probe without taskId still works (no regression)", async () => {
    const env = makeEnv();
    const j = await (await a2aSend(env, { parts: [{ kind: "text", text: "hello" }] })).json();
    assert.equal(j.result.status.state, "completed");
    assert.equal(j.result.artifacts[0].parts[0].data.service, "TxGuard");
  });
});
