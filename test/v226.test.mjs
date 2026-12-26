import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import worker from "../src/index.js";
import { TxGuardClient, TxGuardBlockedError, guardViemClient, guardX402Fetch, CHAIN_ID_MAP } from "../sdk/txguard.mjs";

const env = {
  PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  STATS: { get: async () => "0", put: async () => {} },
  ASSETS: { fetch: async () => new Response("Not Found", { status: 404 }) },
};

function makeJsonFetch(handler) {
  return async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : null;
    const out = await handler(String(url), body, init);
    const status = out._status || 200;
    const headers = new Headers(out._headers || { "content-type": "application/json" });
    return new Response(JSON.stringify(out.body ?? out), { status, headers });
  };
}

test("v2.33.0: /.well-known/ai-catalog.json returns valid a2a-cli AI Catalog", async () => {
  const res = await worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev/.well-known/ai-catalog.json"), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("access-control-allow-origin"), "*");
  const data = await res.json();
  assert.equal(data.schemaVersion, "1.0");
  assert.ok(Array.isArray(data.artifacts) && data.artifacts.length >= 2);
  const a2a = data.artifacts.find((a) => a.type === "application/a2a-agent-card+json");
  assert.ok(a2a, "missing a2a agent card artifact");
  assert.equal(a2a.url, "https://txguard.aiutino-sfida.workers.dev/.well-known/agent-card.json");
  assert.equal(a2a.version, "2.33.0");
});

test("v2.33.0: /v1/info and /.well-known/mcp/server-card.json expose aiCatalog", async () => {
  const [r1, r2] = await Promise.all([
    worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev/v1/info"), env),
    worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev/.well-known/mcp/server-card.json"), env),
  ]);
  const info = await r1.json();
  const card = await r2.json();
  assert.equal(info.version, "2.33.0");
  assert.equal(info.endpoints.aiCatalog, "https://txguard.aiutino-sfida.workers.dev/.well-known/ai-catalog.json");
  assert.equal(card.links.aiCatalog, "https://txguard.aiutino-sfida.workers.dev/.well-known/ai-catalog.json");
});

test("v2.33.0: sdk/txguard.mjs and sdk/txguard.d.ts are byte-identical to public/sdk/", () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
  assert.equal(
    fs.readFileSync(path.join(root, "sdk/txguard.mjs"), "utf8"),
    fs.readFileSync(path.join(root, "public/sdk/txguard.mjs"), "utf8")
  );
  assert.equal(
    fs.readFileSync(path.join(root, "sdk/txguard.d.ts"), "utf8"),
    fs.readFileSync(path.join(root, "public/sdk/txguard.d.ts"), "utf8")
  );
});

test("v2.33.0: guardViemClient ALLOW proceeds and calls onReceipt with paid /v1/guard-report when paidFetch supplied", async () => {
  const calls = [];
  const paidFetch = makeJsonFetch((url, body) => {
    calls.push({ url, body });
    return { verdict: "ALLOW", riskScore: 0, reasonCodes: [], remediation: { action: "PROCEED", summary: "Safe" } };
  });
  let sent = 0;
  const receipts = [];
  const wallet = {
    chain: { id: 8453 },
    account: { address: "0x1111111111111111111111111111111111111111" },
    async sendTransaction(args) { sent++; return "0xtxhash"; },
    async signTypedData(args) { return "0xsig"; },
    getCustomProp() { return "ok"; },
  };
  const safe = guardViemClient(wallet, {
    paidFetch,
    preset: "balanced",
    onReceipt: (r, ctx) => receipts.push({ r, ctx }),
  });
  const hash = await safe.sendTransaction({ to: "0x2222222222222222222222222222222222222222", value: 1000n });
  assert.equal(hash, "0xtxhash");
  assert.equal(sent, 1);
  assert.equal(calls.length, 1);
  assert.ok(calls[0].url.endsWith("/v1/guard-report"));
  assert.equal(calls[0].body.chain, "base");
  assert.equal(calls[0].body.tx.from, "0x1111111111111111111111111111111111111111");
  assert.equal(calls[0].body.tx.value, "1000");
  assert.equal(calls[0].body.preset, "balanced");
  assert.equal(receipts.length, 1);
  assert.equal(safe.getCustomProp(), "ok");
});

test("v2.33.0: guardViemClient BLOCK throws TxGuardBlockedError with remediation BEFORE signing", async () => {
  const paidFetch = makeJsonFetch(() => ({
    verdict: "BLOCK",
    riskScore: 95,
    reasonCodes: ["UNLIMITED_APPROVAL_TO_EOA"],
    remediation: { action: "REVOKE_OR_CAP_APPROVAL", summary: "Revoke approval", revokeCalldata: { to: "0xToken", data: "0x095ea7b3", value: "0", chainId: 8453 } },
  }));
  let sent = 0;
  const wallet = {
    chain: { id: 42161 },
    account: { address: "0x1111111111111111111111111111111111111111" },
    async sendTransaction() { sent++; return "0xshould_not_run"; },
  };
  const safe = guardViemClient(wallet, { paidFetch });
  await assert.rejects(
    () => safe.sendTransaction({ to: "0x2222222222222222222222222222222222222222", data: "0x095ea7b3" }),
    (err) => {
      assert.ok(err instanceof TxGuardBlockedError);
      assert.equal(err.verdict, "BLOCK");
      assert.deepEqual(err.reasonCodes, ["UNLIMITED_APPROVAL_TO_EOA"]);
      assert.equal(err.remediation?.action, "REVOKE_OR_CAP_APPROVAL");
      return true;
    }
  );
  assert.equal(sent, 0, "wallet.sendTransaction must NOT be called when blocked");
});

test("v2.33.0: guardViemClient intercepts signTypedData and respects blockOnWarn", async () => {
  const calls = [];
  const fetchImpl = makeJsonFetch((url, body) => {
    calls.push({ url, body });
    return { verdict: "WARN", riskScore: 55, reasonCodes: ["PERMIT_HIGH_ALLOWANCE"] };
  });
  let signed = 0;
  const wallet = {
    chain: { id: 10 },
    account: { address: "0x1111111111111111111111111111111111111111" },
    async signTypedData() { signed++; return "0xsig"; },
  };
  const safe = guardViemClient(wallet, { fetchImpl, blockOnWarn: true });
  await assert.rejects(
    () => safe.signTypedData({ domain: { chainId: 8453 }, types: {}, primaryType: "Permit", message: {} }),
    TxGuardBlockedError
  );
  assert.equal(signed, 0);
  assert.ok(calls[0].url.endsWith("/v1/typed-data-check"));
  assert.equal(calls[0].body.chain, "base");
  assert.equal(Object.keys(CHAIN_ID_MAP).length, 10);
});

test("v2.33.0: guardX402Fetch blocks malicious 402 merchant before innerPaidFetch signs payment", async () => {
  let paidCalled = 0;
  const innerPaidFetch = async () => { paidCalled++; return new Response(JSON.stringify({ ok: true }), { status: 200 }); };
  const probeFetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith("https://txguard.aiutino-sfida.workers.dev/v1/x402-check")) {
      return new Response(JSON.stringify({ verdict: "BLOCK", reasonCodes: ["X402_UNKNOWN_ASSET"] }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return new Response("Payment Required", { status: 402, headers: { "payment-required": "eyJ4NDAyVmVyc2lvbiI6Mn0=" } });
  };
  const guarded = guardX402Fetch(innerPaidFetch, { probeFetch });
  await assert.rejects(
    () => guarded("https://evil-merchant.example/api/paid"),
    (err) => err instanceof TxGuardBlockedError && err.reasonCodes.includes("X402_UNKNOWN_ASSET")
  );
  assert.equal(paidCalled, 0, "innerPaidFetch must not execute on blocked x402 merchant");
});

test("v2.33.0: guardX402Fetch allows safe 402 merchant and skips self-calls to TxGuard", async () => {
  let paidCalled = 0;
  let probeCalls = 0;
  const innerPaidFetch = async () => { paidCalled++; return new Response(JSON.stringify({ paid: true }), { status: 200 }); };
  const probeFetch = async (url) => {
    probeCalls++;
    const u = String(url);
    if (u.startsWith("https://txguard.aiutino-sfida.workers.dev/v1/x402-check")) {
      return new Response(JSON.stringify({ verdict: "ALLOW", reasonCodes: [] }), { status: 200, headers: { "content-type": "application/json" } });
    }
    return new Response("Payment Required", { status: 402, headers: { "payment-required": "eyJ4NDAyVmVyc2lvbiI6Mn0=" } });
  };
  const guarded = guardX402Fetch(innerPaidFetch, { probeFetch });
  const r1 = await guarded("https://good-merchant.example/api/paid");
  assert.equal(r1.status, 200);
  assert.equal(paidCalled, 1);

  const probesBeforeSelf = probeCalls;
  const r2 = await guarded("https://txguard.aiutino-sfida.workers.dev/v1/guard-report");
  assert.equal(r2.status, 200);
  assert.equal(paidCalled, 2);
  assert.equal(probeCalls, probesBeforeSelf, "must skip probing TxGuard self URLs");
});

test("v2.33.0: openaiTools and handleToolCall dispatch free & paid tools", async () => {
  const seen = [];
  const fetchImpl = makeJsonFetch((url, body) => { seen.push({ url, body, paid: false }); return { verdict: "ALLOW" }; });
  const paidFetch = makeJsonFetch((url, body) => { seen.push({ url, body, paid: true }); return { verdict: "ALLOW", paid: true }; });
  const client = new TxGuardClient({ fetchImpl, paidFetch });
  const allTools = client.openaiTools();
  const freeTools = client.openaiTools({ includePaid: false });
  assert.equal(allTools.length, 10);
  assert.equal(freeTools.length, 4);
  assert.ok(allTools.every((t) => t.type === "function" && t.function.name && t.function.parameters));

  await client.handleToolCall("txguard_token_check", JSON.stringify({ chain: "base", token: "0xabc" }));
  await client.handleToolCall("txguard_guard_report", { chain: "base", from: "0x1", to: "0x2" });
  assert.equal(seen[0].paid, false);
  assert.ok(seen[0].url.endsWith("/v1/token-check"));
  assert.equal(seen[1].paid, true);
  assert.ok(seen[1].url.endsWith("/v1/guard-report"));
  assert.equal(seen[1].body.tx.to, "0x2");
  assert.throws(() => client.handleToolCall("nonexistent_tool", {}), /Unknown TxGuard tool/);
});

test("v2.33.0: MCP initialize instructions list all 8 paid tools including x402_report", async () => {
  const res = await worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1.0" } } }),
  }), {});
  assert.equal(res.status, 200);
  const body = await res.json();
  const instr = body.result?.instructions || "";
  for (const t of ["tx_preflight", "token_verdict", "address_report", "typed_data_report", "x402_report", "guard_report", "batch_token_verdict", "batch_guard_report"]) {
    assert.ok(instr.includes(t), "missing paid tool in MCP instructions: " + t);
  }
});

test("v2.33.0: /apis.json and /.well-known/apis.json return valid APIs.json 0.18 manifest", async () => {
  for (const path of ["/apis.json", "/.well-known/apis.json"]) {
    const res = await worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev" + path), {});
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.specificationVersion, "0.18");
    assert.equal(body.name, "TxGuard");
    assert.ok(Array.isArray(body.apis) && body.apis.length === 1);
    const types = body.apis[0].properties.map((p) => p.type);
    for (const t of ["OpenAPI", "MCP", "AgentCard", "LLMsTxt", "Pricing"]) {
      assert.ok(types.includes(t), "missing property type: " + t);
    }
  }
});
