// v2.34.0: High-Value Paid Endpoint POST /v1/wallet-audit ($0.05 USDC / 5 credits)
// & Prepaid x402 Credit Pass (POST /v1/credit-pass $1.00 = 150 credits, GET /v1/credit-balance, X-TxGuard-Key).
import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker, { walletAudit, normWalletAudit, buildGoPlusAddressSecurity, creditCost } from "../src/index.js";

const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const TEST_SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const TEST_WALLET = "0x1111111111111111111111111111111111111111";
const EOA_SPENDER = "0x2222222222222222222222222222222222222222";
const PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const NFT_COL = "0x3333333333333333333333333333333333333333";
const MAX_UINT256_HEX = "0x" + "f".repeat(64);
const ZERO_HEX = "0x" + "0".repeat(64);

const origFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = origFetch; });

function makeEnv() {
  const kv = new Map();
  return {
    kv,
    PAY_TO,
    TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY,
    TXGUARD_KV: {
      async get(k) { return kv.get(k) ?? null; },
      async put(k, v) { kv.set(k, String(v)); },
      async list({ prefix = "" } = {}) {
        return { keys: [...kv.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true };
      },
    },
    ASSETS: { async fetch(req) { return new Response("asset:" + new URL(req.url).pathname, { status: 200 }); } },
  };
}
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

function fakeSig(v = 2) {
  return Buffer.from(JSON.stringify({ x402Version: v, scheme: "exact", network: "eip155:8453", payload: { authorization: { from: TEST_WALLET } } })).toString("base64");
}

function mockEnvFetch({ verifyOk = true, settleOk = true, walletCode = "0x", usdcBalHex = "0x" + (1000n * 10n ** 6n).toString(16).padStart(64, "0"), allowances = {}, nftApproved = {}, spenderCodes = {}, goplusResult = {} } = {}) {
  globalThis.fetch = async (url, init) => {
    const u = String(url);
    if (u.includes("facilitator.payai.network/verify")) {
      return new Response(JSON.stringify(verifyOk ? { isValid: true, payer: TEST_WALLET } : { isValid: false, invalidReason: "bad_sig" }), { status: 200 });
    }
    if (u.includes("facilitator.payai.network/settle")) {
      return new Response(JSON.stringify(settleOk ? { success: true, transaction: "0x" + "ab".repeat(32), network: "eip155:8453", payer: TEST_WALLET } : { success: false, errorReason: "insufficient_funds" }), { status: 200 });
    }
    if (u.includes("coins.llama.fi")) {
      return new Response(JSON.stringify({
        coins: {
          "coingecko:ethereum": { price: 3000, decimals: 18, symbol: "ETH" },
          ["base:" + BASE_USDC]: { price: 1.0, decimals: 6, symbol: "USDC" },
        },
      }), { status: 200 });
    }
    if (u.includes("api.gopluslabs.io/api/v1/address_security")) {
      return new Response(JSON.stringify({ code: 1, result: goplusResult }), { status: 200 });
    }
    // EVM JSON-RPC (single or batch)
    const body = JSON.parse(init?.body || "{}");
    const handleOne = (rpcReq) => {
      const { id, method, params } = rpcReq;
      if (method === "eth_getCode") {
        const a = String(params[0]).toLowerCase();
        if (a === TEST_WALLET) return { jsonrpc: "2.0", id, result: walletCode };
        return { jsonrpc: "2.0", id, result: spenderCodes[a] ?? "0x" };
      }
      if (method === "eth_getBalance") return { jsonrpc: "2.0", id, result: "0xde0b6b3a7640000" }; // 1 ETH
      if (method === "eth_getTransactionCount") return { jsonrpc: "2.0", id, result: "0x2a" };
      if (method === "eth_call") {
        const to = String(params[0].to).toLowerCase();
        const data = String(params[0].data).toLowerCase();
        if (data.startsWith("0x70a08231")) {
          return { jsonrpc: "2.0", id, result: to === BASE_USDC ? usdcBalHex : ZERO_HEX };
        }
        if (data.startsWith("0xdd62ed3e")) {
          const sp = "0x" + data.slice(10 + 64 + 24, 10 + 128);
          return { jsonrpc: "2.0", id, result: allowances[to + ":" + sp] || ZERO_HEX };
        }
        if (data.startsWith("0xe985e9c5")) {
          const op = "0x" + data.slice(10 + 64 + 24, 10 + 128);
          return { jsonrpc: "2.0", id, result: nftApproved[to + ":" + op] ? ("0x" + "1".padStart(64, "0")) : ZERO_HEX };
        }
      }
      return { jsonrpc: "2.0", id, result: ZERO_HEX };
    };
    const out = Array.isArray(body) ? body.map(handleOne) : handleOne(body);
    return new Response(JSON.stringify(out), { status: 200, headers: { "content-type": "application/json" } });
  };
}

describe("v2.34.0 POST /v1/wallet-audit ($0.05 USDC / 5 credits)", () => {
  it("normWalletAudit validates address, chains, tokens, spenders, nftCollections", () => {
    assert.throws(() => normWalletAudit({}), /address/);
    assert.throws(() => normWalletAudit({ address: "not-an-address" }), /address/);
    assert.throws(() => normWalletAudit({ address: TEST_WALLET, chains: ["base", "ethereum", "arbitrum", "optimism", "polygon"] }), /at most 4/);
    assert.throws(() => normWalletAudit({ address: TEST_WALLET, chain: "solana" }), /unsupported EVM chain/);
    const ok = normWalletAudit({ address: TEST_WALLET, chains: ["base", "eth"], spenders: [EOA_SPENDER] });
    assert.deepEqual(ok.chains, ["base", "ethereum"]);
    assert.deepEqual(ok.spenders, [EOA_SPENDER]);
  });

  it("buildGoPlusAddressSecurity normalizes malicious & warning flags", () => {
    const mal = buildGoPlusAddressSecurity({ phishing_activities: "1", mixer: "1" }, 8453, TEST_WALLET);
    assert.equal(mal.malicious, true);
    assert.equal(mal.riskLevel, "CRITICAL");
    assert.ok(mal.warnings.some((w) => w.code === "GOPLUS_PHISHING"));
    assert.ok(mal.warnings.some((w) => w.code === "GOPLUS_MIXER"));
  });

  it("returns ALLOW and USD exposure for a clean wallet", async () => {
    mockEnvFetch({});
    const rep = await walletAudit({ address: TEST_WALLET, chain: "base" });
    assert.equal(rep.kind, "wallet-audit");
    assert.equal(rep.verdict, "ALLOW");
    assert.equal(rep.riskScore, 0);
    assert.ok(rep.reasonCodes.includes("WALLET_HYGIENE_CLEAN"));
    assert.equal(rep.summary.totalExposureUsd, 4000); // 1 ETH ($3000) + 1000 USDC ($1000)
    assert.equal(rep.summary.activeApprovalsCount, 0);
    assert.equal(rep.remediationActions.length, 0);
  });

  it("detects EIP-7702 unknown delegate, unlimited EOA approval, known unlimited approval, NFT operator, and GoPlus phishing with ready-to-sign revoke calldata", async () => {
    const unverifiedDelegate = "0x9999999999999999999999999999999999999999";
    mockEnvFetch({
      walletCode: "0xef0100" + unverifiedDelegate.slice(2),
      allowances: {
        [BASE_USDC + ":" + EOA_SPENDER]: MAX_UINT256_HEX,
        [BASE_USDC + ":" + PERMIT2]: MAX_UINT256_HEX,
      },
      nftApproved: { [NFT_COL + ":" + EOA_SPENDER]: true },
      goplusResult: { phishing_activities: "1" },
    });
    const rep = await walletAudit({
      address: TEST_WALLET,
      chain: "base",
      spenders: [EOA_SPENDER],
      nftCollections: [NFT_COL],
    });
    assert.equal(rep.verdict, "BLOCK");
    assert.equal(rep.recommendedAction, "REVOKE_IMMEDIATELY");
    assert.ok(rep.reasonCodes.includes("WALLET_EIP7702_UNKNOWN_DELEGATE"));
    assert.ok(rep.reasonCodes.includes("WALLET_UNLIMITED_APPROVAL_EOA"));
    assert.ok(rep.reasonCodes.includes("WALLET_UNLIMITED_APPROVAL_KNOWN_SPENDER"));
    assert.ok(rep.reasonCodes.includes("WALLET_NFT_OPERATOR_EOA"));
    assert.ok(rep.reasonCodes.includes("WALLET_GOPLUS_PHISHING"));
    assert.equal(rep.summary.activeApprovalsCount, 2);
    assert.equal(rep.summary.unlimitedApprovalsCount, 2);
    assert.ok(rep.summary.revokeActionsCount >= 3);

    const erc20Revoke = rep.remediationActions.find((a) => a.action === "REVOKE_ERC20_APPROVAL" && a.spender === EOA_SPENDER);
    assert.ok(erc20Revoke);
    assert.equal(erc20Revoke.severity, "CRITICAL");
    assert.equal(erc20Revoke.revokeCalldata.to, BASE_USDC);
    assert.equal(erc20Revoke.revokeCalldata.data, "0x095ea7b3" + EOA_SPENDER.slice(2).padStart(64, "0") + "0".repeat(64));
    assert.equal(erc20Revoke.revokeCalldata.chainId, 8453);

    const nftRevoke = rep.remediationActions.find((a) => a.action === "REVOKE_NFT_OPERATOR" && a.operator === EOA_SPENDER);
    assert.ok(nftRevoke);
    assert.equal(nftRevoke.revokeCalldata.to, NFT_COL);
    assert.equal(nftRevoke.revokeCalldata.data, "0xa22cb465" + EOA_SPENDER.slice(2).padStart(64, "0") + "0".repeat(64));
  });

  it("MCP wallet_audit and A2A wallet_audit return $0.05 x402 challenges when unpaid", async () => {
    const env = makeEnv();
    const mcpRes = await worker.fetch(new Request(ORIGIN + "/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "wallet_audit", arguments: { address: TEST_WALLET, chain: "base" } } }),
    }), env, ctx);
    const mj = await mcpRes.json();
    assert.equal(mj.result.isError, true);
    assert.equal(mj.result.structuredContent.price_usdc, "0.05");
    assert.equal(mj.result._meta["x402/payment-required"].accepts[0].amount, "50000");

    const a2aRes = await worker.fetch(new Request(ORIGIN + "/a2a", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "message/send", params: { message: { messageId: "m1", role: "user", parts: [{ kind: "data", data: { skill: "wallet_audit", address: TEST_WALLET, chain: "base" } }] } } }),
    }), env, ctx);
    const aj = await a2aRes.json();
    assert.equal(aj.result.status.state, "input-required");
    const reqMeta = aj.result.status.message.metadata["x402.payment.required"];
    assert.equal(reqMeta.accepts[0].amount, "50000");
  });
});

describe("v2.34.0 Prepaid x402 Credit Pass (POST /v1/credit-pass, GET /v1/credit-balance, X-TxGuard-Key)", () => {
  it("issues 150 credits on settled $1.00 x402 payment, supports top-up, balance check, credit spending, Bearer auth, failure-no-charge, insufficient/invalid fallback to 402, and MCP txguard_key", async () => {
    const env = makeEnv();
    mockEnvFetch({});

    // 1. Failed settlement must NOT issue any key into KV
    mockEnvFetch({ settleOk: false });
    const failRes = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", {
      method: "POST",
      headers: { "content-type": "application/json", "payment-signature": fakeSig(2) },
      body: JSON.stringify({ label: "bot-alpha" }),
    }), env, ctx);
    assert.equal(failRes.status, 402);
    assert.equal([...env.kv.keys()].filter((k) => k.startsWith("cred:")).length, 0);

    // 2. Successful x402 settlement issues 150-credit key
    mockEnvFetch({ settleOk: true });
    const issueRes = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", {
      method: "POST",
      headers: { "content-type": "application/json", "payment-signature": fakeSig(2) },
      body: JSON.stringify({ label: "bot-alpha" }),
    }), env, ctx);
    assert.equal(issueRes.status, 200);
    const issued = await issueRes.json();
    assert.equal(issued.ok, true);
    assert.match(issued.apiKey, /^txg_[0-9a-f]{32}$/);
    assert.equal(issued.credits, 150);
    assert.equal(issued.creditsAdded, 150);
    assert.equal(issued.toppedUp, false);
    assert.ok(issued.attestation?.signature);
    const apiKey = issued.apiKey;

    // 3. Cannot buy credit-pass using X-TxGuard-Key (noCredits: true)
    const selfBuy = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", {
      method: "POST",
      headers: { "content-type": "application/json", "x-txguard-key": apiKey },
      body: JSON.stringify({}),
    }), env, ctx);
    assert.equal(selfBuy.status, 402);

    // 4. GET /v1/credit-balance works with X-TxGuard-Key, Authorization: Bearer, ?key=, and rejects missing/unknown
    const balNoKey = await worker.fetch(new Request(ORIGIN + "/v1/credit-balance"), env, ctx);
    assert.equal(balNoKey.status, 401);
    const balBadKey = await worker.fetch(new Request(ORIGIN + "/v1/credit-balance", { headers: { "x-txguard-key": "txg_" + "0".repeat(32) } }), env, ctx);
    assert.equal(balBadKey.status, 404);
    const balOk = await worker.fetch(new Request(ORIGIN + "/v1/credit-balance", { headers: { authorization: "Bearer " + apiKey } }), env, ctx);
    assert.equal(balOk.status, 200);
    const balJson = await balOk.json();
    assert.equal(balJson.credits, 150);
    assert.equal(balJson.label, "bot-alpha");

    // 5. Spend 5 credits on POST /v1/wallet-audit via X-TxGuard-Key
    const waRes = await worker.fetch(new Request(ORIGIN + "/v1/wallet-audit", {
      method: "POST",
      headers: { "content-type": "application/json", "x-txguard-key": apiKey },
      body: JSON.stringify({ address: TEST_WALLET, chain: "base" }),
    }), env, ctx);
    assert.equal(waRes.status, 200);
    assert.equal(waRes.headers.get("x-txguard-credits-charged"), "5");
    assert.equal(waRes.headers.get("x-txguard-credits-remaining"), "145");
    const waBody = await waRes.json();
    assert.equal(waBody.billing.method, "credit-pass");
    assert.equal(waBody.billing.creditsCharged, 5);
    assert.equal(waBody.billing.creditsRemaining, 145);

    // 6. Spend 1 credit on POST /v1/address-report via Authorization: Bearer txg_...
    const arRes = await worker.fetch(new Request(ORIGIN + "/v1/address-report", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + apiKey },
      body: JSON.stringify({ chain: "base", address: TEST_WALLET }),
    }), env, ctx);
    assert.equal(arRes.status, 200);
    assert.equal(arRes.headers.get("x-txguard-credits-charged"), "1");
    assert.equal(arRes.headers.get("x-txguard-credits-remaining"), "144");

    // 7. Validation error (400) deducts ZERO credits
    const badReq = await worker.fetch(new Request(ORIGIN + "/v1/wallet-audit", {
      method: "POST",
      headers: { "content-type": "application/json", "x-txguard-key": apiKey },
      body: JSON.stringify({ address: "not-valid" }),
    }), env, ctx);
    assert.equal(badReq.status, 400);
    const afterBad = await (await worker.fetch(new Request(ORIGIN + "/v1/credit-balance?key=" + apiKey), env, ctx)).json();
    assert.equal(afterBad.credits, 144);

    // 8. MCP tools/call with txguard_key argument deducts 5 credits and returns signed wallet-audit
    const mcpPaid = await worker.fetch(new Request(ORIGIN + "/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "wallet_audit", arguments: { address: TEST_WALLET, chain: "base", txguard_key: apiKey } } }),
    }), env, ctx);
    assert.equal(mcpPaid.status, 200);
    const mcpOut = await mcpPaid.json();
    assert.equal(mcpOut.result.isError, undefined);
    assert.equal(mcpOut.result.structuredContent.kind, "wallet-audit");
    assert.equal(mcpOut.result.structuredContent.billing.creditsRemaining, 139);

    // 9. Top up existing key (+150 credits -> 289)
    const topRes = await worker.fetch(new Request(ORIGIN + "/v1/credit-pass", {
      method: "POST",
      headers: { "content-type": "application/json", "payment-signature": fakeSig(2) },
      body: JSON.stringify({ existingKey: apiKey }),
    }), env, ctx);
    assert.equal(topRes.status, 200);
    const topJson = await topRes.json();
    assert.equal(topJson.toppedUp, true);
    assert.equal(topJson.apiKey, apiKey);
    assert.equal(topJson.credits, 289);

    // 10. Insufficient credits falls back cleanly to HTTP 402 with PAYMENT-REQUIRED header
    const stored = JSON.parse(await env.TXGUARD_KV.get("cred:" + apiKey));
    stored.credits = 2;
    await env.TXGUARD_KV.put("cred:" + apiKey, JSON.stringify(stored));
    const lowRes = await worker.fetch(new Request(ORIGIN + "/v1/wallet-audit", {
      method: "POST",
      headers: { "content-type": "application/json", "x-txguard-key": apiKey },
      body: JSON.stringify({ address: TEST_WALLET, chain: "base" }),
    }), env, ctx);
    assert.equal(lowRes.status, 402);
    assert.ok(lowRes.headers.get("payment-required"));
    const lowJson = await lowRes.json();
    assert.match(lowJson.error, /insufficient credits/i);

    // 11. Invalid key returns HTTP 402
    const invRes = await worker.fetch(new Request(ORIGIN + "/v1/preflight", {
      method: "POST",
      headers: { "content-type": "application/json", "x-txguard-key": "txg_" + "f".repeat(32) },
      body: JSON.stringify({ chain: "base", from: TEST_WALLET, to: BASE_USDC }),
    }), env, ctx);
    assert.equal(invRes.status, 402);
    assert.match((await invRes.json()).error, /invalid or expired/i);
  });

  it("creditCost maps $0.01->1, $0.03->3, $0.05->5", () => {
    assert.equal(creditCost({ price: "10000" }), 1);
    assert.equal(creditCost({ price: "30000" }), 3);
    assert.equal(creditCost({ price: "50000", credits: 5 }), 5);
  });
});
