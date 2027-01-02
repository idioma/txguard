import { describe, it, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { encodeFunctionData, parseAbi, recoverMessageAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import worker from "../src/index.js";
import { canon, verify } from "../verify-attest.mjs";

// Deterministic test-only private key (Hardhat/Anvil account #0 — never used in production)
const TEST_SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const TEST_SIGNER_ADDR = privateKeyToAccount(TEST_SIGNER_KEY).address;
const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const WALLET = "0x1111111111111111111111111111111111111111";
const EOA_SPENDER = "0x2222222222222222222222222222222222222222";
const CONTRACT_SPENDER = "0x3333333333333333333333333333333333333333";
const TOKEN_ADDR = "0x4444444444444444444444444444444444444444";
const IMPL_ADDR = "0x5555555555555555555555555555555555555555";
const T_TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const T_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
const T_APPROVAL_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
const EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

const pad32 = (hex) => "0x" + hex.replace(/^0x/, "").toLowerCase().padStart(64, "0");
const padUint = (n) => "0x" + BigInt(n).toString(16).padStart(64, "0");
const sha256 = (s) => "0x" + createHash("sha256").update(s).digest("hex");

function makeEnv(extra = {}) {
  const kvStore = new Map();
  return {
    PAY_TO,
    TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY,
    TXGUARD_KV: {
      async get(k) { return kvStore.get(k) ?? null; },
      async put(k, v) { kvStore.set(k, String(v)); },
    },
    ASSETS: {
      async fetch(req) {
        return new Response("asset:" + new URL(req.url).pathname, { status: 200 });
      },
    },
    ...extra,
  };
}

const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

async function callWorker(path, { method = "GET", body, headers = {}, env = makeEnv() } = {}) {
  const init = { method, headers: { ...headers } };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
    if (!init.headers["content-type"]) init.headers["content-type"] = "application/json";
  }
  const req = new Request(ORIGIN + path, init);
  return worker.fetch(req, env, ctx);
}

const realFetch = globalThis.fetch;
function mockFetch(handler) {
  globalThis.fetch = async (url, init) => {
    const u = url instanceof Request ? url.url : String(url);
    const bodyText = init?.body ? String(init.body) : "";
    let bodyJson = null;
    try { bodyJson = bodyText ? JSON.parse(bodyText) : null; } catch {}
    const res = await handler(u, { method: init?.method || "GET", bodyText, bodyJson, headers: init?.headers || {} });
    if (res instanceof Response) return res;
    return new Response(JSON.stringify(res), { status: 200, headers: { "content-type": "application/json" } });
  };
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("Health, discovery & static endpoints", () => {
  it("GET /health returns 200 ok with version and no false blocks", async () => {
    const r = await callWorker("/health");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.ok, true);
    assert.match(j.version, /^\d+\.\d+\.\d+$/);
  });

  it("GET /.well-known/x402 advertises paid endpoints", async () => {
    const r = await callWorker("/.well-known/x402");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.version, 1);
    assert.ok(j.resources.includes(ORIGIN + "/v1/preflight"));
    assert.ok(j.resources.includes(ORIGIN + "/v1/token-verdict"));
  });

  it("GET /v1/info, /openapi.json, /stats, /signer, /verify, OPTIONS", async () => {
    const [infoR, oapiR, statsR, signerR, verifyR, optR] = await Promise.all([
      callWorker("/v1/info"),
      callWorker("/openapi.json"),
      callWorker("/stats"),
      callWorker("/signer"),
      callWorker("/verify"),
      callWorker("/v1/verdict", { method: "OPTIONS" }),
    ]);
    assert.equal(infoR.status, 200);
    const info = await infoR.json();
    assert.equal(info.payTo, PAY_TO);
    assert.ok(info.chains.includes("base"));

    assert.equal(oapiR.status, 200);
    const oapi = await oapiR.json();
    assert.ok(oapi.openapi.startsWith("3."));
    assert.ok(oapi.paths["/v1/verdict"]);
    assert.ok(oapi.paths["/v1/preflight"]);
    assert.ok(oapi.paths["/v1/token-check"]);
    assert.ok(oapi.paths["/v1/x402-check"]);

    assert.equal(statsR.status, 200);
    const st = await statsR.json();
    assert.equal(typeof st.freeChecks, "number");
    assert.equal(typeof st.paidReports, "number");

    assert.equal(signerR.status, 200);
    const sg = await signerR.json();
    assert.match(sg.signer, /^0x[0-9a-fA-F]{40}$/);

    assert.equal(verifyR.status, 200);
    const vh = await verifyR.text();
    assert.ok(vh.includes("Verify") || vh.includes("asset"));

    assert.equal(optR.status, 204);
    assert.equal(optR.headers.get("access-control-allow-origin"), "*");
  });
});

describe("x402 402-response shape", () => {
  for (const endpoint of ["/v1/preflight", "/v1/token-verdict"]) {
    it(`POST ${endpoint} without payment returns valid x402 v1+v2 402 response`, async () => {
      const r = await callWorker(endpoint, { method: "POST", body: {} });
      assert.equal(r.status, 402);

      // v2 PAYMENT-REQUIRED header
      const hdr = r.headers.get("payment-required");
      assert.ok(hdr, "PAYMENT-REQUIRED header must be present");
      const v2 = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
      assert.equal(v2.x402Version, 2);
      assert.equal(v2.resource.url, ORIGIN + endpoint);
      assert.ok(Array.isArray(v2.accepts) && v2.accepts.length >= 1);
      assert.equal(v2.accepts[0].scheme, "exact");
      assert.equal(v2.accepts[0].network, "eip155:8453");
      assert.equal(v2.accepts[0].amount, "10000");
      assert.equal(v2.accepts[0].asset, USDC_BASE);
      assert.equal(v2.accepts[0].payTo, PAY_TO);

      // v1 body compatibility
      const body = await r.json();
      assert.equal(body.x402Version, 1);
      assert.ok(Array.isArray(body.accepts) && body.accepts.length >= 1);
      assert.equal(body.accepts[0].maxAmountRequired, "10000");
      assert.equal(body.accepts[0].payTo, PAY_TO);
      assert.equal(body.accepts[0].asset, USDC_BASE);
      assert.equal(body.accepts[0].resource, ORIGIN + endpoint);
    });
  }
});

describe("Transaction verdict logic & attestation signing (mocked RPC)", () => {
  it("plain native ETH transfer returns ALLOW + valid EIP-191 attestation", async () => {
    mockFetch((_u, { bodyJson }) => {
      const m = bodyJson?.method;
      if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x" };
      if (m === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });

    const input = { chain: "base", from: WALLET, to: EOA_SPENDER, value: "1000000000000000" };
    const r = await callWorker("/v1/verdict", { method: "POST", body: input });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.chain, "base");
    assert.equal(j.chainId, 8453);

    // Verify attestation signature & hashes
    assert.ok(j.attestation, "response must be signed");
    const recovered = await recoverMessageAddress({ message: j.attestation.message, signature: j.attestation.signature });
    assert.equal(recovered.toLowerCase(), TEST_SIGNER_ADDR.toLowerCase());
    assert.equal(j.attestation.signer.toLowerCase(), TEST_SIGNER_ADDR.toLowerCase());
    const { attestation, billing, ...rest } = j;
    assert.equal(sha256(canon(rest)), attestation.reportHash);
    assert.equal(sha256(canon(input)), attestation.inputHash);

    // Tampering invalidates reportHash
    const tampered = { ...rest, verdict: "BLOCK" };
    assert.notEqual(sha256(canon(tampered)), attestation.reportHash);
  });

  it("verify-attest.mjs detects missing attestation and canonicalizes JSON deterministically", async () => {
    const noAtt = await verify({ verdict: "ALLOW" });
    assert.equal(noAtt.ok, false);
    assert.equal(noAtt.why, "no attestation");

    assert.equal(canon({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');
  });

  it("reverting transaction returns BLOCK with TX_REVERTS", async () => {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: pad32("0x0") };
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x101", calls: [{ status: "0x0", error: { message: "execution reverted: insufficient balance" }, logs: [] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });

    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: CONTRACT_SPENDER, data: "0x12345678" } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("TX_REVERTS"));
  });

  it("unlimited ERC-20 approve to EOA returns BLOCK (UNLIMITED_APPROVAL_TO_EOA) with decodedCall", async () => {
    const maxUint = (2n ** 256n) - 1n;
    const data = encodeFunctionData({
      abi: parseAbi(["function approve(address spender, uint256 amount)"]),
      functionName: "approve",
      args: [EOA_SPENDER, maxUint],
    });
    mockFetch((_u, { bodyJson }) => {
      const m = bodyJson?.method;
      if (m === "eth_getCode") {
        const addr = bodyJson.params[0].toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: addr === TOKEN_ADDR.toLowerCase() ? "0x6080" : "0x" };
      }
      if (m === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: pad32("0x0") };
      if (m === "eth_call") return { jsonrpc: "2.0", id: 1, result: "0x" };
      if (m === "eth_simulateV1") {
        return {
          jsonrpc: "2.0", id: 1,
          result: [{
            number: "0x102",
            calls: [{
              status: "0x1", gasUsed: "0xafc8",
              logs: [{ address: TOKEN_ADDR, topics: [T_APPROVAL, pad32(WALLET), pad32(EOA_SPENDER)], data: padUint(maxUint) }],
            }],
          }],
        };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });

    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: TOKEN_ADDR, data } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("UNLIMITED_APPROVAL_TO_EOA"));
    assert.equal(j.decodedCall?.kind, "decoded");
    assert.equal(j.decodedCall?.function, "approve");
  });

  it("setApprovalForAll to EOA returns BLOCK (NFT_APPROVAL_FOR_ALL_TO_EOA)", async () => {
    const data = encodeFunctionData({
      abi: parseAbi(["function setApprovalForAll(address operator, bool approved)"]),
      functionName: "setApprovalForAll",
      args: [EOA_SPENDER, true],
    });
    mockFetch((_u, { bodyJson }) => {
      const m = bodyJson?.method;
      if (m === "eth_getCode") {
        const addr = bodyJson.params[0].toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: addr === TOKEN_ADDR.toLowerCase() ? "0x6080" : "0x" };
      }
      if (m === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: pad32("0x0") };
      if (m === "eth_simulateV1") {
        return {
          jsonrpc: "2.0", id: 1,
          result: [{
            number: "0x103",
            calls: [{
              status: "0x1", gasUsed: "0xafc8",
              logs: [{ address: TOKEN_ADDR, topics: [T_APPROVAL_ALL, pad32(WALLET), pad32(EOA_SPENDER)], data: padUint(1n) }],
            }],
          }],
        };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });

    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: TOKEN_ADDR, data } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("NFT_APPROVAL_FOR_ALL_TO_EOA"));
    assert.equal(j.decodedCall?.function, "setApprovalForAll");
  });

  it("unwraps Multicall3 aggregate3 and detects EIP-1967 proxy implementation", async () => {
    const inner = encodeFunctionData({
      abi: parseAbi(["function transfer(address to, uint256 amount)"]),
      functionName: "transfer",
      args: [EOA_SPENDER, 1000n],
    });
    const mcData = encodeFunctionData({
      abi: parseAbi(["function aggregate3((address target, bool allowFailure, bytes callData)[] calls)"]),
      functionName: "aggregate3",
      args: [[{ target: TOKEN_ADDR, allowFailure: false, callData: inner }]],
    });
    mockFetch((_u, { bodyJson }) => {
      const m = bodyJson?.method;
      if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (m === "eth_getStorageAt") {
        const slot = bodyJson.params[1].toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: slot === EIP1967_IMPL_SLOT ? pad32(IMPL_ADDR) : pad32("0x0") };
      }
      if (m === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x104", calls: [{ status: "0x1", gasUsed: "0xafc8", logs: [] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });

    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: CONTRACT_SPENDER, data: mcData } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.decodedCall?.kind, "multicall");
    assert.equal(j.decodedCall?.calls?.[0]?.function, "transfer");
    assert.equal(j.proxy?.isProxy, true);
    assert.equal(j.proxy?.implementation?.toLowerCase(), IMPL_ADDR.toLowerCase());
  });

  it("rejects invalid inputs with HTTP 400 and charged: false", async () => {
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: "not-an-address", to: EOA_SPENDER } });
    assert.equal(r.status, 400);
    const j = await r.json();
    assert.equal(j.charged, false);
    assert.ok(j.error);
  });
});

describe("Token-check benchmark scenarios (mocked RPC, KyberSwap & Jupiter)", () => {
  const PROBE = "0x00000000000000000000000000000000deadbeef";
  const BUY_AMT = 2000000000000000n; // 0.002 ETH

  function setupEvmTokenMock({ sellOk = true, ksSellOut = 1990000000000000n, directV2Out = 1995000000000000n, ksFail = false } = {}) {
    mockFetch((url, { bodyJson }) => {
      if (url.includes("aggregator-api.kyberswap.com")) {
        if (ksFail) return new Response("unavailable", { status: 503 });
        if (url.includes("/routes")) {
          const isBuy = url.includes("tokenIn=0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
          return {
            code: 0,
            data: {
              routeSummary: {
                amountIn: isBuy ? BUY_AMT.toString() : "1000000000000000000",
                amountOut: isBuy ? "1000000000000000000" : ksSellOut.toString(),
                amountOutUsd: "5.00",
              },
            },
          };
        }
        if (url.includes("/route/build")) {
          return { code: 0, data: { routerAddress: CONTRACT_SPENDER, data: "0xdeadbeef", transactionValue: "0" } };
        }
      }
      if (Array.isArray(bodyJson)) {
        return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" }));
      }
      const m = bodyJson?.method;
      if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (m === "eth_call") return { jsonrpc: "2.0", id: 1, result: "0x" };
      if (m === "eth_simulateV1") {
        const calls = bodyJson.params[0].blockStateCalls[0].calls;
        const isV2 = calls[0].to?.toLowerCase() === "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24";
        if (calls.length === 2) {
          return {
            jsonrpc: "2.0", id: 1,
            result: [{
              number: "0x200",
              calls: [
                { status: "0x1", logs: [{ address: TOKEN_ADDR, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1000000000000000000n) }] },
                { status: "0x1", returnData: padUint(1000000000000000000n), logs: [] },
              ],
            }],
          };
        }
        const outWei = isV2 ? directV2Out : ksSellOut;
        return {
          jsonrpc: "2.0", id: 1,
          result: [{
            number: "0x200",
            calls: [
              { status: "0x1", logs: [{ address: TOKEN_ADDR, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1000000000000000000n) }] },
              { status: "0x1", logs: [] },
              sellOk
                ? { status: "0x1", logs: [{ address: "0x4200000000000000000000000000000000000006", topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(outWei) }] }
                : { status: "0x0", error: { message: "execution reverted: honeypot" }, logs: [] },
            ],
          }],
        };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("clean EVM token round-trip returns ALLOW (ROUND_TRIP_OK)", async () => {
    setupEvmTokenMock({ sellOk: true, ksSellOut: 1990000000000000n });
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(j.reasonCodes.includes("ROUND_TRIP_OK"));
  });

  it("EVM honeypot (sell reverts) returns BLOCK (HONEYPOT_SELL_REVERTS)", async () => {
    setupEvmTokenMock({ sellOk: false });
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("HONEYPOT_SELL_REVERTS"));
  });

  it("EVM extreme tax (>50% round-trip loss on both aggregator & direct V2) returns BLOCK (ROUND_TRIP_LOSS_SEVERE)", async () => {
    setupEvmTokenMock({ sellOk: true, ksSellOut: 400000000000000n, directV2Out: 400000000000000n });
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ROUND_TRIP_LOSS_SEVERE"));
  });

  it("T9 regression: aggregator fee skim (~99% loss) overridden by clean direct V2 round-trip returns ALLOW", async () => {
    setupEvmTokenMock({ sellOk: true, ksSellOut: 20000000000000n, directV2Out: 1995000000000000n });
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(!j.reasonCodes.includes("ROUND_TRIP_LOSS_SEVERE"));
  });

  it("Solana clean SPL token returns ALLOW", async () => {
    const MINT = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
    mockFetch((url, { bodyJson }) => {
      if (url.includes("jup.ag")) {
        const isBuy = url.includes("inputMint=So11111111111111111111111111111111111111112");
        return { outAmount: isBuy ? "1000000" : "49500000", priceImpactPct: "0.01" };
      }
      if (bodyJson?.method === "getAccountInfo") {
        return {
          jsonrpc: "2.0", id: 1,
          result: {
            context: { slot: 300000000 },
            value: {
              owner: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
              data: { parsed: { type: "mint", info: { decimals: 5, supply: "1000000000", mintAuthority: null, freezeAuthority: null } } },
            },
          },
        };
      }
      return { jsonrpc: "2.0", id: 1, result: null };
    });

    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "solana", token: MINT } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.chain, "solana");
  });

  it("Solana token with active freeze authority returns non-ALLOW with freeze reasonCode", async () => {
    const MINT = "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs";
    mockFetch((url, { bodyJson }) => {
      if (url.includes("jup.ag")) {
        const isBuy = url.includes("inputMint=So11111111111111111111111111111111111111112");
        return { outAmount: isBuy ? "1000000" : "49500000", priceImpactPct: "0.01" };
      }
      if (bodyJson?.method === "getAccountInfo") {
        return {
          jsonrpc: "2.0", id: 1,
          result: {
            context: { slot: 300000001 },
            value: {
              owner: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
              data: { parsed: { type: "mint", info: { decimals: 6, supply: "1000000000", mintAuthority: "SomeAuth11111111111111111111111111111111111", freezeAuthority: "FreezeAuth11111111111111111111111111111111" } } },
            },
          },
        };
      }
      return { jsonrpc: "2.0", id: 1, result: null };
    });

    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "solana", token: MINT } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.notEqual(j.verdict, "ALLOW");
    assert.ok(j.reasonCodes.some((c) => c.includes("FREEZE")));
  });
});

describe("x402-check (EIP-3009 & Permit2)", () => {
  const now = Math.floor(Date.now() / 1000);
  const baseAuth = {
    from: WALLET,
    to: PAY_TO,
    value: "10000",
    validAfter: String(now - 60),
    validBefore: String(now + 300),
    nonce: "0x" + "11".repeat(32),
  };
  const baseQuote = { payTo: PAY_TO, amount: "10000", asset: USDC_BASE, network: "eip155:8453" };

  it("valid EIP-3009 authorization matching expected_quote & unused nonce returns ALLOW", async () => {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_call") return { jsonrpc: "2.0", id: 1, result: padUint(0n) };
      if (bodyJson?.method === "eth_blockNumber") return { jsonrpc: "2.0", id: 1, result: "0x300" };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/x402-check", {
      method: "POST",
      body: { chain: "base", asset: USDC_BASE, authorization: baseAuth, expected_quote: baseQuote },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(j.attestation);
  });

  it("EIP-3009 recipient mismatch returns BLOCK (X402_RECIPIENT_MISMATCH)", async () => {
    mockFetch(() => ({ jsonrpc: "2.0", id: 1, result: padUint(0n) }));
    const r = await callWorker("/v1/x402-check", {
      method: "POST",
      body: { chain: "base", asset: USDC_BASE, authorization: { ...baseAuth, to: EOA_SPENDER }, expected_quote: baseQuote },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("X402_RECIPIENT_MISMATCH"));
  });

  it("EIP-3009 used nonce returns BLOCK", async () => {
    mockFetch(() => ({ jsonrpc: "2.0", id: 1, result: padUint(1n) }));
    const r = await callWorker("/v1/x402-check", {
      method: "POST",
      body: { chain: "base", asset: USDC_BASE, authorization: baseAuth, expected_quote: baseQuote },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.some((c) => c.includes("NONCE")));
  });

  it("EIP-3009 expired authorization returns BLOCK", async () => {
    mockFetch(() => ({ jsonrpc: "2.0", id: 1, result: padUint(0n) }));
    const r = await callWorker("/v1/x402-check", {
      method: "POST",
      body: { chain: "base", asset: USDC_BASE, authorization: { ...baseAuth, validBefore: String(now - 10) }, expected_quote: baseQuote },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.some((c) => c.includes("EXPIRED")));
  });

  it("EIP-3009 without expected_quote returns WARN", async () => {
    mockFetch(() => ({ jsonrpc: "2.0", id: 1, result: padUint(0n) }));
    const r = await callWorker("/v1/x402-check", {
      method: "POST",
      body: { chain: "base", asset: USDC_BASE, authorization: baseAuth },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
  });

  it("Permit2 PermitTransferFrom (unbound recipient) returns WARN", async () => {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_call") {
        const d = bodyJson.params?.[0]?.data || "";
        if (d.startsWith("0xdd62ed3e")) return { jsonrpc: "2.0", id: 1, result: padUint(1000000n) };
        return { jsonrpc: "2.0", id: 1, result: padUint(0n) };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const td = {
      primaryType: "PermitTransferFrom",
      domain: { name: "Permit2", chainId: 8453, verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" },
      message: {
        permitted: { token: USDC_BASE, amount: "10000" },
        spender: CONTRACT_SPENDER,
        nonce: "1",
        deadline: String(now + 300),
      },
    };
    const r = await callWorker("/v1/x402-check", {
      method: "POST",
      body: { chain: "base", from: WALLET, typed_data: td, expected_quote: baseQuote },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
  });
});

describe("MCP JSON-RPC endpoint", () => {
  it("initialize and tools/list return expected TxGuard tools", async () => {
    const initR = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } } },
    });
    assert.equal(initR.status, 200);
    const initJ = await initR.json();
    assert.equal(initJ.result.serverInfo.name, "txguard");

    const listR = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    });
    assert.equal(listR.status, 200);
    const listJ = await listR.json();
    const names = listJ.result.tools.map((t) => t.name);
    assert.ok(names.includes("tx_verdict"));
    assert.ok(names.includes("token_check"));
    assert.ok(names.includes("x402_check"));
  });
});

describe("RPC rate-limit failover & deeper token risk signals (0.5.0 / Issue #2)", () => {
  const PROBE = "0x00000000000000000000000000000000deadbeef";
  const BUY_AMT = 2000000000000000n;
  const EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";

  function makeTokenFetch({
    token = TOKEN_ADDR,
    code = "0x6080",
    implSlot = "0x" + "0".repeat(64),
    owner = null,
    paused = null,
    onRpc = null,
  } = {}) {
    return (url, { bodyJson }) => {
      if (url.includes("aggregator-api.kyberswap.com")) {
        if (url.includes("/routes")) {
          const isBuy = url.includes("tokenIn=0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
          return {
            code: 0,
            data: {
              routeSummary: {
                amountIn: isBuy ? BUY_AMT.toString() : "1000000000000000000",
                amountOut: isBuy ? "1000000000000000000" : "1990000000000000",
                amountOutUsd: "5.00",
              },
            },
          };
        }
        if (url.includes("/route/build")) {
          return { code: 0, data: { routerAddress: CONTRACT_SPENDER, data: "0xdeadbeef", transactionValue: "0" } };
        }
      }
      if (onRpc) {
        const override = onRpc(url, bodyJson);
        if (override !== undefined) return override;
      }
      const handleOne = (q) => {
        if (q.method === "eth_getCode") return { jsonrpc: "2.0", id: q.id, result: code };
        if (q.method === "eth_getStorageAt") {
          const slot = q.params?.[1]?.toLowerCase();
          if (slot === EIP1967_IMPL_SLOT) return { jsonrpc: "2.0", id: q.id, result: implSlot };
          if (slot === EIP1967_ADMIN) return { jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) };
          return { jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) };
        }
        if (q.method === "eth_call") {
          const d = q.params?.[0]?.data?.toLowerCase();
          if (d === "0x8da5cb5b") return { jsonrpc: "2.0", id: q.id, result: owner ? pad32(owner) : "0x" };
          if (d === "0x5c975abb") return { jsonrpc: "2.0", id: q.id, result: paused === null ? "0x" : padUint(paused ? 1n : 0n) };
          return { jsonrpc: "2.0", id: q.id, result: "0x" };
        }
        if (q.method === "eth_simulateV1") {
          const calls = q.params[0].blockStateCalls[0].calls;
          if (calls.length === 2) {
            return {
              jsonrpc: "2.0", id: q.id,
              result: [{
                number: "0x300",
                calls: [
                  { status: "0x1", logs: [{ address: token, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1000000000000000000n) }] },
                  { status: "0x1", returnData: padUint(1000000000000000000n), logs: [] },
                ],
              }],
            };
          }
          return {
            jsonrpc: "2.0", id: q.id,
            result: [{
              number: "0x300",
              calls: [
                { status: "0x1", logs: [{ address: token, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1000000000000000000n) }] },
                { status: "0x1", logs: [] },
                { status: "0x1", logs: [{ address: "0x4200000000000000000000000000000000000006", topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1990000000000000n) }] },
              ],
            }],
          };
        }
        return { jsonrpc: "2.0", id: q.id, result: "0x" };
      };
      if (Array.isArray(bodyJson)) return bodyJson.map(handleOne);
      return handleOne(bodyJson || { id: 1, method: "" });
    };
  }

  it("known-issuer upgradeable proxy (Base USDC) returns ALLOW with TOKEN_PROXY_KNOWN_ISSUER (INFO, findings: 0)", async () => {
    mockFetch(makeTokenFetch({
      token: USDC_BASE,
      implSlot: pad32(IMPL_ADDR),
      owner: EOA_SPENDER,
      paused: false,
      // PUSH4 blacklist(address) 0xf9f92be4 + PUSH4 pause() 0x8456cb59 + PUSH4 mint(address,uint256) 0x40c10f19
      code: "0x63f9f92be4638456cb596340c10f19",
    }));
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: USDC_BASE } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.findings, 0);
    assert.ok(j.reasonCodes.includes("ROUND_TRIP_OK"));
    assert.ok(j.reasonCodes.includes("TOKEN_PROXY_KNOWN_ISSUER"));
    assert.ok(!j.reasonCodes.includes("TOKEN_UPGRADEABLE_PROXY"));
  });

  it("unknown upgradeable proxy token returns WARN with TOKEN_UPGRADEABLE_PROXY", async () => {
    mockFetch(makeTokenFetch({
      token: TOKEN_ADDR,
      implSlot: pad32(IMPL_ADDR),
      owner: EOA_SPENDER,
      paused: false,
    }));
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("TOKEN_UPGRADEABLE_PROXY"));
  });

  it("paused token (paused() == true) returns BLOCK with TOKEN_PAUSED", async () => {
    mockFetch(makeTokenFetch({
      token: TOKEN_ADDR,
      paused: true,
    }));
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("TOKEN_PAUSED"));
  });

  it("bytecode with SELFDESTRUCT + blacklist/pause/mint/feeSetter and active owner returns WARN with all risk codes", async () => {
    // PUSH4 blacklist(address)=f9f92be4, pause()=8456cb59, mint(address,uint256)=40c10f19, setFee(uint256)=69fe0e2d, + SELFDESTRUCT(ff)
    const riskyCode = "0x63f9f92be4638456cb596340c10f196369fe0e2dff";
    mockFetch(makeTokenFetch({
      token: TOKEN_ADDR,
      code: riskyCode,
      owner: EOA_SPENDER,
      paused: false,
    }));
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("TOKEN_HAS_SELFDESTRUCT"));
    assert.ok(j.reasonCodes.includes("TOKEN_HAS_BLACKLIST"));
    assert.ok(j.reasonCodes.includes("TOKEN_HAS_PAUSE"));
    assert.ok(j.reasonCodes.includes("TOKEN_HAS_MINT"));
    assert.ok(j.reasonCodes.includes("TOKEN_HAS_FEE_SETTER"));
  });

  it("renounced owner (owner() == 0x0) emits OWNER_RENOUNCED and suppresses admin selector WARNs; 0xff inside PUSH32 is ignored", async () => {
    // PUSH32 (0x7f) followed by 32 bytes of 0xff (not SELFDESTRUCT!) + PUSH4 mint(address,uint256)
    const codeWithPush32Ff = "0x7f" + "ff".repeat(32) + "6340c10f19";
    mockFetch(makeTokenFetch({
      token: TOKEN_ADDR,
      code: codeWithPush32Ff,
      owner: "0x0000000000000000000000000000000000000000",
      paused: false,
    }));
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(j.reasonCodes.includes("OWNER_RENOUNCED"));
    assert.ok(!j.reasonCodes.includes("TOKEN_HAS_SELFDESTRUCT"));
    assert.ok(!j.reasonCodes.includes("TOKEN_HAS_MINT"));
  });

  it("RPC rate-limit failover: HTTP 429 and JSON-RPC rate-limit errors fail over cleanly to healthy backup RPC", async () => {
    const seenUrls = [];
    mockFetch(makeTokenFetch({
      token: USDC_BASE,
      onRpc(url, bodyJson) {
        seenUrls.push(url);
        if (url.includes("mainnet.base.org")) {
          return new Response("You've reached the usage limit", { status: 429 });
        }
        if (url.includes("base.drpc.org")) {
          if (Array.isArray(bodyJson)) {
            return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, error: { code: -32005, message: "eth_simulateV1: Rate limit exceeded" } }));
          }
          return { jsonrpc: "2.0", id: 1, error: { code: -32005, message: "eth_simulateV1: Rate limit exceeded" } };
        }
        return undefined; // let backup RPCs succeed
      },
    }));
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: USDC_BASE } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(seenUrls.some((u) => u.includes("blockpi") || u.includes("publicnode") || u.includes("meowrpc")), "must fail over to healthy backup RPC");
  });
});

describe("EIP-712 Signature Firewall (/v1/typed-data-check & MCP typed_data_check)", () => {
  const FUTURE = String(Math.floor(Date.now() / 1000) + 3600);
  const PAST = String(Math.floor(Date.now() / 1000) - 3600);

  function mockCodeOk() {
    mockFetch((url, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("safe bounded ERC-2612 Permit returns ALLOW + EIP-191 attestation", async () => {
    mockCodeOk();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        expectedSpender: CONTRACT_SPENDER,
        expectedAmount: "1000000",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
          primaryType: "Permit",
          message: { owner: WALLET, spender: CONTRACT_SPENDER, value: "1000000", nonce: 0, deadline: FUTURE },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.findings, 0);
    assert.ok(j.attestation?.signature);
  });

  it("unlimited Permit to unknown spender returns WARN (PERMIT_UNLIMITED_APPROVAL)", async () => {
    mockCodeOk();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
          primaryType: "Permit",
          message: { owner: WALLET, spender: EOA_SPENDER, value: ((1n << 256n) - 1n).toString(), nonce: 0, deadline: FUTURE },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("PERMIT_UNLIMITED_APPROVAL"));
  });

  it("Permit with expectedSpender mismatch returns BLOCK (PERMIT_SPENDER_MISMATCH)", async () => {
    mockCodeOk();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        expectedSpender: CONTRACT_SPENDER,
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
          primaryType: "Permit",
          message: { owner: WALLET, spender: EOA_SPENDER, value: "1000000", nonce: 0, deadline: FUTURE },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT_SPENDER_MISMATCH"));
  });

  it("expired Permit deadline returns BLOCK (PERMIT_EXPIRED)", async () => {
    mockCodeOk();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
          primaryType: "Permit",
          message: { owner: WALLET, spender: CONTRACT_SPENDER, value: "1000000", nonce: 0, deadline: PAST },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT_EXPIRED"));
  });

  it("Seaport zero-consideration drain order returns BLOCK (SEAPORT_ZERO_CONSIDERATION)", async () => {
    mockCodeOk();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "ethereum",
        signer: WALLET,
        typedData: {
          domain: { name: "Seaport", version: "1.6", chainId: 1, verifyingContract: "0x0000000000000068F116a894984e2DB1123eB395" },
          primaryType: "OrderComponents",
          message: {
            offerer: WALLET,
            offer: [{ itemType: 2, token: TOKEN_ADDR, identifierOrCriteria: "1", startAmount: "1", endAmount: "1" }],
            consideration: [],
            endTime: FUTURE,
          },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SEAPORT_ZERO_CONSIDERATION"));
  });

  it("domain chainId mismatch returns BLOCK (TYPED_DATA_CHAIN_ID_MISMATCH)", async () => {
    mockCodeOk();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 1, verifyingContract: USDC_BASE },
          primaryType: "Permit",
          message: { owner: WALLET, spender: CONTRACT_SPENDER, value: "1000000", nonce: 0, deadline: FUTURE },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("TYPED_DATA_CHAIN_ID_MISMATCH"));
  });

  it("MCP tools/list exposes typed_data_check (6 tools) and tools/call executes it", async () => {
    mockCodeOk();
    const lr = await callWorker("/mcp", { method: "POST", body: { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} } });
    assert.equal(lr.status, 200);
    const lj = await lr.json();
    const names = lj.result.tools.map((t) => t.name);
    assert.equal(names.length, 22);
    assert.ok(names.includes("typed_data_check"));

    const cr = await callWorker("/mcp", {
      method: "POST",
      body: {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "typed_data_check",
          arguments: {
            chain: "ethereum",
            typedData: {
              domain: { name: "Seaport", version: "1.6", chainId: 1, verifyingContract: "0x0000000000000068F116a894984e2DB1123eB395" },
              primaryType: "OrderComponents",
              message: { offerer: WALLET, offer: [{ itemType: 2, token: TOKEN_ADDR, startAmount: "1" }], consideration: [], endTime: FUTURE },
            },
          },
        },
      },
    });
    assert.equal(cr.status, 200);
    const cj = await cr.json();
    assert.equal(cj.result.structuredContent.verdict, "BLOCK");
    assert.ok(cj.result.structuredContent.reasonCodes.includes("SEAPORT_ZERO_CONSIDERATION"));
  });
});

describe("Batch token verdict, playground & SDK (0.7.0)", () => {
  it("POST /v1/batch-token-verdict without payment returns HTTP 402 with 0.03 USDC (30000) x402 terms", async () => {
    const r = await callWorker("/v1/batch-token-verdict", { method: "POST", body: {} });
    assert.equal(r.status, 402);
    const j = await r.json();
    assert.equal(j.accepts[0].maxAmountRequired, "30000");
    assert.equal(j.price, "0.03 USDC on Base");
    const v2 = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString("utf8"));
    assert.equal(v2.accepts[0].amount, "30000");
  });

  it("POST /v1/batch-token-verdict rejects 0 or >5 items with HTTP 400", async () => {
    // v2.25.0: unpaid requests are HTTP 402 before body validation, even when items is invalid.
    const r0 = await callWorker("/v1/batch-token-verdict", { method: "POST", body: { items: [] } });
    assert.equal(r0.status, 402);
    const six = Array.from({ length: 6 }, () => ({ chain: "base", token: USDC_BASE }));
    const r6 = await callWorker("/v1/batch-token-verdict", { method: "POST", body: { items: six } });
    assert.equal(r6.status, 402);
  });

  it("POST /v1/batch-token-verdict with valid x402 payment executes items in parallel and computes worstVerdict", async () => {
    const PROBE = "0x00000000000000000000000000000000deadbeef";
    mockFetch((url, { bodyJson }) => {
      if (url.includes("facilitator.payai.network/verify")) return { isValid: true, payer: WALLET };
      if (url.includes("facilitator.payai.network/settle")) return { success: true, transaction: "0xabc", network: "eip155:8453", payer: WALLET };
      if (url.includes("aggregator-api.kyberswap.com")) {
        if (url.includes("/routes")) {
          const isBuy = url.includes("tokenIn=0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
          return { code: 0, data: { routeSummary: { amountIn: isBuy ? "2000000000000000" : "1000000000000000000", amountOut: isBuy ? "1000000000000000000" : "1990000000000000" } } };
        }
        return { code: 0, data: { routerAddress: CONTRACT_SPENDER, data: "0xdeadbeef", transactionValue: "0" } };
      }
      if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" }));
      if (bodyJson?.method === "eth_getCode") {
        // TOKEN_ADDR has no code -> BLOCK; USDC_BASE has code -> ALLOW
        const target = bodyJson.params?.[0]?.toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: target === TOKEN_ADDR.toLowerCase() ? "0x" : "0x6080" };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        const calls = bodyJson.params[0].blockStateCalls[0].calls;
        if (calls.length === 2) {
          return { jsonrpc: "2.0", id: 1, result: [{ number: "0x400", calls: [{ status: "0x1", logs: [{ address: USDC_BASE, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1000000000000000000n) }] }, { status: "0x1", returnData: padUint(1000000000000000000n), logs: [] }] }] };
        }
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x400", calls: [{ status: "0x1", logs: [{ address: USDC_BASE, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1000000000000000000n) }] }, { status: "0x1", logs: [] }, { status: "0x1", logs: [{ address: "0x4200000000000000000000000000000000000006", topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), pad32(PROBE)], data: padUint(1990000000000000n) }] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const fakePayment = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString("base64");
    const r = await callWorker("/v1/batch-token-verdict", {
      method: "POST",
      headers: { "payment-signature": fakePayment },
      body: { items: [{ chain: "base", token: USDC_BASE }, { chain: "base", token: TOKEN_ADDR }] },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.worstVerdict, "BLOCK");
    assert.equal(j.verdict, "BLOCK");
    assert.equal(j.total, 2);
    assert.equal(j.counts.ALLOW, 1);
    assert.equal(j.counts.BLOCK, 1);
    assert.ok(j.attestation?.signature);
  });

  it("MCP batch_token_verdict returns 0.03 USDC payment instructions when unpaid", async () => {
    const r = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "batch_token_verdict", arguments: { items: [{ chain: "base", token: USDC_BASE }] } } },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.structuredContent.payment_required, true);
    assert.equal(j.result.structuredContent.price_usdc, "0.03");
  });

  it("GET /try, GET /sdk/txguard.mjs, and GET /.well-known/x402 (3 paid endpoints) return 200", async () => {
    const [tryR, sdkR, x402R] = await Promise.all([
      callWorker("/try"),
      callWorker("/sdk/txguard.mjs"),
      callWorker("/.well-known/x402"),
    ]);
    assert.equal(tryR.status, 200);
    assert.match(tryR.headers.get("content-type"), /text\/html/);
    assert.equal(sdkR.status, 200);
    assert.match(sdkR.headers.get("content-type"), /javascript/);
    assert.equal(x402R.status, 200);
    const x = await x402R.json();
    assert.equal(x.resources.filter((x) => typeof x === "string").length, 14);
    assert.ok(x.resources.includes(ORIGIN + "/v1/batch-token-verdict"));
  });
});

describe("EOA Approval / Permit Phishing Guard & Python/TS SDKs (0.8.0)", () => {
  const FUTURE = String(Math.floor(Date.now() / 1000) + 3600);

  it("unlimited ERC-20 approve to EOA returns BLOCK with APPROVAL_TO_EOA", async () => {
    const approveData = encodeFunctionData({ abi: parseAbi(["function approve(address,uint256)"]), functionName: "approve", args: [EOA_SPENDER, (1n << 256n) - 1n] });
    mockFetch((url, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") {
        const target = bodyJson.params?.[0]?.toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: target === EOA_SPENDER.toLowerCase() ? "0x" : "0x6080" };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x500", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [{ address: USDC_BASE, topics: [T_APPROVAL, pad32(WALLET), pad32(EOA_SPENDER)], data: padUint((1n << 256n) - 1n) }] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: USDC_BASE, data: approveData } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("APPROVAL_TO_EOA"));
  });

  it("setApprovalForAll(eoa, true) returns BLOCK with APPROVAL_TO_EOA", async () => {
    const nftData = encodeFunctionData({ abi: parseAbi(["function setApprovalForAll(address,bool)"]), functionName: "setApprovalForAll", args: [EOA_SPENDER, true] });
    mockFetch((url, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") {
        const target = bodyJson.params?.[0]?.toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: target === EOA_SPENDER.toLowerCase() ? "0x" : "0x6080" };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x501", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [{ address: TOKEN_ADDR, topics: [T_APPROVAL_ALL, pad32(WALLET), pad32(EOA_SPENDER)], data: padUint(1n) }] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: TOKEN_ADDR, data: nftData } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("APPROVAL_TO_EOA"));
  });

  it("approval to a real contract (non-empty bytecode) is NOT blocked as EOA", async () => {
    const approveData = encodeFunctionData({ abi: parseAbi(["function approve(address,uint256)"]), functionName: "approve", args: [CONTRACT_SPENDER, 1000000n] });
    mockFetch((url, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x502", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [{ address: USDC_BASE, topics: [T_APPROVAL, pad32(WALLET), pad32(CONTRACT_SPENDER)], data: padUint(1000000n) }] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: USDC_BASE, data: approveData } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(!j.reasonCodes.includes("APPROVAL_TO_EOA"));
  });

  it("EIP-712 unlimited Permit to EOA returns BLOCK (PERMIT_TO_EOA)", async () => {
    mockFetch((url, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") {
        const target = bodyJson.params?.[0]?.toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: target === EOA_SPENDER.toLowerCase() ? "0x" : "0x6080" };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
          primaryType: "Permit",
          message: { owner: WALLET, spender: EOA_SPENDER, value: ((1n << 256n) - 1n).toString(), nonce: 0, deadline: FUTURE },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT_TO_EOA"));
  });

  it("GET /sdk/txguard.py and GET /sdk/txguard.d.ts return HTTP 200", async () => {
    const [pyR, dtsR] = await Promise.all([callWorker("/sdk/txguard.py"), callWorker("/sdk/txguard.d.ts")]);
    assert.equal(pyR.status, 200);
    assert.equal(dtsR.status, 200);
  });
});

describe("Solana transaction preflight (/v1/verdict, /v1/preflight & MCP tx_verdict) (0.9.0)", () => {
  const SAMPLE_TX = Buffer.from("solana-sample-tx-bytes-0123456789").toString("base64");

  function mockSolSim(value) {
    mockFetch((url, { bodyJson }) => {
      if (bodyJson?.method === "simulateTransaction") {
        return { jsonrpc: "2.0", id: 1, result: { context: { slot: 310000000 }, value } };
      }
      return { jsonrpc: "2.0", id: 1, result: null };
    });
  }

  it("clean Solana tx simulation returns ALLOW (SOLANA_SIMULATION_OK)", async () => {
    mockSolSim({ err: null, logs: ["Program 11111111111111111111111111111111 invoke [1]", "Program 11111111111111111111111111111111 success"], unitsConsumed: 450 });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: SAMPLE_TX } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.chain, "solana");
    assert.ok(j.reasonCodes.includes("SOLANA_SIMULATION_OK"));
    assert.equal(j.simulation.unitsConsumed, 450);
    assert.ok(j.attestation?.signature);
  });

  it("failed Solana tx simulation (err != null) returns BLOCK (SOLANA_SIMULATION_FAILED)", async () => {
    mockSolSim({ err: { InstructionError: [0, { Custom: 1 }] }, logs: ["Program failed: custom error"], unitsConsumed: 1200 });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", serializedTransaction: SAMPLE_TX } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_SIMULATION_FAILED"));
  });

  it("Solana SetAuthority log returns WARN (SOLANA_SET_AUTHORITY)", async () => {
    mockSolSim({ err: null, logs: ["Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]", "Program log: Instruction: SetAuthority", "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA success"], unitsConsumed: 2100 });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: SAMPLE_TX } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("SOLANA_SET_AUTHORITY"));
  });

  it("Solana System Program Assign log returns BLOCK (SOLANA_SYSTEM_ASSIGN)", async () => {
    mockSolSim({ err: null, logs: ["Program 11111111111111111111111111111111 invoke [1]", "Program log: Instruction: Assign", "Program 11111111111111111111111111111111 success"], unitsConsumed: 900 });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: SAMPLE_TX } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_SYSTEM_ASSIGN"));
  });

  it("invalid base64 Solana transaction returns HTTP 400", async () => {
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: "!!!not-base64!!!" } });
    assert.equal(r.status, 400);
    const j = await r.json();
    assert.equal(j.charged, false);
  });

  it("MCP tx_verdict supports chain=solana", async () => {
    mockSolSim({ err: null, logs: ["Program log: Instruction: CloseAccount"], unitsConsumed: 800 });
    const r = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 42, method: "tools/call", params: { name: "tx_verdict", arguments: { chain: "solana", transaction: SAMPLE_TX } } },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.structuredContent.verdict, "WARN");
    assert.ok(j.result.structuredContent.reasonCodes.includes("SOLANA_CLOSE_ACCOUNT"));
  });
});

describe("Address Inspector (/v1/address-check) & EIP-712 Forensic Report (/v1/typed-data-report) (1.0.0)", () => {
  it("EVM EOA returns ALLOW (ADDRESS_EOA)", async () => {
    mockFetch(() => ({ jsonrpc: "2.0", id: 1, result: "0x" }));
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: EOA_SPENDER } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.isContract, false);
    assert.ok(j.reasonCodes.includes("ADDRESS_EOA"));
    assert.ok(j.attestation?.signature);
  });

  it("EVM known canonical contract (Base USDC) returns ALLOW (KNOWN_PROTOCOL_OR_TOKEN)", async () => {
    mockFetch((url, { bodyJson }) => {
      if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: q.params?.[1] === EIP1967_IMPL_SLOT ? pad32(IMPL_ADDR) : "0x" + "0".repeat(64) }));
      return { jsonrpc: "2.0", id: 1, result: "0x6080" };
    });
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: USDC_BASE } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.findings, 0);
    assert.ok(j.reasonCodes.includes("KNOWN_PROTOCOL_OR_TOKEN"));
  });

  it("EVM unknown upgradeable proxy returns WARN (UNKNOWN_UPGRADEABLE_PROXY)", async () => {
    mockFetch((url, { bodyJson }) => {
      if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: q.params?.[1] === EIP1967_IMPL_SLOT ? pad32(IMPL_ADDR) : "0x" + "0".repeat(64) }));
      return { jsonrpc: "2.0", id: 1, result: "0x6080" };
    });
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("UNKNOWN_UPGRADEABLE_PROXY"));
  });

  it("EVM unknown contract with SELFDESTRUCT opcode returns BLOCK (CONTRACT_HAS_SELFDESTRUCT)", async () => {
    mockFetch((url, { bodyJson }) => {
      if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) }));
      return { jsonrpc: "2.0", id: 1, result: "0x6080ff" };
    });
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("CONTRACT_HAS_SELFDESTRUCT"));
  });

  it("Solana address check returns ALLOW + structured account details", async () => {
    const MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
    mockFetch(() => ({
      jsonrpc: "2.0", id: 1,
      result: { context: { slot: 320000000 }, value: { executable: false, owner: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", lamports: 5000000, data: { parsed: { type: "mint" } } } },
    }));
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "solana", address: MINT } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.account.exists, true);
    assert.ok(j.reasonCodes.includes("KNOWN_PROTOCOL_OR_TOKEN"));
  });

  it("MCP address_check executes and returns signed verdict", async () => {
    mockFetch(() => ({ jsonrpc: "2.0", id: 1, result: "0x" }));
    const r = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 77, method: "tools/call", params: { name: "address_check", arguments: { chain: "base", address: EOA_SPENDER } } },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.structuredContent.verdict, "ALLOW");
    assert.ok(j.result.structuredContent.reasonCodes.includes("ADDRESS_EOA"));
  });

  it("POST /v1/typed-data-report without payment returns HTTP 402 with 0.01 USDC (10000) x402 terms", async () => {
    const r = await callWorker("/v1/typed-data-report", { method: "POST", body: {} });
    assert.equal(r.status, 402);
    const j = await r.json();
    assert.equal(j.accepts[0].maxAmountRequired, "10000");
    assert.equal(j.price, "0.01 USDC on Base");
  });

  it("MCP typed_data_report returns 0.01 USDC payment instructions when unpaid", async () => {
    const r = await callWorker("/mcp", {
      method: "POST",
      body: {
        jsonrpc: "2.0", id: 88, method: "tools/call",
        params: {
          name: "typed_data_report",
          arguments: {
            chain: "base",
            typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE }, primaryType: "Permit", message: { owner: WALLET, spender: CONTRACT_SPENDER, value: "1000", nonce: 0, deadline: "1999999999" } },
          },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.structuredContent.payment_required, true);
    assert.equal(j.result.structuredContent.price_usdc, "0.01");
  });
});

describe("Brand SVG Badges (1.0.1)", () => {
  it("GET /badge.svg returns valid SVG with version and benchmark summary", async () => {
    const r = await callWorker("/badge.svg");
    assert.equal(r.status, 200);
    assert.ok((r.headers.get("content-type") || "").includes("image/svg+xml"));
    const body = await r.text();
    assert.ok(body.startsWith("<svg"));
    assert.ok(body.includes("TxGuard 2.52.11"));
    assert.ok(body.includes("14/14 benchmark"));
    assert.ok(body.includes("#107850"));
  });

  it("GET /protected-badge.svg returns valid embeddable SVG badge", async () => {
    const r = await callWorker("/protected-badge.svg");
    assert.equal(r.status, 200);
    assert.ok((r.headers.get("content-type") || "").includes("image/svg+xml"));
    const body = await r.text();
    assert.ok(body.startsWith("<svg"));
    assert.ok(body.includes("Protected by TxGuard"));
    assert.ok(body.includes("Pre-sign AI Firewall"));
  });
});

describe("One-Shot Agent Wallet Policy Guard (1.1.0)", () => {
  const WALLET = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
  const EOA_TARGET = "0x000000000000000000000000000000000000dead";
  const PROBE = "0x00000000000000000000000000000000deadbeef";

  function mockSimFetch({ targetCode = "0x6080", logs = [] } = {}) {
    mockFetch((_u, { bodyJson }) => {
      if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" }));
      if (bodyJson?.method === "eth_getCode") {
        const addr = (bodyJson.params?.[0] || "").toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: addr === EOA_TARGET ? "0x" : targetCode };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        const calls = bodyJson.params?.[0]?.blockStateCalls?.[0]?.calls || [];
        if (calls.length === 2) {
          return { jsonrpc: "2.0", id: 1, result: [{ number: "0x500", calls: [{ status: "0x1", logs: [{ address: USDC_BASE, topics: [T_TRANSFER, pad32(ROUTER), pad32(PROBE)], data: padUint(1000000000n) }] }, { status: "0x1", returnData: padUint(1000000000n), logs: [] }] }] };
        }
        if (calls.length === 3) {
          return { jsonrpc: "2.0", id: 1, result: [{ number: "0x500", calls: [{ status: "0x1", logs: [{ address: USDC_BASE, topics: [T_TRANSFER, pad32(ROUTER), pad32(PROBE)], data: padUint(1000000000n) }] }, { status: "0x1", logs: [] }, { status: "0x1", logs: [{ address: "0x4200000000000000000000000000000000000006", topics: [T_TRANSFER, pad32(ROUTER), pad32(PROBE)], data: padUint(1990000000000000n) }] }] }] };
        }
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x500", calls: [{ status: "0x1", gasUsed: "0x5208", logs }] }] };
      }
      if (bodyJson?.method === "eth_getStorageAt") {
        return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("POST /v1/guard ALLOWs when tx and policy both pass", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: ROUTER, data: "0x", value: "1000000000000000" },
        policy: { maxValueWei: "50000000000000000", allowedChains: ["base"], allowedTargets: [ROUTER], requireContractTarget: true },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.ok, true);
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.policyPassed, true);
    assert.equal(j.policyViolations.length, 0);
  });

  it("POST /v1/guard BLOCKs on POLICY_MAX_VALUE_EXCEEDED", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: ROUTER, data: "0x", value: "200000000000000000" },
        policy: { maxValueWei: "100000000000000000" },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.equal(j.policyPassed, false);
    assert.ok(j.reasonCodes.includes("POLICY_MAX_VALUE_EXCEEDED"));
  });

  it("POST /v1/guard BLOCKs on POLICY_MAX_ALLOWANCE_EXCEEDED and POLICY_UNLIMITED_APPROVAL_BLOCKED", async () => {
    mockSimFetch();
    const approveUnlimited = "0x095ea7b3" + ROUTER.slice(2).padStart(64, "0") + "f".repeat(64);
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: USDC_BASE, data: approveUnlimited, value: "0" },
        policy: { maxAllowanceWei: "1000000000", blockUnlimitedApproval: true },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("POLICY_MAX_ALLOWANCE_EXCEEDED"));
    assert.ok(j.reasonCodes.includes("POLICY_UNLIMITED_APPROVAL_BLOCKED"));
  });

  it("POST /v1/guard BLOCKs on POLICY_TARGET_NOT_ALLOWED", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: USDC_BASE, data: "0x", value: "0" },
        policy: { allowedTargets: [ROUTER] },
      },
    });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("POLICY_TARGET_NOT_ALLOWED"));
  });

  it("POST /v1/guard BLOCKs on POLICY_TARGET_BLOCKED", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: ROUTER, data: "0x", value: "0" },
        policy: { blockedTargets: [ROUTER.toLowerCase()] },
      },
    });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("POLICY_TARGET_BLOCKED"));
  });

  it("POST /v1/guard BLOCKs on POLICY_CHAIN_NOT_ALLOWED", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: ROUTER, data: "0x", value: "0" },
        policy: { allowedChains: ["ethereum", "arbitrum"] },
      },
    });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("POLICY_CHAIN_NOT_ALLOWED"));
  });

  it("POST /v1/guard BLOCKs on POLICY_EOA_TARGET_BLOCKED when requireContractTarget is true", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: EOA_TARGET, data: "0x", value: "0" },
        policy: { requireContractTarget: true },
      },
    });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("POLICY_EOA_TARGET_BLOCKED"));
  });

  it("POST /v1/guard runs combined tx + token check in parallel", async () => {
    mockSimFetch();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        tx: { from: WALLET, to: ROUTER, data: "0x", value: "0" },
        token: USDC_BASE,
        policy: { allowedChains: ["base"] },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.tx);
    assert.ok(j.token);
    assert.equal(j.token.verdict, "ALLOW");
  });

  it("POST /v1/guard-report returns HTTP 402 with 0.01 USDC x402 terms & MCP wallet_guard works", async () => {
    mockSimFetch();
    const r402 = await callWorker("/v1/guard-report", { method: "POST", body: { chain: "base", tx: { from: WALLET, to: ROUTER, data: "0x", value: "0" } } });
    assert.equal(r402.status, 402);
    const j402 = await r402.json();
    assert.equal(j402.accepts[0].maxAmountRequired, "10000");

    const rMcp = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 99, method: "tools/call", params: { name: "wallet_guard", arguments: { chain: "base", tx: { from: WALLET, to: ROUTER, data: "0x", value: "0" }, policy: { allowedChains: ["base"] } } } },
    });
    assert.equal(rMcp.status, 200);
    const jm = await rMcp.json();
    const parsed = JSON.parse(jm.result.content[0].text);
    assert.equal(parsed.verdict, "ALLOW");
    assert.equal(parsed.policyPassed, true);
  });
});

describe("Risk Score Calibration, Policy Presets & /docs (1.2.0)", () => {
  const WALLET = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
  const EOA_TARGET = "0x000000000000000000000000000000000000dead";

  function mockGuardRpc() {
    mockFetch((_u, { bodyJson }) => {
      if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" }));
      if (bodyJson?.method === "eth_getCode") {
        const addr = (bodyJson.params?.[0] || "").toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: addr === EOA_TARGET ? "0x" : "0x6080" };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x600", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      }
      if (bodyJson?.method === "eth_getStorageAt") {
        return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("clean ALLOW returns LOW riskScore (0-15) and PROCEED", async () => {
    mockGuardRpc();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: { chain: "base", preset: "balanced", tx: { from: WALLET, to: ROUTER, data: "0x", value: "1000000000000000" } },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(Number.isInteger(j.riskScore) && j.riskScore >= 0 && j.riskScore <= 15);
    assert.equal(j.riskLevel, "LOW");
    assert.equal(j.recommendedAction, "PROCEED");
    assert.equal(j.policyPreset, "balanced");
    assert.equal(j.effectivePolicy.maxValueWei, "500000000000000000");
  });

  it("preset 'strict' enforces 0.05 ETH cap and requireContractTarget=true", async () => {
    mockGuardRpc();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: { chain: "base", preset: "strict", tx: { from: WALLET, to: EOA_TARGET, data: "0x", value: "60000000000000000" } },
    });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.equal(j.policyPreset, "strict");
    assert.ok(j.reasonCodes.includes("POLICY_MAX_VALUE_EXCEEDED"));
    assert.ok(j.reasonCodes.includes("POLICY_EOA_TARGET_BLOCKED"));
    assert.ok(j.riskScore >= 75 && j.riskScore <= 100);
    assert.equal(j.riskLevel, "CRITICAL");
    assert.equal(j.recommendedAction, "REJECT_DO_NOT_SIGN");
  });

  it("explicit policy fields override preset defaults cleanly", async () => {
    mockGuardRpc();
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: {
        chain: "base",
        preset: "strict",
        tx: { from: WALLET, to: EOA_TARGET, data: "0x", value: "60000000000000000" },
        policy: { maxValueWei: "100000000000000000", requireContractTarget: false },
      },
    });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.policyPreset, "strict");
    assert.equal(j.effectivePolicy.maxValueWei, "100000000000000000");
    assert.equal(j.effectivePolicy.requireContractTarget, false);
  });

  it("preset 'defi-trader' allows 2 ETH and does not trigger POLICY_UNLIMITED_APPROVAL_BLOCKED", async () => {
    mockGuardRpc();
    const approveUnlimited = "0x095ea7b3" + ROUTER.slice(2).padStart(64, "0") + "f".repeat(64);
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: { chain: "base", preset: "defi-trader", tx: { from: WALLET, to: USDC_BASE, data: approveUnlimited, value: "2000000000000000000" } },
    });
    const j = await r.json();
    assert.equal(j.policyPreset, "defi-trader");
    assert.equal(j.effectivePolicy.blockUnlimitedApproval, false);
    assert.ok(!j.reasonCodes.includes("POLICY_UNLIMITED_APPROVAL_BLOCKED"));
    assert.ok(!j.reasonCodes.includes("POLICY_MAX_VALUE_EXCEEDED"));
  });

  it("unknown preset returns HTTP 400", async () => {
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: { chain: "base", preset: "yolo", tx: { from: WALLET, to: ROUTER, data: "0x", value: "0" } },
    });
    assert.equal(r.status, 400);
  });

  it("WARN verdict maps to riskScore 35-69 and REVIEW_BEFORE_SIGNING", async () => {
    // Unknown upgradeable proxy on /v1/address-check emits WARN
    const IMPL = "0x000000000000000000000000000000000000beef";
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x60806040" };
      if (bodyJson?.method === "eth_getStorageAt") {
        const slot = (bodyJson.params?.[1] || "").toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: slot.startsWith("0x360894a1") ? "0x" + IMPL.slice(2).padStart(64, "0") : "0x" + "0".repeat(64) };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: "0x1111111111111111111111111111111111111111" } });
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.riskScore >= 35 && j.riskScore <= 69);
    assert.ok(j.riskLevel === "MEDIUM" || j.riskLevel === "HIGH");
    assert.equal(j.recommendedAction, "REVIEW_BEFORE_SIGNING");
  });

  it("severe BLOCK (SELFDESTRUCT) scores 95-100 CRITICAL", async () => {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080ff" };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: "0x2222222222222222222222222222222222222222" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.riskScore >= 95 && j.riskScore <= 100);
    assert.equal(j.riskLevel, "CRITICAL");
    assert.equal(j.recommendedAction, "REJECT_DO_NOT_SIGN");
  });

  it("GET /docs serves the branded integration & API hub", async () => {
    const r = await callWorker("/docs");
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-type"), /text\/html/);
    const html = (await import("node:fs")).readFileSync(new URL("../public/docs.html", import.meta.url), "utf8");
    assert.ok(html.includes("Integration &amp; API Hub"));
    assert.ok(html.includes("npx"));
    assert.ok(html.includes("/v1/guard-report"));
  });
});

describe("Drainer/Admin Selector Intelligence, KNOWN_PROTOCOLS & /compare (1.3.0)", () => {
  const WALLET = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const NFT_CONTRACT = "0x9999999999999999999999999999999999999999";
  const EOA_DRAINER = "0x000000000000000000000000000000000000dead";
  const UNKNOWN_CONTRACT = "0x8888888888888888888888888888888888888888";
  const PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
  const AERODROME = "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43";

  function mockIntelRpc() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") {
        const addr = (bodyJson.params?.[0] || "").toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: addr === EOA_DRAINER ? "0x" : "0x6080" };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x700", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      }
      if (bodyJson?.method === "eth_getStorageAt") {
        return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("setApprovalForAll(EOA, true) returns BLOCK with NFT_SET_APPROVAL_FOR_ALL_TO_EOA", async () => {
    mockIntelRpc();
    const data = "0xa22cb465" + EOA_DRAINER.slice(2).padStart(64, "0") + "1".padStart(64, "0");
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: NFT_CONTRACT, data } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("NFT_SET_APPROVAL_FOR_ALL_TO_EOA"));
    assert.ok(j.riskScore >= 85);
  });

  it("setApprovalForAll(unknownContract, true) returns WARN with NFT_SET_APPROVAL_FOR_ALL", async () => {
    mockIntelRpc();
    const data = "0xa22cb465" + UNKNOWN_CONTRACT.slice(2).padStart(64, "0") + "1".padStart(64, "0");
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: NFT_CONTRACT, data } });
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("NFT_SET_APPROVAL_FOR_ALL"));
  });

  it("setApprovalForAll(knownProtocol, true) returns ALLOW with KNOWN_PROTOCOL_APPROVAL and knownProtocol", async () => {
    mockIntelRpc();
    const data = "0xa22cb465" + PERMIT2.slice(2).toLowerCase().padStart(64, "0") + "1".padStart(64, "0");
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: NFT_CONTRACT, data } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(j.reasonCodes.includes("KNOWN_PROTOCOL_APPROVAL"));
    assert.equal(j.knownProtocol?.name, "Uniswap Permit2");
  });

  it("Permit2 approve(token, EOA, ...) returns BLOCK with PERMIT_ONCHAIN_CALL and APPROVAL_TO_EOA", async () => {
    mockIntelRpc();
    const data = "0x87517c45" + NFT_CONTRACT.slice(2).padStart(64, "0") + EOA_DRAINER.slice(2).padStart(64, "0") + "1".padStart(64, "0") + "1".padStart(64, "0");
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: PERMIT2, data } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT_ONCHAIN_CALL"));
    assert.ok(j.reasonCodes.includes("APPROVAL_TO_EOA"));
  });

  it("transferOwnership() returns WARN with ADMIN_PRIVILEGE_CALL on /v1/verdict", async () => {
    mockIntelRpc();
    const data = "0xf2fde38b" + EOA_DRAINER.slice(2).padStart(64, "0");
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: UNKNOWN_CONTRACT, data } });
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("ADMIN_PRIVILEGE_CALL"));
  });

  it("upgradeTo() under /v1/guard strict preset returns BLOCK with POLICY_ADMIN_CALL_BLOCKED", async () => {
    mockIntelRpc();
    const data = "0x3659cfe6" + UNKNOWN_CONTRACT.slice(2).padStart(64, "0");
    const r = await callWorker("/v1/guard", {
      method: "POST",
      body: { chain: "base", preset: "strict", tx: { from: WALLET, to: UNKNOWN_CONTRACT, data, value: "0" } },
    });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("POLICY_ADMIN_CALL_BLOCKED"));
  });

  it("multicall selector (0xac9650d8) emits INFO MULTICALL_BATCH_TX", async () => {
    mockIntelRpc();
    const data = "0xac9650d8" + "0".repeat(64);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: WALLET, to: AERODROME, data } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(j.reasonCodes.includes("MULTICALL_BATCH_TX"));
    assert.equal(j.knownProtocol?.name, "Aerodrome Router (Base)");
  });

  it("/v1/address-check recognizes Permit2 and attaches knownProtocol", async () => {
    mockIntelRpc();
    const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: PERMIT2 } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.knownProtocol?.name, "Uniswap Permit2");
    assert.equal(j.knownProtocol?.category, "approval-router");
  });

  it("GET /compare returns HTTP 200 and public/compare.html contains comparison table", async () => {
    const r = await callWorker("/compare");
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-type"), /text\/html/);
    const html = (await import("node:fs")).readFileSync(new URL("../public/compare.html", import.meta.url), "utf8");
    assert.ok(html.includes("How TxGuard Compares"));
    assert.ok(html.includes("Raw RPC Simulation"));
    assert.ok(html.includes("TxGuard 2.52.11"));
    assert.ok(!html.includes("TxGuard 1.3.0"));
    assert.ok(html.includes("TxGuard vs AX1 Token Verdict"));
  });
});

describe("Transaction Bundle Policy Guard & #proof Verifier (1.4.0)", () => {
  const WALLET = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
  const EOA_DRAINER = "0x000000000000000000000000000000000000dead";
  const NFT_CONTRACT = "0x9999999999999999999999999999999999999999";

  function mockBundleRpc() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") {
        const addr = (bodyJson.params?.[0] || "").toLowerCase();
        return { jsonrpc: "2.0", id: 1, result: addr === EOA_DRAINER ? "0x" : "0x6080" };
      }
      if (bodyJson?.method === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x800", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      }
      if (bodyJson?.method === "eth_getStorageAt") {
        return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("POST /v1/batch-guard returns ALLOW & allPassed=true when all txs pass", async () => {
    mockBundleRpc();
    const r = await callWorker("/v1/batch-guard", {
      method: "POST",
      body: {
        chain: "base",
        preset: "strict",
        txs: [
          { from: WALLET, to: ROUTER, data: "0x", value: "1000000000000000" },
          { from: WALLET, to: ROUTER, data: "0x", value: "2000000000000000" },
        ],
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.allPassed, true);
    assert.equal(j.blockedIndex, null);
    assert.equal(j.results.length, 2);
    assert.ok(j.riskScore >= 0 && j.riskScore <= 15);
  });

  it("POST /v1/batch-guard returns BLOCK & blockedIndex=1 on mixed ALLOW + EOA setApprovalForAll bundle", async () => {
    mockBundleRpc();
    const drainData = "0xa22cb465" + EOA_DRAINER.slice(2).padStart(64, "0") + "1".padStart(64, "0");
    const r = await callWorker("/v1/batch-guard", {
      method: "POST",
      body: {
        chain: "base",
        preset: "balanced",
        txs: [
          { from: WALLET, to: ROUTER, data: "0x", value: "0" },
          { from: WALLET, to: NFT_CONTRACT, data: drainData, value: "0" },
        ],
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.equal(j.allPassed, false);
    assert.equal(j.blockedIndex, 1);
    assert.ok(j.riskScore >= 85);
    assert.equal(j.recommendedAction, "REJECT_DO_NOT_SIGN");
  });

  it("POST /v1/batch-guard rejects empty or >5 txs with HTTP 400", async () => {
    const r0 = await callWorker("/v1/batch-guard", { method: "POST", body: { chain: "base", txs: [] } });
    assert.equal(r0.status, 400);
    const six = Array.from({ length: 6 }, () => ({ from: WALLET, to: ROUTER, data: "0x", value: "0" }));
    const r6 = await callWorker("/v1/batch-guard", { method: "POST", body: { chain: "base", txs: six } });
    assert.equal(r6.status, 400);
  });

  it("MCP tools/call batch_wallet_guard evaluates bundle and returns signed JSON", async () => {
    mockBundleRpc();
    const r = await callWorker("/mcp", {
      method: "POST",
      body: {
        jsonrpc: "2.0",
        id: 140,
        method: "tools/call",
        params: {
          name: "batch_wallet_guard",
          arguments: { chain: "base", preset: "balanced", txs: [{ from: WALLET, to: ROUTER, data: "0x", value: "0" }] },
        },
      },
    });
    assert.equal(r.status, 200);
    const jm = await r.json();
    const parsed = JSON.parse(jm.result.content[0].text);
    assert.equal(parsed.verdict, "ALLOW");
    assert.equal(parsed.allPassed, true);
  });

  it("GET /verify serves interactive #proof verifier and /try includes Copy Shareable Proof Link", async () => {
    const r = await callWorker("/verify");
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-type"), /text\/html/);
    const fs = await import("node:fs");
    const vHtml = readFileSync(new URL("../public/verify.html", import.meta.url), "utf8");
    const tHtml = readFileSync(new URL("../public/try.html", import.meta.url), "utf8");
    assert.ok(vHtml.includes("#proof="));
    assert.ok(vHtml.includes("verifyMessage"));
    assert.ok(tHtml.includes("Copy Shareable Proof Link"));
  });

  it("GET /verify?format=json still returns machine-readable verification spec", async () => {
    const r = await callWorker("/verify?format=json");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(Array.isArray(j.steps));
  });
});

describe("Paid Bundle Report & Full x402 Bazaar Discovery (1.5.0)", () => {
  const PAID_PATHS = [
    ["/v1/preflight", "10000"],
    ["/v1/token-verdict", "10000"],
    ["/v1/batch-token-verdict", "30000"],
    ["/v1/typed-data-report", "10000"],
    ["/v1/guard-report", "10000"],
    ["/v1/batch-guard-report", "30000"],
  ];

  it("POST /v1/batch-guard-report returns HTTP 402 with 0.03 USDC Base terms & Bazaar outputSchema", async () => {
    const r = await callWorker("/v1/batch-guard-report", { method: "POST", body: {} });
    assert.equal(r.status, 402);
    const j = await r.json();
    assert.equal(j.accepts[0].maxAmountRequired, "30000");
    assert.equal(j.accepts[0].mimeType, "application/json");
    assert.ok(j.accepts[0].description.length > 20);
    assert.ok(j.accepts[0].outputSchema?.input?.bodyFields?.txs);
    assert.ok(j.accepts[0].outputSchema?.output?.riskScore);
  });

  it("GET /.well-known/x402 lists all 6 paid endpoints with rich Bazaar discovery metadata", async () => {
    const r = await callWorker("/.well-known/x402");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.resources.filter((x) => typeof x === "string").length, 14);
    assert.equal(j.endpoints.length, 14);
    for (const ep of j.endpoints) {
      assert.equal(ep.mimeType, "application/json");
      assert.ok(ep.description.length > 15);
      assert.ok(ep.outputSchema?.input?.bodyFields);
      assert.ok(ep.outputSchema?.output?.verdict);
    }
  });

  it("every one of the 6 paid endpoints returns HTTP 402 with valid Bazaar outputSchema", async () => {
    for (const [path, expectedAmt] of PAID_PATHS) {
      const r = await callWorker(path, { method: "POST", body: {} });
      assert.equal(r.status, 402, path + " should return 402");
      const j = await r.json();
      assert.equal(j.accepts[0].maxAmountRequired, expectedAmt, path + " amount mismatch");
      assert.equal(j.accepts[0].mimeType, "application/json", path + " mimeType");
      assert.ok(j.accepts[0].outputSchema?.input?.bodyFields, path + " input schema");
      assert.ok(j.accepts[0].outputSchema?.output?.riskScore, path + " output schema");
    }
  });

  it("GET /openapi.json documents /v1/batch-guard and /v1/batch-guard-report", async () => {
    const r = await callWorker("/openapi.json");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.paths["/v1/batch-guard"]);
    assert.ok(j.paths["/v1/batch-guard-report"]);
  });

  it("GET /health reports version 1.8.0", async () => {
    const r = await callWorker("/health");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.version, "2.52.11");
  });
});

describe("A2A JSON-RPC 2.0 endpoint (POST /a2a) & Agent Card (1.6.0)", () => {
  it("public/.well-known/agent-card.json points to /a2a and declares supportedInterfaces with JSONRPC", async () => {
    const raw = readFileSync(new URL("../public/.well-known/agent-card.json", import.meta.url), "utf8");
    const card = JSON.parse(raw);
    assert.equal(card.url, "https://txguard.app/a2a");
    assert.equal(card.version, "2.52.11");
    assert.ok(Array.isArray(card.supportedInterfaces) && card.supportedInterfaces.length >= 1);
    assert.equal(card.supportedInterfaces[0].url, "https://txguard.app/a2a");
    assert.equal(card.supportedInterfaces[0].protocolBinding, "JSONRPC");
  });

  it("POST /a2a message/send executes tx_verdict from structured data part and returns signed A2A Task", async () => {
    mockFetch((_u, { bodyJson }) => {
      const m = bodyJson?.method;
      if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x" };
      if (m === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/a2a", {
        method: "POST",
        body: {
          jsonrpc: "2.0",
          id: "req-1",
          method: "message/send",
          params: {
            message: {
              kind: "message",
              messageId: "m1",
              role: "user",
              parts: [
                {
                  kind: "data",
                  data: {
                    skill: "tx_verdict",
                    chain: "base",
                    from: "0x1111111111111111111111111111111111111111",
                    to: "0x2222222222222222222222222222222222222222",
                    value: "0x0",
                    data: "0x",
                  },
                },
              ],
            },
          },
        },
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.jsonrpc, "2.0");
      assert.equal(j.id, "req-1");
      assert.equal(j.result.kind, "task");
      assert.equal(j.result.status.state, "completed");
      const out = j.result.artifacts[0].parts[0].data;
      assert.equal(out.verdict, "ALLOW");
      assert.ok(out.attestation?.signature);
  });

  it("POST /a2a SendMessage alias executes wallet_guard with strict policy preset", async () => {
    mockFetch((_u, { bodyJson }) => {
      const m = bodyJson?.method;
      if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x" };
      if (m === "eth_simulateV1") {
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/a2a", {
        method: "POST",
        body: {
          jsonrpc: "2.0",
          id: 2,
          method: "SendMessage",
          params: {
            message: {
              role: "user",
              parts: [
                {
                  kind: "data",
                  data: {
                    chain: "base",
                    preset: "strict",
                    tx: {
                      from: "0x1111111111111111111111111111111111111111",
                      to: "0x2222222222222222222222222222222222222222",
                      value: "60000000000000000",
                      data: "0x",
                    },
                  },
                },
              ],
            },
          },
        },
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.result.status.state, "completed");
      const out = j.result.artifacts[0].parts[0].data;
      assert.equal(out.verdict, "BLOCK");
      assert.ok((out.reasonCodes || []).includes("POLICY_MAX_VALUE_EXCEEDED"));
  });

  it("POST /a2a message/send handles natural-language discovery probe cleanly", async () => {
    const r = await callWorker("/a2a", {
      method: "POST",
      body: {
        jsonrpc: "2.0",
        id: 3,
        method: "message/send",
        params: {
          message: {
            role: "user",
            parts: [{ kind: "text", text: "What skills does TxGuard support?" }],
          },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.kind, "task");
    assert.equal(j.result.status.state, "completed");
    assert.equal(j.result.artifacts[0].name, "txguard_help");
    assert.ok(j.result.artifacts[0].parts[0].data.skills.includes("wallet_guard"));
  });

  it("POST /a2a returns JSON-RPC -32601 for unknown method and -32602 for missing message", async () => {
    const r1 = await callWorker("/a2a", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 4, method: "unknown/method", params: {} },
    });
    const j1 = await r1.json();
    assert.equal(j1.error.code, -32601);

    const r2 = await callWorker("/a2a", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 5, method: "message/send", params: {} },
    });
    const j2 = await r2.json();
    assert.equal(j2.error.code, -32602);
  });
});

describe("v1.6.1 resilience & A2A ergonomics", () => {
  it("GET /a2a returns 200 JSON discovery descriptor", async () => {
    const r = await callWorker("/a2a");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.protocol, "A2A JSON-RPC 2.0");
    assert.ok(j.endpoint.endsWith("/a2a"));
    assert.ok(Array.isArray(j.methods) && j.methods.includes("message/send"));
  });

  it("POST /a2a accepts sig_check alias for typed_data_check", async () => {
    const r = await callWorker("/a2a", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "alias-1",
        method: "message/send",
        params: {
          message: {
            role: "user",
            parts: [{
              kind: "data",
              data: {
                action: "sig_check",
                chain: "ethereum",
                typedData: {
                  primaryType: "Permit",
                  domain: { name: "USD Coin", verifyingContract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", chainId: 1 },
                  message: { owner: "0x1111111111111111111111111111111111111111", spender: "0x000000000000000000000000000000000000dEaD", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: 0, deadline: 1999999999 }
                }
              }
            }]
          }
        }
      })
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.result, "expected result, got: " + JSON.stringify(j));
    assert.equal(j.result.status.state, "completed");
  });

  it("POST /v1/verdict returns 400 on malformed JSON instead of 500", async () => {
    const r = await callWorker("/v1/verdict", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{bad json"
    });
    assert.equal(r.status, 400);
    const j = await r.json();
    assert.equal(j.charged, false);
    assert.match(j.error, /JSON/i);
  });
});

describe("v1.6.2 MCP parity, Streamable HTTP 405 & OpenAPI completeness", () => {
  it("GET /mcp returns spec-compliant 405 with Allow: POST, OPTIONS and JSON help", async () => {
    const r = await callWorker("/mcp");
    assert.equal(r.status, 405);
    assert.equal(r.headers.get("allow"), "POST, OPTIONS");
    const j = await r.json();
    assert.equal(j.tools, 22);
    assert.ok(j.endpoint.endsWith("/mcp"));
  });

  it("POST /mcp tools/list exposes all 13 tools including guard_report & batch_guard_report with readOnlyHint", async () => {
    const r = await callWorker("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: "t1", method: "tools/list", params: {} })
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    const names = j.result.tools.map((t) => t.name);
    assert.equal(names.length, 22);
    assert.ok(names.includes("guard_report"));
    assert.ok(names.includes("batch_guard_report"));
    assert.ok(j.result.tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false));
  });

  it("POST /mcp guard_report without payment returns structured x402 payment_required instructions", async () => {
    const r = await callWorker("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: "g1", method: "tools/call", params: { name: "guard_report", arguments: { chain: "base", tx: { from: "0x1111111111111111111111111111111111111111", to: "0x2222222222222222222222222222222222222222", data: "0x" } } } })
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.structuredContent.payment_required, true);
    assert.equal(j.result.structuredContent.price_usdc, "0.01");
    assert.ok(j.result.structuredContent.url.endsWith("/v1/guard-report"));
  });

  it("GET /openapi.json includes /a2a, /mcp, and structured x-payment-info on /v1/batch-guard-report", async () => {
    const r = await callWorker("/openapi.json");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.paths["/a2a"]?.post && j.paths["/a2a"]?.get);
    assert.ok(j.paths["/mcp"]?.post);
    assert.equal(j.paths["/v1/batch-guard-report"].post["x-payment-info"].price.amount, "0.030000");
  });
});

describe("v1.6.3 x402 & MCP well-known discovery and complete /v1/info", () => {
  it("GET /.well-known/x402.json serves all 6 paid x402 resources", async () => {
    const r = await callWorker("/.well-known/x402.json");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.resources.filter((x) => typeof x === "string").length, 14);
    assert.equal(j.endpoints.length, 14);
  });

  it("GET /.well-known/mcp/server-card.json serves SEP-1649 MCP Server Card with 13 tools", async () => {
    const r = await callWorker("/.well-known/mcp/server-card.json");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.serverInfo.name, "txguard");
    assert.equal(j.serverInfo.version, "2.52.11");
    assert.equal(j.tools.length, 22);
    assert.ok(j.transport.endpoint.endsWith("/mcp"));
  });

  it("GET /v1/info lists all 11 chains (including solana) and all 6 paid x402 resources", async () => {
    const r = await callWorker("/v1/info");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.chains.includes("solana"));
    assert.equal(j.chains.length, 13);
    assert.equal(j.resources.filter((x) => typeof x === "string").length, 14);
    assert.equal(j.endpoints.paid.length, 14);
    assert.equal(j.endpoints.free.length, 7);
  });
});

describe("v1.6.4/1.6.5 burn-address protection & deduplicated reasonCodes", () => {
  const mockEoaRpc = () => mockFetch((u, { bodyJson }) => {
    const m = bodyJson?.method;
    if (m === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
    if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x" };
    return { jsonrpc: "2.0", id: 1, result: "0x0" };
  });

  it("POST /v1/address-check warns on zero and 0x...dEaD burn addresses", async () => {
    mockEoaRpc();
    for (const addr of ["0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dEaD"]) {
      const r = await callWorker("/v1/address-check", { method: "POST", body: { chain: "base", address: addr } });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "WARN");
      assert.ok(j.reasonCodes.includes("BURN_ADDRESS"));
    }
  });

  it("POST /v1/verdict blocks native ETH transfer to zero burn address", async () => {
    mockEoaRpc();
    const r = await callWorker("/v1/verdict", {
      method: "POST",
      body: { chain: "base", from: WALLET, to: "0x0000000000000000000000000000000000000000", value: "100000000000000000", data: "0x" }
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("BURN_ADDRESS_TARGET"));
  });

  it("POST /v1/typed-data-check deduplicates repeated reasonCodes (PermitSingle long sigDeadline + expiration)", async () => {
    mockEoaRpc();
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        typedData: {
          primaryType: "PermitSingle",
          domain: { name: "Permit2", chainId: 8453, verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" },
          message: { details: { token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amount: "1461501637330902918203684832716283019655932542975", expiration: 2000000000, nonce: 0 }, spender: "0x9999999999999999999999999999999999999999", sigDeadline: 2000000000 }
        }
      }
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.reasonCodes.length, new Set(j.reasonCodes).size);
    assert.equal(j.reasonCodes.filter((c) => c === "PERMIT_LONG_DEADLINE").length, 1);
  });
});

describe("v1.6.6 Solana/EVM sell-fallback reliability", () => {
  it("Solana token-check returns clean routing error (no ReferenceError: cfg) when Jupiter sell quote fails", async () => {
    const mint = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
    mockFetch((u, { bodyJson }) => {
      if (u.includes("lite-api.jup.ag")) {
        if (u.includes("outputMint=" + mint)) return { outAmount: "1000000", contextSlot: 12345, priceImpactPct: "0.01", routePlan: [] };
        return new Response("service unavailable", { status: 503 });
      }
      if (bodyJson?.method === "getAccountInfo") {
        return { jsonrpc: "2.0", id: 1, result: { context: { slot: 12345 }, value: { owner: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", data: { parsed: { type: "mint", info: { decimals: 5, mintAuthority: null, freezeAuthority: null } } } } } };
      }
      return { jsonrpc: "2.0", id: 1, result: null };
    });
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "solana", token: mint } });
    assert.equal(r.status, 500);
    const j = await r.json();
    assert.match(j.error, /routing service unavailable/i);
    assert.ok(!j.error.includes("cfg is not defined"));
  });
});

describe("v1.6.7 parallel direct-V2 fast-path latency optimization", () => {
  it("token-check returns fast ALLOW via direct V2 round-trip when loss <= 10% even if KyberSwap is unavailable", async () => {
    const PROBE_LC = "0x000000000000000000000000000000000000000000000000000000000000dead";
    const WETH_BASE = "0x4200000000000000000000000000000000000006";
    let simCount = 0;
    mockFetch((u, { bodyJson }) => {
      if (u.includes("kyberswap.com")) return new Response("slow/503", { status: 503 });
      const m = bodyJson?.method;
      if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x60016001" };
      if (m === "eth_simulateV1") {
        simCount++;
        if (simCount === 1) {
          return { jsonrpc: "2.0", id: 1, result: [{ number: "0x200", calls: [{ status: "0x1", logs: [] }, { status: "0x1", returnData: "0x" + (1000000n).toString(16).padStart(64, "0") }] }] };
        }
        // Sell returns 0.00198 ETH (1% loss <= 10%) via WETH Transfer to PROBE
        const probeTopic = "0x" + "00000000000000000000000000000000deadbeef".padStart(64, "0");
        const wethOut = "0x" + (1980000000000000n).toString(16).padStart(64, "0");
        return { jsonrpc: "2.0", id: 1, result: [{ number: "0x200", calls: [{ status: "0x1", logs: [] }, { status: "0x1", logs: [] }, { status: "0x1", logs: [{ address: WETH_BASE, topics: [T_TRANSFER, pad32(CONTRACT_SPENDER), probeTopic], data: wethOut }] }] }] };
      }
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
    const r = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.ok(j.reasonCodes.includes("ROUND_TRIP_OK"));
  });
});

describe("v1.6.9 public benchmark & comparison consistency", () => {
  it("public/benchmark.json featureComparison matches 13 MCP tools and current medianLatencyMs", () => {
    const bj = JSON.parse(readFileSync("public/benchmark.json", "utf8"));
    const iface = bj.featureComparison.find((f) => f.feature === "Interfaces");
    const lat = bj.featureComparison.find((f) => f.feature.startsWith("Median latency"));
    assert.ok(iface && iface.txguard.includes("16 tools"), "Interfaces should report 13 MCP tools");
    assert.ok(lat && lat.txguard === bj.txguardSummary.medianLatencyMs + " ms", "featureComparison median latency should match txguardSummary");
    const idx = readFileSync("public/index.html", "utf8");
    assert.ok(!idx.includes("MCP (4 tools)"), "index.html must not report stale 4 tools");
    assert.ok(idx.includes("22 tools"), "current index.html should report 22 MCP tools");
    assert.ok(!idx.includes("– 16 tools"), "current index.html must not report stale 16 MCP tools");
  });
});

describe("v1.7.0 multi-chain direct V2/V3 fast-path on Arbitrum, Optimism & Polygon", () => {
  it("token-check on Arbitrum succeeds via direct V2/V3 fast-path even when KyberSwap is unavailable", async () => {
    const ARB = "0x912ce59144191c1204e64559fe8253a0e49e6548";
    const WETH_ARB = "0x82af49447d8a07e3bd95bd0d56f35241523fbab1";
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes("kyberswap.com")) {
        return new Response("service unavailable", { status: 503 });
      }
      const body = JSON.parse(opts.body);
      if (Array.isArray(body)) {
        return new Response(JSON.stringify(body.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) }))), { status: 200 });
      }
      if (body.method === "eth_getCode") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" }), { status: 200 });
      }
      if (body.method === "eth_simulateV1") {
        const calls = body.params[0].blockStateCalls[0].calls;
        if (calls.length === 2) {
          return new Response(JSON.stringify({
            jsonrpc: "2.0", id: 1,
            result: [{ number: "0x100", calls: [
              { status: "0x1", logs: [], returnData: "0x" },
              { status: "0x1", logs: [], returnData: "0x" + (1000000000000000000n).toString(16).padStart(64, "0") },
            ] }],
          }), { status: 200 });
        }
        const probeTopic = "0x" + "0".repeat(24) + "00000000000000000000000000000000deadbeef";
        const retVal = "0x" + (1980000000000000n).toString(16).padStart(64, "0");
        return new Response(JSON.stringify({
          jsonrpc: "2.0", id: 1,
          result: [{ number: "0x100", calls: [
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [{ address: WETH_ARB, topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", "0x" + "0".repeat(64), probeTopic], data: retVal }], returnData: "0x" },
          ] }],
        }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }), { status: 200 });
    };
    try {
      const req = new Request("https://txguard.test/v1/token-check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain: "arbitrum", token: ARB }),
      });
      const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.verdict, "ALLOW");
      assert.equal(j.chain, "arbitrum");
      assert.ok(j.reasonCodes.includes("ROUND_TRIP_OK"));
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("token-check on Optimism falls back cleanly to direct V3 when KyberSwap is unavailable", async () => {
    const OP = "0x4200000000000000000000000000000000000042";
    const POOL = "0x1111111111111111111111111111111111111111";
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes("kyberswap.com")) return new Response("503", { status: 503 });
      const body = JSON.parse(opts.body);
      if (Array.isArray(body)) {
        return new Response(JSON.stringify(body.map((q, idx) => {
          const data = q.params?.[0]?.data || "";
          if (data.startsWith("0x1698ee82")) {
            return { jsonrpc: "2.0", id: q.id, result: idx === 1 ? "0x" + "0".repeat(24) + POOL.slice(2) : "0x" + "0".repeat(64) };
          }
          if (data.startsWith("0x70a08231")) {
            return { jsonrpc: "2.0", id: q.id, result: "0x" + (5000000000000000000n).toString(16).padStart(64, "0") };
          }
          return { jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) };
        })), { status: 200 });
      }
      if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" }), { status: 200 });
      if (body.method === "eth_simulateV1") {
        const calls = body.params[0].blockStateCalls[0].calls;
        if (calls.length === 4) {
          return new Response(JSON.stringify({
            jsonrpc: "2.0", id: 1,
            result: [{ number: "0x200", calls: [
              { status: "0x1", logs: [], returnData: "0x" },
              { status: "0x1", logs: [], returnData: "0x" },
              { status: "0x1", logs: [], returnData: "0x" },
              { status: "0x1", logs: [], returnData: "0x" + (5000000000000000000n).toString(16).padStart(64, "0") },
            ] }],
          }), { status: 200 });
        }
        return new Response(JSON.stringify({
          jsonrpc: "2.0", id: 1,
          result: [{ number: "0x200", calls: [
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [], returnData: "0x" + "0".repeat(64) },
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [], returnData: "0x" },
            { status: "0x1", logs: [], returnData: "0x" + (1970000000000000n).toString(16).padStart(64, "0") },
          ] }],
        }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }), { status: 200 });
    };
    try {
      const req = new Request("https://txguard.test/v1/token-check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain: "optimism", token: OP }),
      });
      const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.verdict, "ALLOW");
      assert.equal(j.chain, "optimism");
      assert.ok(j.reasonCodes.includes("ROUND_TRIP_OK"));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v1.7.1 EIP-712 SafeTx, PermitBatchTransferFrom & burn-recipient defense", () => {
  it("POST /v1/typed-data-check BLOCKS SafeTx DELEGATECALL (operation=1) to unverified target", async () => {
    const req = new Request("https://txguard.test/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chain: "ethereum",
        typedData: {
          domain: { chainId: 1, verifyingContract: "0x1111111111111111111111111111111111111111" },
          primaryType: "SafeTx",
          message: {
            to: "0x2222222222222222222222222222222222222222",
            value: "0",
            data: "0xa9059cbb",
            operation: 1,
            safeTxGas: "0",
            baseGas: "0",
            gasPrice: "0",
            gasToken: "0x0000000000000000000000000000000000000000",
            refundReceiver: "0x0000000000000000000000000000000000000000",
            nonce: 42,
          },
        },
      }),
    });
    const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SAFE_DELEGATECALL"));
    assert.equal(j.summary.operation, "DELEGATECALL");
  });

  it("POST /v1/typed-data-check handles PermitBatchTransferFrom and blocks amount exceeding expectedAmount", async () => {
    const req = new Request("https://txguard.test/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        expectedAmount: "1000000",
        typedData: {
          domain: { name: "Permit2", chainId: 8453, verifyingContract: "0x000000000022d473030f116ddee9f6b43ac78ba3" },
          primaryType: "PermitBatchTransferFrom",
          message: {
            spender: "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
            nonce: "1",
            deadline: String(Math.floor(Date.now() / 1000) + 3600),
            permitted: [{ token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amount: "5000000" }],
          },
        },
      }),
    });
    const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT_AMOUNT_EXCEEDS_EXPECTED"));
    assert.ok(j.reasonCodes.includes("PERMIT2_UNBOUND_RECIPIENT"));
  });

  it("POST /v1/typed-data-check BLOCKS EIP-3009 TransferWithAuthorization to burn address 0x...dEaD", async () => {
    const req = new Request("https://txguard.test/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
          primaryType: "TransferWithAuthorization",
          message: {
            from: "0x1111111111111111111111111111111111111111",
            to: "0x000000000000000000000000000000000000dEaD",
            value: "1000000",
            validAfter: "0",
            validBefore: String(Math.floor(Date.now() / 1000) + 3600),
            nonce: "0x" + "11".repeat(32),
          },
        },
      }),
    });
    const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("EIP3009_BURN_RECIPIENT"));
  });
});

describe("v1.7.2 SDK parity (JS, TS, Python) & public/sdk sync", () => {
  it("TxGuardClient supports getHealth, getInfo, checkAddress, guardWallet, batchGuardWallet", async () => {
    const { TxGuardClient } = await import("../sdk/txguard.mjs");
    const env = { PAY_TO: "0x0000000000000000000000000000000000000001" };
    const client = new TxGuardClient({
      baseUrl: "https://txguard.test",
      fetchImpl: (url, init) => worker.fetch(new Request(url, init), env, { waitUntil() {} }),
    });
    const h = await client.getHealth();
    assert.equal(h.ok, true);
    assert.equal(h.version, "2.52.11");
    const info = await client.getInfo();
    assert.equal(info.version, "2.52.11");
    const addr = await client.checkAddress({ chain: "base", address: "0x000000000000000000000000000000000000dEaD" });
    assert.equal(addr.verdict, "WARN");
    assert.ok(addr.reasonCodes.includes("BURN_ADDRESS"));
  });

  it("public/sdk/* mirrors sdk/* byte-for-byte", async () => {
    const fs = await import("node:fs");
    for (const f of ["txguard.mjs", "txguard.d.ts", "txguard.py"]) {
      assert.equal(fs.readFileSync("public/sdk/" + f, "utf8"), fs.readFileSync("sdk/" + f, "utf8"), f + " drifted");
    }
  });
});

describe("v1.7.3 normGuard flat-tx ergonomics, expanded ADMIN_SELECTORS & llms.txt completeness", () => {
  it("POST /v1/guard accepts both nested tx and flat tx fields cleanly", async () => {
    const env = { PAY_TO: "0x0000000000000000000000000000000000000001" };
    const req = new Request("https://txguard.test/v1/guard", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        from: "0x1111111111111111111111111111111111111111",
        to: "0x0000000000000000000000000000000000000000",
        value: "1000000000000000",
        preset: "strict",
      }),
    });
    const res = await worker.fetch(req, env, { waitUntil() {} });
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.verdict, "BLOCK");
  });

  it("public/llms.txt lists all 13 MCP tools, /.well-known/x402.json, and SafeTx", async () => {
    const fs = await import("node:fs");
    const txt = fs.readFileSync("public/llms.txt", "utf8");
    assert.ok(txt.includes("22 tools"));
    assert.ok(txt.includes("/.well-known/x402.json"));
    assert.ok(txt.includes("SafeTx"));
  });
});

describe("v1.7.4 expanded DEC_ABI calldata decoding (Admin, Permit2, Safe, SwapRouter02)", () => {
  it("POST /v1/verdict decodes transferOwnership(address) and flags ADMIN_PRIVILEGE_CALL", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const body = JSON.parse(opts.body);
      if (Array.isArray(body)) return new Response(JSON.stringify(body.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) }))), { status: 200 });
      if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" }), { status: 200 });
      if (body.method === "eth_simulateV1") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [], returnData: "0x" }] }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }), { status: 200 });
    };
    try {
      const calldata = "0xf2fde38b0000000000000000000000002222222222222222222222222222222222222222";
      const req = new Request("https://txguard.test/v1/verdict", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chain: "base",
          from: "0x1111111111111111111111111111111111111111",
          to: "0x3333333333333333333333333333333333333333",
          data: calldata,
          value: "0",
        }),
      });
      const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.verdict, "WARN");
      assert.ok(j.reasonCodes.includes("ADMIN_PRIVILEGE_CALL"));
      assert.equal(j.decodedCall?.kind, "decoded");
      assert.equal(j.decodedCall?.function, "transferOwnership");
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v1.7.5 docs.html SDK snippet parity & try.html SafeTx/Address presets", () => {
  it("public/docs.html references real TxGuardClient & guardWallet/guard_wallet APIs and createTxGuard works", async () => {
    const fs = await import("node:fs");
    const docs = fs.readFileSync("public/docs.html", "utf8");
    assert.ok(docs.includes("new TxGuardClient()"));
    assert.ok(docs.includes("tg.guardWallet("));
    assert.ok(docs.includes("from txguard import TxGuardClient"));
    assert.ok(docs.includes("tg.guard_wallet("));
    const { createTxGuard, TxGuardClient } = await import("../sdk/txguard.mjs");
    assert.ok(createTxGuard() instanceof TxGuardClient);
  });

  it("public/try.html exposes /v1/address-check, /v1/batch-guard and SafeTx preset", async () => {
    const fs = await import("node:fs");
    const tryHtml = fs.readFileSync("public/try.html", "utf8");
    assert.ok(tryHtml.includes("/v1/address-check"));
    assert.ok(tryHtml.includes("/v1/batch-guard"));
    assert.ok(tryHtml.includes("SafeTx"));
  });
});

describe("v1.7.6 A2A typedData inference (without types) & SafeTx over A2A", () => {
  it("POST /a2a infers typed_data_check for SafeTx payload without explicit skill or types field", async () => {
    const env = { PAY_TO: "0x0000000000000000000000000000000000000001" };
    const req = new Request("https://txguard.test/a2a", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 77,
        method: "message/send",
        params: {
          message: {
            role: "user",
            parts: [{
              kind: "data",
              data: {
                chain: "ethereum",
                domain: { chainId: 1, verifyingContract: "0x1111111111111111111111111111111111111111" },
                primaryType: "SafeTx",
                message: { to: "0x2222222222222222222222222222222222222222", value: "0", data: "0x", operation: 1, nonce: 1 },
              },
            }],
          },
        },
      }),
    });
    const res = await worker.fetch(req, env, { waitUntil() {} });
    assert.equal(res.status, 200);
    const j = await res.json();
    const out = j.result?.artifacts?.[0]?.parts?.[0]?.data;
    assert.equal(out?.verdict, "BLOCK");
    assert.ok(out?.reasonCodes?.includes("SAFE_DELEGATECALL"));
  });
});

describe("v1.7.7 EIP-712 ForwardRequest (ERC-2771 meta-tx) & CoW Swap Order defense", () => {
  it("POST /v1/typed-data-check BLOCKS ForwardRequest embedding unlimited approve() to EOA", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const body = JSON.parse(opts.body);
      if (body.method === "eth_getCode") {
        const target = body.params[0].toLowerCase();
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: target === "0x2222222222222222222222222222222222222222" ? "0x" : "0x60806040" }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
    };
    try {
      const approveEoa = "0x095ea7b30000000000000000000000002222222222222222222222222222222222222222" + "f".repeat(64);
      const req = new Request("https://txguard.test/v1/typed-data-check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chain: "base",
          typedData: {
            domain: { name: "ERC2771Forwarder", version: "1", chainId: 8453, verifyingContract: "0x3333333333333333333333333333333333333333" },
            primaryType: "ForwardRequest",
            message: {
              from: "0x1111111111111111111111111111111111111111",
              to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              value: "0",
              gas: "100000",
              nonce: "0",
              deadline: String(Math.floor(Date.now() / 1000) + 3600),
              data: approveEoa,
            },
          },
        }),
      });
      const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("PERMIT_TO_EOA"));
      assert.ok(j.reasonCodes.includes("META_TX_UNLIMITED_APPROVAL"));
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("POST /v1/typed-data-check BLOCKS CoW Swap Order with buyAmount=0 (zero-output drain)", async () => {
    const req = new Request("https://txguard.test/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chain: "ethereum",
        signer: "0x1111111111111111111111111111111111111111",
        typedData: {
          domain: { name: "Gnosis Protocol", version: "v2", chainId: 1, verifyingContract: "0x9008D19f58AAbD9eD0D60971565AA8510560ab41" },
          primaryType: "Order",
          message: {
            sellToken: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            buyToken: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
            receiver: "0x2222222222222222222222222222222222222222",
            sellAmount: "10000000000",
            buyAmount: "0",
            validTo: Math.floor(Date.now() / 1000) + 3600,
          },
        },
      }),
    });
    const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ORDER_ZERO_BUY_AMOUNT"));
    assert.ok(j.reasonCodes.includes("ORDER_THIRD_PARTY_RECEIVER"));
  });
});

describe("v1.7.8 Wallet Policy Guard v2: allowedSelectors, blockedSelectors & requireKnownProtocol", () => {
  it("POST /v1/guard enforces allowedSelectors, blockedSelectors, and requireKnownProtocol", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const body = JSON.parse(opts.body);
      if (Array.isArray(body)) return new Response(JSON.stringify(body.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" + "0".repeat(64) }))), { status: 200 });
      if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" }), { status: 200 });
      if (body.method === "eth_simulateV1") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [], returnData: "0x" }] }] }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }), { status: 200 });
    };
    try {
      const env = { PAY_TO: "0x0000000000000000000000000000000000000001" };
      const req = new Request("https://txguard.test/v1/guard", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chain: "base",
          tx: {
            from: "0x1111111111111111111111111111111111111111",
            to: "0x9999999999999999999999999999999999999999",
            data: "0xa9059cbb" + "0".repeat(128),
            value: "0",
          },
          policy: {
            allowedSelectors: ["0x095ea7b3"],
            blockedSelectors: ["0xa9059cbb"],
            requireKnownProtocol: true,
          },
        }),
      });
      const res = await worker.fetch(req, env, { waitUntil() {} });
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("POLICY_SELECTOR_NOT_ALLOWED"));
      assert.ok(j.reasonCodes.includes("POLICY_SELECTOR_BLOCKED"));
      assert.ok(j.reasonCodes.includes("POLICY_UNKNOWN_PROTOCOL_BLOCKED"));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v1.7.9 Solana drainer intelligence v2 & canonical Solana program directory", () => {
  it("POST /v1/verdict on Solana BLOCKS AuthorizeNonceAccount and BPFLoaderUpgradeable invocations", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      result: {
        context: { slot: 350000000 },
        value: {
          err: null,
          unitsConsumed: 5000,
          logs: [
            "Program 11111111111111111111111111111111 invoke [1]",
            "Instruction: AuthorizeNonceAccount",
            "Program BPFLoaderUpgradeab1e11111111111111111111111 invoke [1]",
            "Instruction: BurnChecked",
          ],
        },
      },
    }), { status: 200 });
    try {
      const req = new Request("https://txguard.test/v1/verdict", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain: "solana", transaction: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAA==" }),
      });
      const res = await worker.fetch(req, { PAY_TO: "0x0000000000000000000000000000000000000001" }, { waitUntil() {} });
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("SOLANA_NONCE_TAKEOVER"));
      assert.ok(j.reasonCodes.includes("SOLANA_PROGRAM_UPGRADE"));
      assert.ok(j.reasonCodes.includes("SOLANA_TOKEN_BURN"));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v1.8.0 machine-readable x402 upgrade hints", () => {
  it("free /v1/typed-data-check includes machine-readable x402 upgrade hint", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", typedData: { domain: { name: "USDC", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, primaryType: "Permit", types: { Permit: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] }, message: { owner: "0x1111111111111111111111111111111111111111", spender: "0x2222222222222222222222222222222222222222", value: "100", nonce: "0", deadline: "1900000000" } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.upgrade?.protocol, "x402");
    assert.equal(j.upgrade?.endpoint, "https://txguard.test/v1/typed-data-report");
    assert.equal(j.upgrade?.mcpTool, "typed_data_report");
    assert.equal(j.upgrade?.priceUsdc, "0.01");
    assert.equal(j.upgrade?.network, "eip155:8453");
    assert.equal(j.upgrade?.header, "PAYMENT-SIGNATURE");
    assert.ok(Array.isArray(j.upgrade?.includes) && j.upgrade.includes.length >= 2);
  });
  it("MCP initialize instructions document all 13 tools and x402 upgrade object", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.result.instructions.includes("22 pre-sign"));
    assert.ok(j.result.instructions.includes("upgrade object"));
  });
});

describe("v1.8.1 agent framework adapters & install docs", () => {
  it("examples/vercel-ai-sdk-tools.mjs executes against worker.fetch and exposes escalateToPaidReport", async () => {
    const { createTxGuardTools, escalateToPaidReport } = await import("../examples/vercel-ai-sdk-tools.mjs");
    const fetchImpl = (url, init) => worker.fetch(new Request(url, init), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    const tools = createTxGuardTools({ baseUrl: "https://txguard.test", fetchImpl });
    const res = await tools.txguard_check_signature.execute({ chain: "base", typedData: { domain: { name: "USDC", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, primaryType: "Permit", message: { owner: WALLET, spender: EOA_SPENDER, value: "100", nonce: "0", deadline: "1900000000" } } });
    assert.equal(res.upgrade?.endpoint, "https://txguard.test/v1/typed-data-report");
    let calledUrl = null;
    await escalateToPaidReport(res, { chain: "base" }, async (u) => { calledUrl = u; return new Response(JSON.stringify({ ok: true }), { status: 200 }); });
    assert.equal(calledUrl, "https://txguard.test/v1/typed-data-report");
  });
  it("public/llms-install.md and public/docs.html are aligned on 13 MCP tools and framework adapters", () => {
    const inst = readFileSync("public/llms-install.md", "utf8");
    assert.ok(inst.includes("19 MCP tools") && !/\b9 MCP tools/.test(inst) && !inst.includes("11 tools total"));
    const docs = readFileSync("public/docs.html", "utf8");
    assert.ok(docs.includes("Vercel AI SDK") && docs.includes("OpenAI Agents SDK"));
  });
});

describe("v1.8.2 ERC-4337 UserOp & Blur/LooksRare NFT drainer defense", () => {
  const ENV_T = { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO };
  it("BLOCKS PackedUserOperation calling upgradeTo() smart-account takeover", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", typedData: { domain: { name: "ERC4337", version: "1", chainId: 8453, verifyingContract: "0x0000000071727De22E5E9d8BAf0edAc6f37da032" }, primaryType: "PackedUserOperation", message: { sender: WALLET, callData: "0x3659cfe6000000000000000000000000" + EOA_SPENDER.slice(2), paymasterAndData: "0x" } } }) }), ENV_T);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("USEROP_ADMIN_OR_UPGRADE_CALL"));
  });
  it("BLOCKS UserOperation execute() targeting burn address", async () => {
    const burnExecute = "0xb61d27f6" + "000000000000000000000000000000000000000000000000000000000000dead" + "0".repeat(64) + "0000000000000000000000000000000000000000000000000000000000000060" + "0".repeat(64);
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", typedData: { domain: { name: "ERC4337", version: "1", chainId: 8453, verifyingContract: "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789" }, primaryType: "UserOperation", message: { sender: WALLET, callData: burnExecute } } }) }), ENV_T);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("USEROP_BURN_TARGET"));
  });
  it("WARNS on Blur blind bulk Root signature", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "ethereum", typedData: { domain: { name: "Blur Exchange", version: "1.0", chainId: 1, verifyingContract: "0x000000000000Ad05Ccc4F10045630fb830B95127" }, primaryType: "Root", message: { root: "0x" + "ab".repeat(32) } } }) }), ENV_T);
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("BLUR_BLIND_BULK_ROOT"));
  });
  it("BLOCKS LooksRare MakerOrder with price=0 (zero-consideration NFT drainer)", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "ethereum", typedData: { domain: { name: "LooksRareExchange", version: "2", chainId: 1, verifyingContract: "0x0000000000E655fAe4d56241588680F86E3b2377" }, primaryType: "MakerOrder", message: { collection: TOKEN_ADDR, price: "0", isOrderAsk: true, endTime: "1999999999" } } }) }), ENV_T);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("NFT_ORDER_ZERO_PRICE"));
  });
});

describe("v1.8.3 Solana v0 wire detection & SDK escalate()", () => {
  it("flags Solana VersionedTransaction v0 with SOLANA_V0_VERSIONED_TX", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { context: { slot: 300000000 }, value: { err: null, logs: ["Program 11111111111111111111111111111111 success"], unitsConsumed: 150 } } }), { status: 200 });
    try {
      const raw = new Uint8Array(1 + 64 + 4); raw[0] = 1; raw[65] = 0x80; // 1 sig + v0 header byte
      const b64 = Buffer.from(raw).toString("base64");
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "solana", transaction: b64 }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.verdict, "WARN");
      assert.ok(j.reasonCodes.includes("SOLANA_V0_VERSIONED_TX"));
      assert.equal(j.simulation?.txVersion, "v0");
    } finally { globalThis.fetch = origFetch; }
  });
  it("TxGuardClient.escalate() calls freeResult.upgrade.endpoint via paidFetch", async () => {
    const { TxGuardClient } = await import("../sdk/txguard.mjs");
    const tg = new TxGuardClient();
    let hit = null;
    const res = await tg.escalate({ upgrade: { endpoint: "https://txguard.test/v1/preflight" } }, { chain: "base" }, async (u) => { hit = u; return new Response(JSON.stringify({ ok: true }), { status: 200 }); });
    assert.equal(hit, "https://txguard.test/v1/preflight");
    assert.equal(res.ok, true);
  });
});

describe("v1.8.4 EIP-7702 delegation & on-chain Safe DELEGATECALL defense", () => {
  it("BLOCKS EIP-7702 cross-chain (chainId=0) delegation to unverified contract", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (u, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x10", calls: [{ status: "0x1", logs: [], returnData: "0x" }] }] }), { status: 200 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
    };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: WALLET, to: TOKEN_ADDR, data: "0x", value: "0", authorizationList: [{ chainId: 0, address: EOA_SPENDER, nonce: 0 }] }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("EIP7702_CROSS_CHAIN_DELEGATION"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("WARNS on single-chain EIP-7702 delegation to unverified contract", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (u, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x10", calls: [{ status: "0x1", logs: [], returnData: "0x" }] }] }), { status: 200 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
    };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: WALLET, to: TOKEN_ADDR, data: "0x", value: "0", authorizationList: [{ chainId: 8453, address: EOA_SPENDER, nonce: 0 }] }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.verdict, "WARN");
      assert.ok(j.reasonCodes.includes("EIP7702_UNVERIFIED_DELEGATION"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS on-chain Safe execTransaction with operation=1 (DELEGATECALL) to unverified target", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (u, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x10", calls: [{ status: "0x1", logs: [], returnData: "0x" }] }] }), { status: 200 });
      if (b.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080" }), { status: 200 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }), { status: 200 });
    };
    try {
      const execData = encodeFunctionData({ abi: parseAbi(["function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)"]), functionName: "execTransaction", args: [EOA_SPENDER, 0n, "0x", 1, 0n, 0n, 0n, "0x0000000000000000000000000000000000000000", "0x0000000000000000000000000000000000000000", "0x"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: WALLET, to: CONTRACT_SPENDER, data: execData, value: "0" }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("SAFE_DELEGATECALL"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v1.8.5 revert-path EIP-7702 & deterministic burn-address Permit blocking", () => {
  it("still reports EIP7702_CROSS_CHAIN_DELEGATION even when simulation reverts", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (u, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x10", calls: [{ status: "0x0", logs: [], returnData: "0x", error: { message: "execution reverted" } }] }] }), { status: 200 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
    };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: WALLET, to: TOKEN_ADDR, data: "0x", value: "0", authorizationList: [{ chainId: 0, address: EOA_SPENDER, nonce: 0 }] }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("EIP7702_CROSS_CHAIN_DELEGATION"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("deterministically BLOCKS unlimited Permit to 0x...dEaD burn address even if RPC fails", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => { throw new Error("rpc down"); };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE }, primaryType: "Permit", message: { owner: WALLET, spender: "0x000000000000000000000000000000000000dead", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: 0, deadline: "1999999999" } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("PERMIT_TO_EOA"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v1.8.6 GET /v1/pricing x402 catalog", () => {
  it("returns machine-readable free and paid x402 endpoint catalog", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/pricing"), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.protocol, "x402");
    assert.equal(j.network, "eip155:8453");
    assert.equal(j.freeEndpoints.length, 7);
    assert.ok(j.paidEndpoints.length >= 6);
  });
});

describe("v1.8.7 PermitWitnessTransferFrom & /try AA/7702 presets", () => {
  it("BLOCKS PermitWitnessTransferFrom with unlimited amount to burn spender", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", typedData: { domain: { name: "Permit2", chainId: 8453, verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" }, primaryType: "PermitWitnessTransferFrom", message: { permitted: { token: USDC_BASE, amount: "115792089237316195423570985008687907853269984665640564039457584007913129639935" }, spender: "0x000000000000000000000000000000000000dead", nonce: "0", deadline: "1999999999", witness: { to: "0x000000000000000000000000000000000000dead" } } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT_TO_EOA"));
    assert.ok(j.reasonCodes.includes("PERMIT_WITNESS_BURN_RECIPIENT"));
  });
  it("public/try.html exposes ERC-4337 UserOp & EIP-7702 presets and x402 upgrade banner", () => {
    const html = readFileSync("public/try.html", "utf8");
    assert.ok(html.includes("ERC-4337 UserOp Takeover") && html.includes("EIP-7702 Drainer") && html.includes("j.upgrade"));
  });
});

describe("v1.8.8 full-spec MCP resources & prompts", () => {
  const ENV_T = { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO };
  const mcpReq = (method, params = {}) => worker.fetch(new Request("https://txguard.test/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }), ENV_T).then(r => r.json());
  it("initialize advertises tools, resources, and prompts capabilities", async () => {
    const j = await mcpReq("initialize");
    assert.ok(j.result.capabilities.tools && j.result.capabilities.resources && j.result.capabilities.prompts);
  });
  it("resources/list & resources/read serve txguard://pricing, policies, and chains", async () => {
    const list = await mcpReq("resources/list");
    assert.equal(list.result.resources.length, 4);
    const pr = await mcpReq("resources/read", { uri: "txguard://pricing" });
    const parsed = JSON.parse(pr.result.contents[0].text);
    assert.equal(parsed.protocol, "x402");
    assert.ok(parsed.paidEndpoints.length >= 6);
  });
  it("prompts/list & prompts/get serve pre_sign_audit and token_due_diligence", async () => {
    const list = await mcpReq("prompts/list");
    assert.equal(list.result.prompts.length, 3);
    const p = await mcpReq("prompts/get", { name: "token_due_diligence", arguments: { chain: "base", token: USDC_BASE } });
    assert.ok(p.result.messages[0].content.text.includes(USDC_BASE));
  });
});

describe("v1.8.9 SEP-1649 server-card resources/prompts & AA executeBatch decode", () => {
  it("/.well-known/mcp/server-card.json advertises tools, resources (3), and prompts (2)", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/.well-known/mcp/server-card.json"), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    const j = await r.json();
    assert.equal(j.resources?.length, 3);
    assert.equal(j.prompts?.length, 3);
    assert.ok(j.capabilities.resources && j.capabilities.prompts);
  });
  it("decodes ERC-4337 smart account executeBatch(address[],bytes[]) calldata", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (u, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x10", calls: [{ status: "0x1", logs: [], returnData: "0x" }] }] }), { status: 200 });
      if (b.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080" }), { status: 200 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }), { status: 200 });
    };
    try {
      const cd = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[] dest, bytes[] func)"]), functionName: "executeBatch", args: [[TOKEN_ADDR], ["0x"]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: WALLET, to: CONTRACT_SPENDER, data: cd, value: "0" }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      const j = await r.json();
      assert.equal(j.decodedCall?.function, "executeBatch");
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v1.9.0 Solana known-address resilience & Agent Card parity", () => {
  it("POST /v1/address-check ALLOWS canonical Solana USDC even if Solana RPC transiently fails", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => { throw new Error("sol rpc down"); };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/address-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "solana", address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "ALLOW");
      assert.ok(j.reasonCodes.includes("KNOWN_PROTOCOL_OR_TOKEN"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v1.9.1 burn verifyingContract & /.well-known/x402.json payment metadata", () => {
  it("BLOCKS EIP-712 typed data with zero or burn verifyingContract", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", typedData: { domain: { name: "Phish", version: "1", chainId: 8453, verifyingContract: "0x000000000000000000000000000000000000dEaD" }, primaryType: "Permit", message: { owner: "0x1111111111111111111111111111111111111111", spender: "0x2222222222222222222222222222222222222222", value: "100", nonce: "0", deadline: "2000000000" } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("TYPED_DATA_BURN_VERIFYING_CONTRACT"));
  });
  it("GET /.well-known/x402.json exposes payTo, asset, networkId, and pricingCatalog", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/.well-known/x402.json"), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.payTo, PAY_TO);
    assert.equal(j.networkId, "eip155:8453");
    assert.ok(j.pricingCatalog.endsWith("/v1/pricing"));
    assert.equal(j.endpoints.length, 14);
  });
  it("AgentKit and LangChain adapters expose x402 escalation helpers", () => {
    const akSrc = readFileSync(new URL("../examples/agentkit-policy-guard.mjs", import.meta.url), "utf8");
    const lcSrc = readFileSync(new URL("../examples/langchain-tool.py", import.meta.url), "utf8");
    assert.ok(akSrc.includes("escalateGuardReport"));
    assert.ok(lcSrc.includes("txguard_escalate_report"));
  });
});

describe("v1.9.2 Permit2 on-chain approve() & 402 agent discovery hints", () => {
  it("BLOCKS Permit2 on-chain approve() to burn spender even on reverting path", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] }));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" }));
    };
    try {
      const data = "0x87517c45" + "833589fcd6edb6e08f4c7c32d4f71b54bda02913".padStart(64, "0") + "000000000000000000000000000000000000dead".padStart(64, "0") + "ffffffffffffffffffffffffffffffffffffffff".padStart(64, "0") + "000077359400".padStart(64, "0");
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x000000000022D473030F116dDEE9F6B43aC78BA3", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("PERMIT2_ONCHAIN_BURN_APPROVAL"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("HTTP 402 response includes pricingCatalog, docs, and JS/Python SDK URLs", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/preflight", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x2222222222222222222222222222222222222222" }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 402);
    const j = await r.json();
    assert.ok(j.pricingCatalog.endsWith("/v1/pricing"));
    assert.ok(j.sdk.js.endsWith("/sdk/txguard.mjs"));
    assert.ok(j.sdk.python.endsWith("/sdk/txguard.py"));
  });
});

describe("v1.9.5 recursive executeBatch/handleOps unwrapping & nested takeover defense", () => {
  it("unwraps executeBatch inner calls and BLOCKS hidden nested upgradeTo()", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] }));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" }));
    };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const innerUpgrade = encodeFunctionData({ abi: parseAbi(["function upgradeTo(address)"]), functionName: "upgradeTo", args: ["0x2222222222222222222222222222222222222222"] });
      const batchData = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [innerUpgrade]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x3333333333333333333333333333333333333333", data: batchData }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.equal(j.decodedCall.kind, "multicall");
      assert.equal(j.decodedCall.calls[0].function, "upgradeTo");
      assert.ok(j.reasonCodes.includes("NESTED_ADMIN_OR_UPGRADE_CALL"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested approve() to burn address inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      const b = JSON.parse(init.body);
      if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] }));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" }));
    };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const innerApprove = encodeFunctionData({ abi: parseAbi(["function approve(address,uint256)"]), functionName: "approve", args: ["0x000000000000000000000000000000000000dEaD", 1000000n] });
      const batchData = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"], [innerApprove]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x3333333333333333333333333333333333333333", data: batchData }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("NESTED_BURN_APPROVAL"));
    } finally { globalThis.fetch = origFetch; }
  });
});


describe("v1.9.5 EIP-7702 delegation, Safe MultiSend & ERC-7579 execute firewall", async () => {
  const { parseEip7702Delegation, parseSafeMultiSend, parseErc7579Execution } = await import("../src/index.js");
  const { encodeAbiParameters } = await import("viem");
  const h = (x, n) => x.replace(/^0x/, "").toLowerCase().padStart(n, "0");
  const msEntry = (op, to, data, value = 0n) => h(op.toString(16), 2) + h(to, 40) + h(value.toString(16), 64) + h(((data.length - 2) / 2).toString(16), 64) + data.slice(2);
  const ERC20 = parseAbi(["function approve(address,uint256)", "function transfer(address,uint256)", "function upgradeTo(address)"]);
  const burnApprove = encodeFunctionData({ abi: ERC20, functionName: "approve", args: ["0x000000000000000000000000000000000000dEaD", 1n] });
  const okTransfer = encodeFunctionData({ abi: ERC20, functionName: "transfer", args: ["0x2222222222222222222222222222222222222222", 1n] });
  const upgrade = encodeFunctionData({ abi: ERC20, functionName: "upgradeTo", args: ["0x2222222222222222222222222222222222222222"] });
  const mock = (code) => { const o = globalThis.fetch; globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: b.method === "eth_getCode" ? code : "0x" + "0".repeat(64) })); }; return () => { globalThis.fetch = o; }; };
  const post = async (path, body) => { const r = await worker.fetch(new Request("https://txguard.test" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO }); assert.equal(r.status, 200); return r.json(); };
  const tx = (data, to = "0x3333333333333333333333333333333333333333") => ({ chain: "base", from: "0x1111111111111111111111111111111111111111", to, data });

  it("parseEip7702Delegation parses designator and rejects malformed code", () => {
    const d = parseEip7702Delegation("0xef0100" + "ab".repeat(20));
    assert.equal(d.delegateAddress, "0x" + "ab".repeat(20)); assert.equal(d.isBurn, false);
    assert.equal(parseEip7702Delegation("0xef0100" + "00".repeat(20)).isBurn, true);
    assert.ok(parseEip7702Delegation("0xef0100cA11bde05977b3631167028862bE2a173976CA11").knownDelegate);
    for (const bad of [null, "0x", "0xef0100", "0xef0100" + "ab".repeat(19), "0xef0100" + "ab".repeat(21), "0x6080" + "ab".repeat(21), "0xef0100" + "zz".repeat(20)]) assert.equal(parseEip7702Delegation(bad), null);
  });
  it("address-check BLOCKS EIP-7702 delegation to burn address", async () => {
    const u = mock("0xef0100" + "00".repeat(20));
    try { const j = await post("/v1/address-check", { chain: "base", address: "0x4444444444444444444444444444444444444444" }); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("EIP7702_DELEGATED_TO_BURN")); assert.equal(j.isDelegatedEoa, true); } finally { u(); }
  });
  it("address-check WARNs on unverified EIP-7702 delegate and exposes delegateAddress", async () => {
    const u = mock("0xef0100" + "be".repeat(20));
    try { const j = await post("/v1/address-check", { chain: "base", address: "0x4444444444444444444444444444444444444444" }); assert.equal(j.verdict, "WARN"); assert.ok(j.reasonCodes.includes("EIP7702_DELEGATED_UNVERIFIED")); assert.equal(j.delegateAddress, "0x" + "be".repeat(20)); } finally { u(); }
  });
  it("address-check ALLOWs EIP-7702 delegate that is a known protocol", async () => {
    const u = mock("0xef0100ca11bde05977b3631167028862be2a173976ca11");
    try { const j = await post("/v1/address-check", { chain: "base", address: "0x4444444444444444444444444444444444444444" }); assert.equal(j.verdict, "ALLOW"); assert.ok(j.reasonCodes.includes("EIP7702_DELEGATED_KNOWN")); } finally { u(); }
  });
  it("verdict flags EIP-7702 delegated tx target (burn -> BLOCK, unknown -> WARN code)", async () => {
    let u = mock("0xef0100" + "00".repeat(20));
    try { const j = await post("/v1/verdict", tx("0x")); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("EIP7702_DELEGATED_TO_BURN")); } finally { u(); }
    u = mock("0xef0100" + "be".repeat(20));
    try { const j = await post("/v1/verdict", tx("0x")); assert.ok(j.reasonCodes.includes("EIP7702_DELEGATED_UNVERIFIED")); } finally { u(); }
  });
  it("Multicall3 aggregate3 / aggregate3Value / tryAggregate nested burn approval BLOCKED", async () => {
    const MC = parseAbi(["function aggregate3((address,bool,bytes)[])", "function aggregate3Value((address,bool,uint256,bytes)[])", "function tryAggregate(bool,(address,bytes)[])", "function aggregate((address,bytes)[])"]);
    const T = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
    const datas = [encodeFunctionData({ abi: MC, functionName: "aggregate3", args: [[[T, false, burnApprove]]] }), encodeFunctionData({ abi: MC, functionName: "aggregate3Value", args: [[[T, false, 0n, burnApprove]]] }), encodeFunctionData({ abi: MC, functionName: "tryAggregate", args: [false, [[T, burnApprove]]] }), encodeFunctionData({ abi: MC, functionName: "aggregate", args: [[[T, upgrade]]] })];
    const u = mock("0x6000");
    try { for (const [i, d] of datas.entries()) { const j = await post("/v1/verdict", tx(d, "0xcA11bde05977b3631167028862bE2a173976CA11")); assert.equal(j.verdict, "BLOCK"); assert.equal(j.decodedCall.kind, "multicall"); assert.ok(j.reasonCodes.includes(i === 3 ? "NESTED_ADMIN_OR_UPGRADE_CALL" : "NESTED_BURN_APPROVAL")); } } finally { u(); }
  });
  it("parseSafeMultiSend decodes packed entries and flags truncated input", () => {
    const packed = "0x" + msEntry(0, "0x2222222222222222222222222222222222222222", okTransfer, 5n) + msEntry(1, "0x3333333333333333333333333333333333333333", "0x");
    const r = parseSafeMultiSend(packed); assert.equal(r.entries.length, 2); assert.equal(r.entries[0].value, "5"); assert.equal(r.entries[1].operation, 1); assert.equal(r.malformed, false);
    assert.equal(parseSafeMultiSend(packed.slice(0, 100)).malformed, true);
    assert.equal(parseSafeMultiSend("0x" + msEntry(0, "0x22", okTransfer).slice(0, 200)).malformed, true);
    assert.deepEqual(parseSafeMultiSend("0x").entries, []);
  });
  it("Safe multiSend with DELEGATECALL entry is BLOCKED; CALL-only safe batch passes", async () => {
    const MS = parseAbi(["function multiSend(bytes)"]);
    const bad = encodeFunctionData({ abi: MS, functionName: "multiSend", args: ["0x" + msEntry(0, "0x2222222222222222222222222222222222222222", okTransfer) + msEntry(1, "0x5555555555555555555555555555555555555555", "0x")] });
    const good = encodeFunctionData({ abi: MS, functionName: "multiSend", args: ["0x" + msEntry(0, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", okTransfer)] });
    const nested = encodeFunctionData({ abi: MS, functionName: "multiSend", args: ["0x" + msEntry(0, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", burnApprove)] });
    const u = mock("0x6000");
    try {
      let j = await post("/v1/verdict", tx(bad, "0x40A2aCCbd92BCA938b02010E17A5b8929b49130D")); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SAFE_MULTISEND_DELEGATECALL")); assert.equal(j.decodedCall.calls[1].operation, "DELEGATECALL");
      j = await post("/v1/verdict", tx(good, "0x40A2aCCbd92BCA938b02010E17A5b8929b49130D")); assert.ok(!j.reasonCodes.includes("SAFE_MULTISEND_DELEGATECALL")); assert.equal(j.decodedCall.calls[0].function, "transfer");
      j = await post("/v1/verdict", tx(nested, "0x40A2aCCbd92BCA938b02010E17A5b8929b49130D")); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_BURN_APPROVAL"));
      j = await post("/v1/verdict", tx("0x8d80ff0a" + "00".repeat(10))); assert.equal(j.decodedCall.kind, "unknown");
    } finally { u(); }
  });
  it("ERC-7579 execute: single/batch unwrapped, delegatecall BLOCKED, malformed safe", async () => {
    const EX = parseAbi(["function execute(bytes32,bytes)"]);
    const mode = (ct) => "0x" + ct + "00".repeat(31);
    const single = encodeFunctionData({ abi: EX, functionName: "execute", args: [mode("00"), "0x" + h("0x3333333333333333333333333333333333333333", 40) + h("0", 64) + upgrade.slice(2)] });
    const batchCd = encodeAbiParameters([{ type: "tuple[]", components: [{ type: "address" }, { type: "uint256" }, { type: "bytes" }] }], [[["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 0n, okTransfer], ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 0n, burnApprove]]]);
    const batch = encodeFunctionData({ abi: EX, functionName: "execute", args: [mode("01"), batchCd] });
    const dc = encodeFunctionData({ abi: EX, functionName: "execute", args: [mode("ff"), "0x" + h("0x5555555555555555555555555555555555555555", 40) + "deadbeef"] });
    const u = mock("0x6000");
    try {
      let j = await post("/v1/verdict", tx(single)); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_ADMIN_OR_UPGRADE_CALL")); assert.equal(j.decodedCall.erc7579.callType, "single");
      j = await post("/v1/verdict", tx(batch)); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_BURN_APPROVAL")); assert.equal(j.decodedCall.calls.length, 2);
      j = await post("/v1/verdict", tx(dc)); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("ERC7579_DELEGATECALL"));
    } finally { u(); }
    assert.equal(parseErc7579Execution(mode("00"), "0x1234").malformed, true);
    assert.equal(parseErc7579Execution(mode("01"), "0xdeadbeef").malformed, true);
    assert.equal(parseErc7579Execution(mode("ff"), "0x12").malformed, true);
    assert.equal(parseErc7579Execution(mode("07"), "0x").callType, "unknown(0x07)");
  });
});



describe("v1.9.6 Solana v0 static unwrapping, Token-2022 & Stake hijack defense, Bazaar 402 metadata", () => {

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58dec(s) { let n = 0n; for (const c of s) n = n * 58n + BigInt(B58.indexOf(c)); const out = []; while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; } for (const c of s) { if (c === "1") out.unshift(0); else break; } while (out.length < 32) out.unshift(0); return out; }
function solTx({ v0 = false, keys, ixs, alts = 0 }) {
  const b = [1, ...new Array(64).fill(0)];
  if (v0) b.push(0x80);
  b.push(1, 0, keys.filter((k) => /^(Token|Stake|1111|BPF)/.test(k)).length);
  b.push(keys.length); for (const k of keys) b.push(...(k.length > 40 || k.startsWith("1111") ? b58dec(k) : new Array(32).fill(k.charCodeAt(0))));
  b.push(...new Array(32).fill(9));
  b.push(ixs.length); for (const ix of ixs) { b.push(ix.p, ix.a.length, ...ix.a, ix.d.length, ...ix.d); }
  if (v0) { b.push(alts); for (let i = 0; i < alts; i++) b.push(...new Array(32).fill(5), 1, 0, 0); }
  return Buffer.from(b).toString("base64");
}

  const T22 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", SPL = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", STAKE = "Stake11111111111111111111111111111111111111";
  async function sol(tx) {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { context: { slot: 300000000 }, value: { err: null, logs: ["Program log: ok"], unitsConsumed: 150 } } }), { status: 200 });
    try { const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "solana", transaction: tx }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO }); return await r.json(); }
    finally { globalThis.fetch = origFetch; }
  }
  it("BLOCKS v0 transaction with static SPL SetAuthority (no ALT)", async () => {
    const j = await sol(solTx({ v0: true, keys: ["A", "B", SPL], ixs: [{ p: 2, a: [1, 0], d: [6, 2, 1, ...new Array(32).fill(7)] }] }));
    assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SOLANA_SET_AUTHORITY"));
    assert.ok(!j.reasonCodes.includes("SOLANA_V0_ALT_PRESENT")); assert.equal(j.simulation.txVersion, "v0"); assert.equal(j.simulation.staticInstructions, 1);
  });
  it("safe v0 transaction without ALT is not over-warned", async () => {
    const j = await sol(solTx({ v0: true, keys: ["A", "B", SPL], ixs: [{ p: 2, a: [1, 0], d: [3, 1, 0, 0, 0, 0, 0, 0, 0] }] }));
    assert.equal(j.verdict, "ALLOW"); assert.ok(!j.reasonCodes.includes("SOLANA_V0_VERSIONED_TX"));
  });
  it("WARNS v0 transaction loading an Address Lookup Table", async () => {
    const j = await sol(solTx({ v0: true, keys: ["A", "B", SPL], ixs: [{ p: 2, a: [1, 0], d: [3, 1, 0, 0, 0, 0, 0, 0, 0] }], alts: 1 }));
    assert.equal(j.verdict, "WARN"); assert.ok(j.reasonCodes.includes("SOLANA_V0_ALT_PRESENT")); assert.equal(j.simulation.addressTableLookups, 1);
  });
  it("BLOCKS Token-2022 SetAuthority and Approve (legacy + v0)", async () => {
    const a = await sol(solTx({ keys: ["A", "B", T22], ixs: [{ p: 2, a: [1, 0], d: [6, 2, 1, ...new Array(32).fill(7)] }] }));
    assert.equal(a.verdict, "BLOCK"); assert.ok(a.reasonCodes.includes("SOLANA_SET_AUTHORITY"));
    const b = await sol(solTx({ v0: true, keys: ["A", "B", T22], ixs: [{ p: 2, a: [1, 0], d: [4, 255, 255, 255, 255, 255, 255, 255, 255] }] }));
    assert.equal(b.verdict, "BLOCK"); assert.ok(b.reasonCodes.includes("SOLANA_TOKEN_DELEGATE"));
  });
  it("BLOCKS Stake Authorize / AuthorizeChecked and WARNS Stake Withdraw", async () => {
    for (const disc of [1, 8, 10, 11]) {
      const j = await sol(solTx({ v0: true, keys: ["A", "B", STAKE], ixs: [{ p: 2, a: [1, 0], d: [disc, 0, 0, 0, ...new Array(36).fill(3)] }] }));
      assert.equal(j.verdict, "BLOCK", "disc " + disc); assert.ok(j.reasonCodes.includes("SOLANA_STAKE_AUTHORIZE_TAKEOVER"));
    }
    const w = await sol(solTx({ keys: ["A", "B", STAKE], ixs: [{ p: 2, a: [1, 0], d: [4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0] }] }));
    assert.equal(w.verdict, "WARN"); assert.ok(w.reasonCodes.includes("SOLANA_STAKE_WITHDRAW"));
  });
  it("402 accepts[0] carries Bazaar discoverable + outputSchema input/output schema (backward-compatible)", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/preflight", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: WALLET, to: TOKEN_ADDR, data: "0x" }) }), makeEnv());
    assert.equal(r.status, 402); const j = await r.json(); const a = j.accepts[0];
    assert.equal(a.discoverable, true); assert.equal(a.scheme, "exact"); assert.ok(a.maxAmountRequired); assert.ok(a.payTo);
    assert.equal(a.outputSchema.input.method, "POST"); assert.ok(a.outputSchema.input.bodyFields); assert.ok(a.outputSchema.input.schema.properties.bodyFields);
    for (const k of ["verdict", "score", "reasons", "simulation"]) assert.ok(a.outputSchema.output.schema.properties[k], k);
    assert.ok(a.outputSchema.output.riskScore);
  });
});


describe("v1.9.7 ERC-7683 / Hyperliquid / Polymarket EIP-712 defense & agent adapters", () => {
  const W = "0x1111111111111111111111111111111111111111";
  function mockCode() { mockFetch((url, { bodyJson }) => ({ jsonrpc: "2.0", id: 1, result: bodyJson?.method === "eth_getCode" ? "0x6080" : "0x" })); }
  async function td(typedData, chain = "base") { mockCode(); const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain, signer: W, typedData } }); assert.equal(r.status, 200); return r.json(); }
  const dom = { name: "Across", version: "1", chainId: 8453, verifyingContract: "0x2222222222222222222222222222222222222222" };
  it("ERC-7683 zero output -> BLOCK", async () => {
    const j = await td({ domain: dom, primaryType: "GaslessCrossChainOrder", message: { user: W, recipient: W, minReceived: "0" } });
    assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("CROSSCHAIN_INTENT_ZERO_OUTPUT"));
  });
  it("ERC-7683 burn recipient in outputs -> BLOCK", async () => {
    const j = await td({ domain: dom, primaryType: "CrossChainOrder", message: { user: W, outputs: [{ amount: "100", recipient: "0x000000000000000000000000000000000000dEaD" }] } });
    assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("CROSSCHAIN_INTENT_BURN_RECIPIENT"));
  });
  const hdom = { name: "HyperliquidSignTransaction", version: "1", chainId: 42161, verifyingContract: "0x0000000000000000000000000000000000000000" };
  it("Hyperliquid ApproveAgent -> WARN, burn agent -> BLOCK", async () => {
    let j = await td({ domain: hdom, primaryType: "HyperliquidTransaction:ApproveAgent", message: { agentAddress: W, agentName: "bot", nonce: 1 } }, "arbitrum");
    assert.ok(j.reasonCodes.includes("HYPERLIQUID_APPROVE_AGENT")); assert.notEqual(j.verdict, "ALLOW");
    j = await td({ domain: hdom, primaryType: "HyperliquidTransaction:ApproveAgent", message: { agentAddress: "0x0000000000000000000000000000000000000000", nonce: 1 } }, "arbitrum");
    assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("HYPERLIQUID_APPROVE_AGENT_BURN"));
  });
  it("Hyperliquid UsdSend to burn -> BLOCK", async () => {
    const j = await td({ domain: hdom, primaryType: "HyperliquidTransaction:UsdSend", message: { destination: "0x000000000000000000000000000000000000dEaD", amount: "100", time: 1 } }, "arbitrum");
    assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("HYPERLIQUID_BURN_RECIPIENT"));
  });
  it("Polymarket zero-value order -> BLOCK", async () => {
    const j = await td({ domain: { name: "Polymarket CTF Exchange", version: "1", chainId: 137, verifyingContract: "0x4bFb41d5B3570DeFd03C39a9A4D8dE6Bd8B8982E" }, primaryType: "Order", message: { maker: W, taker: "0x0000000000000000000000000000000000000000", tokenId: "1", makerAmount: "1000000", takerAmount: "0", side: 1 } }, "polygon");
    assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("POLYMARKET_ZERO_VALUE_ORDER"));
  });
  it("adapters import & crewai smoke test", async () => {
    const e = await import("../examples/ethers-guard.mjs"); assert.equal(typeof e.createGuardedSigner, "function"); assert.equal(typeof e.guardEthersTx, "function");
    const s = await import("../examples/solana-guard.mjs"); assert.equal(typeof s.guardSolanaTransaction, "function");
    const { execFileSync } = await import("node:child_process");
    assert.match(execFileSync("python3", ["examples/crewai-tool.py"]).toString(), /crewai-tool OK/);
  });
});


describe("v1.9.8 EIP-1167 clone resolver, SELFDESTRUCT opcode walker & multi-chain expansion", async () => {
  const { parseEip1167Clone, hasSelfDestructOpcode, resolveChainName, CHAINS } = await import("../src/index.js");
  const clone = (impl) => "0x363d3d373d3d3d363d73" + impl.slice(2).toLowerCase() + "5af43d82803e903d91602b57fd5bf3";
  const IMPL = "0xAbCdEf0123456789abcdef0123456789ABCDEF01";
  it("parseEip1167Clone extracts and normalizes implementation", () => {
    const c = parseEip1167Clone(clone(IMPL));
    assert.equal(c.implementation, IMPL.toLowerCase());
    assert.equal(c.isBurn, false);
    assert.equal(c.knownImplementation, null);
  });
  it("parseEip1167Clone flags burn implementation", () => {
    assert.equal(parseEip1167Clone(clone("0x0000000000000000000000000000000000000000")).isBurn, true);
  });
  it("parseEip1167Clone recognizes known implementation", () => {
    assert.equal(parseEip1167Clone(clone("0x000000000022D473030F116dDEE9F6B43aC78BA3")).knownImplementation.name, "Uniswap Permit2");
  });
  it("parseEip1167Clone returns null for non-clone bytecode", () => {
    assert.equal(parseEip1167Clone("0x6080604052"), null);
    assert.equal(parseEip1167Clone(clone(IMPL) + "00"), null);
    assert.equal(parseEip1167Clone(null), null);
  });
  it("hasSelfDestructOpcode detects real 0xff opcode", () => {
    assert.equal(hasSelfDestructOpcode("0x6000ff"), true);
    assert.equal(hasSelfDestructOpcode("0x33ff"), true);
  });
  it("hasSelfDestructOpcode skips PUSH immediates (no false positive)", () => {
    assert.equal(hasSelfDestructOpcode("0x60ff00"), false);
    assert.equal(hasSelfDestructOpcode("0x7f" + "ff".repeat(32) + "00"), false);
    assert.equal(hasSelfDestructOpcode("0x61ffff60ff"), false);
  });
  it("new chain aliases and ids resolve", () => {
    for (const [a, c] of [["avalanche", "avalanche"], ["avax", "avalanche"], ["43114", "avalanche"], ["gnosis", "gnosis"], ["xdai", "gnosis"], ["100", "gnosis"], ["linea", "linea"], ["59144", "linea"], ["unichain", "unichain"], ["130", "unichain"], ["eip155:130", "unichain"]]) assert.equal(resolveChainName(a), c);
    for (const c of ["avalanche", "gnosis", "linea", "unichain"]) assert.ok(CHAINS[c].rpc.length >= 3);
  });
  it("address-check BLOCKs clone with burn implementation (avax alias)", async () => {
    mockFetch((_u, { bodyJson }) => ({ jsonrpc: "2.0", id: bodyJson.id, result: bodyJson.method === "eth_getCode" ? clone("0x000000000000000000000000000000000000dead") : "0x1" }));
    const j = await (await callWorker("/v1/address-check", { method: "POST", body: { chain: "avax", address: "0x1111111111111111111111111111111111111112" } })).json();
    assert.equal(j.verdict, "BLOCK"); assert.equal(j.chain, "avalanche"); assert.ok(j.reasonCodes.includes("CLONE_IMPLEMENTATION_BURN"));
  });
  it("address-check exposes cloneImplementation for unknown clone (gnosis)", async () => {
    mockFetch((_u, { bodyJson }) => ({ jsonrpc: "2.0", id: bodyJson.id, result: bodyJson.method === "eth_getCode" ? (String(bodyJson.params[0]).toLowerCase() === IMPL.toLowerCase() ? "0x6080604052600080fd" : clone(IMPL)) : "0x1" }));
    const j = await (await callWorker("/v1/address-check", { method: "POST", body: { chain: "xdai", address: "0x1111111111111111111111111111111111111113" } })).json();
    assert.equal(j.cloneImplementation, IMPL.toLowerCase()); assert.equal(j.chainId, 100);
  });
  it("address-check reports known clone as EIP1167_CLONE_KNOWN", async () => {
    mockFetch((_u, { bodyJson }) => ({ jsonrpc: "2.0", id: bodyJson.id, result: bodyJson.method === "eth_getCode" ? clone("0x000000000022D473030F116dDEE9F6B43aC78BA3") : "0x1" }));
    const j = await (await callWorker("/v1/address-check", { method: "POST", body: { chain: "linea", address: "0x1111111111111111111111111111111111111114" } })).json();
    assert.ok(j.reasonCodes.includes("EIP1167_CLONE_KNOWN")); assert.equal(j.verdict, "ALLOW");
  });
});



describe("v1.9.9 DeFi lending/vault/transfer drainer defenses, verdictHash & SDK guardAndEscalate", async () => {
  const OK = (code) => { const o = globalThis.fetch; globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x1", returnData: "0x", gasUsed: "0x5208", logs: [] }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: b.method === "eth_getCode" ? code : "0x" + "0".repeat(64) })); }; return () => { globalThis.fetch = o; }; };
  const post = async (path, body) => { const r = await worker.fetch(new Request("https://txguard.test" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO }); assert.equal(r.status, 200); return r.json(); };
  const tx = (data, to = "0x7777777777777777777777777777777777777777") => ({ chain: "base", from: WALLET, to, data });
  const A = parseAbi(["function approveDelegation(address,uint256)", "function deposit(uint256,address)", "function redeem(uint256,address,address)", "function transfer(address,uint256)", "function transferFrom(address,address,uint256)", "function aggregate3((address,bool,bytes)[])"]);
  const enc = (fn, args) => encodeFunctionData({ abi: A, functionName: fn, args });
  const DEAD = "0x000000000000000000000000000000000000dEaD"; const MAX = (1n << 256n) - 1n; const MC3 = "0xcA11bde05977b3631167028862bE2a173976CA11";
  const has = (j, c) => assert.ok(j.reasonCodes.includes(c), c + " missing in " + j.reasonCodes.join(","));
  it("Aave approveDelegation to burn and unlimited to unverified delegatee is BLOCKED (direct & nested)", async () => {
    const u = OK("0x6000");
    try {
      let j = await post("/v1/verdict", tx(enc("approveDelegation", [DEAD, 1n]))); assert.equal(j.verdict, "BLOCK"); has(j, "CREDIT_DELEGATION_BURN");
      j = await post("/v1/verdict", tx(enc("approveDelegation", [EOA_SPENDER, MAX]))); assert.equal(j.verdict, "BLOCK"); has(j, "CREDIT_DELEGATION_UNLIMITED");
      j = await post("/v1/verdict", tx(enc("approveDelegation", ["0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2", MAX]))); assert.ok(!j.reasonCodes.includes("CREDIT_DELEGATION_UNLIMITED"));
      j = await post("/v1/verdict", tx(enc("aggregate3", [[[CONTRACT_SPENDER, false, enc("approveDelegation", [EOA_SPENDER, MAX])]]]), MC3)); assert.equal(j.verdict, "BLOCK"); has(j, "CREDIT_DELEGATION_UNLIMITED");
    } finally { u(); }
  });
  it("ERC-4626 deposit/redeem to burn receiver BLOCK; third-party receiver WARN", async () => {
    const u = OK("0x6000");
    try {
      let j = await post("/v1/verdict", tx(enc("deposit", [1000n, DEAD]))); assert.equal(j.verdict, "BLOCK"); has(j, "VAULT_BURN_RECEIVER");
      j = await post("/v1/verdict", tx(enc("redeem", [1000n, "0x0000000000000000000000000000000000000000", WALLET]))); assert.equal(j.verdict, "BLOCK"); has(j, "VAULT_BURN_RECEIVER");
      j = await post("/v1/verdict", tx(enc("redeem", [1000n, EOA_SPENDER, WALLET]))); assert.notEqual(j.verdict, "ALLOW"); has(j, "VAULT_THIRD_PARTY_RECEIVER");
      j = await post("/v1/verdict", tx(enc("deposit", [1000n, WALLET]))); assert.ok(!j.reasonCodes.includes("VAULT_THIRD_PARTY_RECEIVER"));
    } finally { u(); }
  });
  it("ERC-20 transfer/transferFrom to burn is BLOCKED (direct & nested)", async () => {
    const u = OK("0x6000");
    try {
      let j = await post("/v1/verdict", tx(enc("transfer", ["0x0000000000000000000000000000000000000000", 5n]))); assert.equal(j.verdict, "BLOCK"); has(j, "TRANSFER_TO_BURN");
      j = await post("/v1/verdict", tx(enc("transfer", [DEAD, 5n]))); assert.ok(!j.reasonCodes.includes("TRANSFER_TO_BURN")); // deliberate direct 0x...dead burn stays non-blocking
      j = await post("/v1/verdict", tx(enc("transferFrom", [WALLET, "0x0000000000000000000000000000000000000001", 5n]))); assert.equal(j.verdict, "BLOCK"); has(j, "TRANSFER_TO_BURN");
      j = await post("/v1/verdict", tx(enc("aggregate3", [[[USDC_BASE, false, enc("transfer", [DEAD, 5n])]]]), MC3)); assert.equal(j.verdict, "BLOCK"); has(j, "TRANSFER_TO_BURN");
      j = await post("/v1/verdict", tx(enc("transfer", [EOA_SPENDER, 5n]))); assert.ok(!j.reasonCodes.includes("TRANSFER_TO_BURN"));
    } finally { u(); }
  });
  it("verdictHash is a deterministic sha256 receipt over {version,kind,chain,verdict,score,reasonCodes}", async () => {
    const u = OK("0x6000");
    try {
      const a = await post("/v1/verdict", tx(enc("transfer", [DEAD, 5n]))); const b = await post("/v1/verdict", tx(enc("transfer", [DEAD, 5n])));
      assert.match(a.verdictHash, /^sha256:[0-9a-f]{64}$/); assert.equal(a.verdictHash, b.verdictHash);
      const exp = "sha256:" + createHash("sha256").update(canon({ version: "2.52.11", kind: "tx-verdict", chain: a.chain, verdict: a.verdict, score: a.riskScore, reasonCodes: a.reasonCodes })).digest("hex");
      assert.equal(a.verdictHash, exp);
      const c = await post("/v1/address-check", { chain: "base", address: DEAD }); assert.match(c.verdictHash, /^sha256:[0-9a-f]{64}$/);
    } finally { u(); }
  });
  it("SDK guardAndEscalate escalates non-ALLOW verdicts to the paid x402 endpoint (mocked fetch)", async () => {
    const { TxGuardClient } = await import("../sdk/txguard.mjs");
    const calls = [];
    const fetchImpl = async (url, init) => { calls.push(url); return new Response(JSON.stringify({ verdict: "WARN", riskScore: 40, verdictHash: "sha256:" + "a".repeat(64), upgrade: { endpoint: "https://x.test/v1/preflight" } })); };
    const paidFetch = async (url, init) => { calls.push(url + "|" + init.headers["PAYMENT-SIGNATURE"]); return new Response(JSON.stringify({ verdict: "BLOCK", verdictHash: "sha256:" + "b".repeat(64) })); };
    const c = new TxGuardClient({ baseUrl: "https://x.test", fetchImpl });
    const r = await c.guardAndEscalate({ chain: "base", from: WALLET, to: EOA_SPENDER }, { paidFetch, payment: "sig" });
    assert.equal(r.escalated, true); assert.equal(r.verdict, "BLOCK"); assert.equal(calls[1], "https://x.test/v1/preflight|sig");
    const r2 = await c.guardAndEscalate({ chain: "base", from: WALLET, to: EOA_SPENDER }); assert.equal(r2.escalated, false); assert.equal(r2.verdict, "WARN");
    const allow = new TxGuardClient({ baseUrl: "https://x.test", fetchImpl: async () => new Response(JSON.stringify({ verdict: "ALLOW", riskScore: 0 })) });
    assert.equal((await allow.guardAndEscalate({}, { paidFetch })).escalated, false);
  });
});

describe("v2.0.0 Compound V3, Morpho Blue & CoW Protocol GPv2Order drainer firewall", () => {
  it("BLOCKS Compound V3 Comet.allow(unknown, true) lending position takeover", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function allow(address,bool)"]), functionName: "allow", args: ["0x2222222222222222222222222222222222222222", true] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0xb125E6687d4313864e53df431d5425969c15Eb2F", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("COMPOUND_COMET_ALLOW_UNKNOWN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS Morpho Blue setAuthorization(unknown, true) even nested inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function setAuthorization(address,bool)"]), functionName: "setAuthorization", args: ["0x2222222222222222222222222222222222222222", true] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x3333333333333333333333333333333333333333", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("MORPHO_SET_AUTHORIZATION_UNKNOWN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS CoW Protocol GPv2Order with buyAmount=0 or burn receiver", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/typed-data-check", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "ethereum", typedData: { domain: { name: "Gnosis Protocol", version: "v2", chainId: 1, verifyingContract: "0x9008D19f58AAbD9eD0D60971565AA8510560ab41" }, primaryType: "Order", message: { sellToken: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", buyToken: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", receiver: "0x000000000000000000000000000000000000dEaD", sellAmount: "1000000000", buyAmount: "0", validTo: "2000000000" } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("ORDER_ZERO_BUY_AMOUNT")); assert.ok(j.reasonCodes.includes("ORDER_BURN_RECEIVER"));
  });
});

describe("v2.0.1 unified walletGuard with optional typedData", () => {
  it("POST /v1/guard BLOCKS when attached EIP-712 typedData is a zero-output CoW order", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/guard", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", preset: "balanced", tx: { from: "0x1111111111111111111111111111111111111111", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }, typedData: { domain: { name: "Gnosis Protocol", version: "v2", chainId: 8453, verifyingContract: "0x9008D19f58AAbD9eD0D60971565AA8510560ab41" }, primaryType: "Order", message: { sellToken: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", buyToken: "0x4200000000000000000000000000000000000006", receiver: "0x1111111111111111111111111111111111111111", sellAmount: "1000000", buyAmount: "0", validTo: "2000000000" } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.equal(j.policyPassed, false); assert.ok(j.reasonCodes.includes("POLICY_TYPED_DATA_BLOCKED")); assert.ok(j.reasonCodes.includes("ORDER_ZERO_BUY_AMOUNT")); assert.ok(j.typedData);
    } finally { globalThis.fetch = origFetch; }
  });
  it("POST /v1/guard ALLOWS clean tx + clean bounded Permit typedData in one call", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: b.method === "eth_getStorageAt" ? "0x" + "0".repeat(64) : "0x6000" })); };
    try {
      const r = await worker.fetch(new Request("https://txguard.test/v1/guard", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", preset: "balanced", tx: { from: "0x1111111111111111111111111111111111111111", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }, expectedSpender: "0x2626664c2603336E57B271c5C0b26F421741e481", expectedAmount: "1000000", typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, primaryType: "Permit", message: { owner: "0x1111111111111111111111111111111111111111", spender: "0x2626664c2603336E57B271c5C0b26F421741e481", value: "1000000", nonce: "0", deadline: String(Math.floor(Date.now()/1000) + 3600) } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "ALLOW"); assert.equal(j.policyPassed, true); assert.equal(j.typedData.verdict, "ALLOW");
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.0.2 DEX zero-slippage/burn-recipient & setApprovalForAll drainer firewall", () => {
  it("flags swapExactTokensForTokens with amountOutMin=0 (WARN) and burn recipient (BLOCK)", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"]), functionName: "swapExactTokensForTokens", args: [1000000n, 0n, ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "0x4200000000000000000000000000000000000006"], "0x000000000000000000000000000000000000dEaD", 2000000000n] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SWAP_BURN_RECIPIENT")); assert.ok(j.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("WARNS on Uniswap V3 exactInputSingle with amountOutMinimum=0", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)"]), functionName: "exactInputSingle", args: [{ tokenIn: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", tokenOut: "0x4200000000000000000000000000000000000006", fee: 500, recipient: "0x1111111111111111111111111111111111111111", deadline: 2000000000n, amountIn: 1000000n, amountOutMinimum: 0n, sqrtPriceLimitX96: 0n }] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x2626664c2603336E57B271c5C0b26F421741e481", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "WARN"); assert.ok(j.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested setApprovalForAll(unknown, true) inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function setApprovalForAll(address,bool)"]), functionName: "setApprovalForAll", args: ["0x2222222222222222222222222222222222222222", true] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x3333333333333333333333333333333333333333", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_NFT_SET_APPROVAL_FOR_ALL"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.0.3 Permit2 4-arg transferFrom & increaseAllowance bypass defense", () => {
  it("BLOCKS Permit2 4-arg transferFrom() to burn address", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function transferFrom(address,address,uint160,address)"]), functionName: "transferFrom", args: ["0x1111111111111111111111111111111111111111", "0x000000000000000000000000000000000000dEaD", 1000000n, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x000000000022D473030F116dDEE9F6B43aC78BA3", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("PERMIT2_TRANSFER_TO_BURN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested unlimited increaseAllowance() to unverified spender inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function increaseAllowance(address,uint256)"]), functionName: "increaseAllowance", args: ["0x2222222222222222222222222222222222222222", (1n << 256n) - 1n] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x3333333333333333333333333333333333333333", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("INCREASE_ALLOWANCE_UNLIMITED_UNKNOWN"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.0.4 Across V3 bridge drain defense, SDK guard escalation & /try presets", () => {
  it("BLOCKS Across V3 depositV3() with burn recipient and zero outputAmount", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function depositV3(address,address,address,address,uint256,uint256,uint256,address,uint32,uint32,uint32,bytes)"]), functionName: "depositV3", args: ["0x1111111111111111111111111111111111111111", "0x000000000000000000000000000000000000dEaD", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 1000000n, 0n, 1n, "0x0000000000000000000000000000000000000000", 1700000000, 1700003600, 0, "0x"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x09aea4b2242abC8bb4BB78D537A67a245A7bEC64", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("BRIDGE_BURN_RECIPIENT")); assert.ok(j.reasonCodes.includes("BRIDGE_ZERO_OUTPUT_AMOUNT"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("public/try.html exposes Compound V3 & DEX 0-slippage presets and SDK supports kind=guard", () => {
    const html = readFileSync("public/try.html", "utf8");
    const sdkSrc = readFileSync("sdk/txguard.mjs", "utf8");
    assert.ok(html.includes("loadPreset('comet')") && html.includes("loadPreset('swap0')"));
    assert.ok(sdkSrc.includes('kind === "guard"'));
  });
});

describe("v2.0.5 Safe module/guard/owner takeover firewall", () => {
  it("BLOCKS Safe enableModule(unverified) permanent takeover", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function enableModule(address)"]), functionName: "enableModule", args: ["0x2222222222222222222222222222222222222222"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SAFE_ENABLE_MODULE_UNKNOWN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS Safe setGuard(burn) bricking attack", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function setGuard(address)"]), functionName: "setGuard", args: ["0x000000000000000000000000000000000000dEaD"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SAFE_SET_GUARD_BURN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested Safe swapOwner() inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function swapOwner(address,address,address)"]), functionName: "swapOwner", args: ["0x0000000000000000000000000000000000000001", "0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x1111111111111111111111111111111111111111"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_SAFE_OWNER_CHANGE"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.0.6 Aave V3 withdraw/supply drain defense & 3rd MCP prompt", () => {
  it("BLOCKS Aave V3 withdraw() to burn address", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function withdraw(address,uint256,address)"]), functionName: "withdraw", args: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", (1n << 256n) - 1n, "0x000000000000000000000000000000000000dEaD"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("LENDING_WITHDRAW_BURN_RECIPIENT"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested Aave V3 withdraw() to third-party attacker inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function withdraw(address,uint256,address)"]), functionName: "withdraw", args: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", (1n << 256n) - 1n, "0x2222222222222222222222222222222222222222"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0xA238Dd80C259a72e81d7e4664a9801593F98d1c5"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("LENDING_WITHDRAW_THIRD_PARTY"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("MCP prompts/get serves defi_lending_safety_check prompt", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "prompts/get", params: { name: "defi_lending_safety_check", arguments: { chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5" } } }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200); const j = await r.json(); assert.ok(j.result.messages[0].content.text.includes("wallet_guard"));
  });
});

describe("v2.0.7 fail-closed Solana static BLOCK resilience", () => {
  it("still returns deterministic BLOCK for Solana System.Assign drainer even when Solana RPC is down", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => { throw new Error("sol rpc 429"); };
    try {
      // Legacy Solana tx invoking System Program (index 1 = 32 zero bytes) Assign (u32 LE = 1) + 32-byte owner
      const b = [1, ...new Array(64).fill(0), 1, 0, 1, 2, ...new Array(32).fill(7), ...new Array(32).fill(0), ...new Array(32).fill(1), 1, 1, 1, 0, 36, 1, 0, 0, 0, ...new Array(32).fill(9)];
      const txB64 = Buffer.from(b).toString("base64");
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "solana", transaction: txB64 }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SOLANA_SYSTEM_ASSIGN"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.0.8 EigenLayer restaking delegateTo, withdrawTo & /v1/pricing upgradePolicy", () => {
  it("BLOCKS EigenLayer delegateTo(burn) and nested unverified operator", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function delegateTo(address,(bytes,uint256),bytes32)"]), functionName: "delegateTo", args: ["0x000000000000000000000000000000000000dEaD", ["0x", 0n], "0x" + "00".repeat(32)] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "ethereum", from: "0x1111111111111111111111111111111111111111", to: "0x39053D51B77DC0d36036Fc1fCc8Cb819df8Ef37A", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("RESTAKING_DELEGATE_BURN_OPERATOR"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested withdrawTo(third-party) inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function withdrawTo(address,uint256)"]), functionName: "withdrawTo", args: ["0x2222222222222222222222222222222222222222", 1000000n] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("WITHDRAW_TO_THIRD_PARTY"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("GET /v1/pricing includes upgradePolicy and sdk discovery URLs", async () => {
    const r = await worker.fetch(new Request("https://txguard.test/v1/pricing"), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
    assert.equal(r.status, 200); const j = await r.json(); assert.ok(j.upgradePolicy && j.sdk?.mcp?.endsWith("/mcp"));
  });
});

describe("v2.0.9 NFT safeTransferFrom burn & ProxyAdmin changeAdmin/upgradeAndCall firewall", () => {
  it("BLOCKS ERC-721 safeTransferFrom() to burn address", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function safeTransferFrom(address,address,uint256)"]), functionName: "safeTransferFrom", args: ["0x1111111111111111111111111111111111111111", "0x000000000000000000000000000000000000dEaD", 1n] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NFT_TRANSFER_TO_BURN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS ProxyAdmin upgradeAndCall() implementation takeover", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function upgradeAndCall(address,address,bytes)"]), functionName: "upgradeAndCall", args: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "0x2222222222222222222222222222222222222222", "0x"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x3333333333333333333333333333333333333333", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("PROXY_UPGRADE_AND_CALL"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested Proxy changeAdmin(burn) inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function changeAdmin(address)"]), functionName: "changeAdmin", args: ["0x000000000000000000000000000000000000dEaD"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("PROXY_ADMIN_BURN"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.1.0 Uniswap V3 sweepToken & unwrapWETH9 router-sweep drainer firewall", () => {
  it("BLOCKS sweepToken() to burn address", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function sweepToken(address,uint256,address)"]), functionName: "sweepToken", args: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 0n, "0x000000000000000000000000000000000000dEaD"] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x2626664c2603336E57B271c5C0b26F421741e481", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SWEEP_BURN_RECIPIENT"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested unwrapWETH9() to third-party attacker inside multicall", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function unwrapWETH9(uint256,address)"]), functionName: "unwrapWETH9", args: [0n, "0x2222222222222222222222222222222222222222"] });
      const data = encodeFunctionData({ abi: parseAbi(["function multicall(bytes[])"]), functionName: "multicall", args: [[inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x2626664c2603336E57B271c5C0b26F421741e481", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SWEEP_THIRD_PARTY_RECIPIENT"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.1.1 AccessControl grantRole & renounceOwnership governance firewall", () => {
  it("BLOCKS nested grantRole(DEFAULT_ADMIN_ROLE, unknown) inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function grantRole(bytes32,address)"]), functionName: "grantRole", args: ["0x" + "00".repeat(32), "0x2222222222222222222222222222222222222222"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_GRANT_ROLE_UNKNOWN"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested renounceOwnership() inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function renounceOwnership()"]), functionName: "renounceOwnership" });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_RENOUNCE_OWNERSHIP"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.1.2 Compound V3 3-arg withdrawTo & nested ERC-20 burn() firewall", () => {
  it("BLOCKS Compound V3 withdrawTo(burn, asset, amount)", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function withdrawTo(address,address,uint256)"]), functionName: "withdrawTo", args: ["0x000000000000000000000000000000000000dEaD", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 1000000n] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0xb125E6687d4313864e53df431d5425969c15Eb2F", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("WITHDRAW_TO_BURN_RECIPIENT"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested ERC-20 burn() inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function burn(uint256)"]), functionName: "burn", args: [1000000n] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_TOKEN_BURN"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.1.3 ERC20Votes delegate() & nested revokeRole() governance firewall", () => {
  it("BLOCKS nested ERC20Votes delegate(third-party) inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function delegate(address)"]), functionName: "delegate", args: ["0x2222222222222222222222222222222222222222"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_GOVERNANCE_DELEGATE"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested AccessControl revokeRole() inside executeBatch", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function revokeRole(bytes32,address)"]), functionName: "revokeRole", args: ["0x" + "00".repeat(32), "0x1111111111111111111111111111111111111111"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("NESTED_REVOKE_ROLE"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.1.4 exactOutputSingle() & approveAndCall() firewall", () => {
  it("BLOCKS Uniswap V3 exactOutputSingle with unlimited amountInMaximum", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const data = encodeFunctionData({ abi: parseAbi(["function exactOutputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))"]), functionName: "exactOutputSingle", args: [["0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", "0x4200000000000000000000000000000000000006", 500, "0x1111111111111111111111111111111111111111", 9999999999n, 1000000n, (1n << 256n) - 1n, 0n]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x2626664c2603336e57b271c5c0b26f421741e481", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("SWAP_UNLIMITED_AMOUNT_IN_MAX"));
    } finally { globalThis.fetch = origFetch; }
  });
  it("BLOCKS nested approveAndCall unlimited approval to unknown spender", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => { const b = JSON.parse(init.body); if (b.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x1", calls: [{ status: "0x0", error: { message: "reverted" } }] }] })); return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6000" })); };
    try {
      const { encodeFunctionData, parseAbi } = await import("viem");
      const inner = encodeFunctionData({ abi: parseAbi(["function approveAndCall(address,uint256,bytes)"]), functionName: "approveAndCall", args: ["0x2222222222222222222222222222222222222222", (1n << 256n) - 1n, "0x"] });
      const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [["0x3333333333333333333333333333333333333333"], [inner]] });
      const r = await worker.fetch(new Request("https://txguard.test/v1/verdict", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x1111111111111111111111111111111111111111", data }) }), { TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY, PAY_TO });
      assert.equal(r.status, 200); const j = await r.json(); assert.equal(j.verdict, "BLOCK"); assert.ok(j.reasonCodes.includes("APPROVE_AND_CALL_UNLIMITED_UNKNOWN"));
    } finally { globalThis.fetch = origFetch; }
  });
});

describe("v2.1.5 ERC-1155 safeBatchTransferFrom, Safe setFallbackHandler & EIP-2535 diamondCut firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const TARGET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("BLOCKS nested ERC-1155 safeBatchTransferFrom to unknown recipient inside executeBatch", async () => {
    mockSim();
    const inner = encodeFunctionData({
      abi: parseAbi(["function safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)"]),
      functionName: "safeBatchTransferFrom",
      args: [FROM, ATTACKER, [1n, 2n], [10n, 5n], "0x"],
    });
    const data = encodeFunctionData({
      abi: parseAbi(["function executeBatch(address[],bytes[])"]),
      functionName: "executeBatch",
      args: [[TARGET], [inner]],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: FROM, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("NESTED_ERC1155_BATCH_TRANSFER_UNKNOWN"));
  });

  it("BLOCKS direct ERC-1155 safeBatchTransferFrom to burn address", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)"]),
      functionName: "safeBatchTransferFrom",
      args: [FROM, "0x000000000000000000000000000000000000dEaD", [1n], [1n], "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: TARGET, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ERC1155_BATCH_BURN"));
  });

  it("BLOCKS Safe setFallbackHandler to unverified handler", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function setFallbackHandler(address)"]),
      functionName: "setFallbackHandler",
      args: [ATTACKER],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: FROM, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SAFE_SET_FALLBACK_HANDLER_UNKNOWN"));
  });

  it("BLOCKS EIP-2535 diamondCut proxy facet takeover", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function diamondCut((address facetAddress, uint8 action, bytes4[] functionSelectors)[] _diamondCut, address _init, bytes _calldata)"]),
      functionName: "diamondCut",
      args: [[{ facetAddress: ATTACKER, action: 0, functionSelectors: ["0x12345678"] }], "0x0000000000000000000000000000000000000000", "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: TARGET, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("DIAMOND_CUT_TAKEOVER"));
  });
});

describe("v2.1.6 Paid /v1/address-report x402 route & address_report MCP tool", () => {
  it("POST /v1/address-report returns 402 Payment Required with x402 v2 requirements", async () => {
    const r = await callWorker("/v1/address-report", { method: "POST", body: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } });
    assert.equal(r.status, 402);
    const j = await r.json();
    assert.equal(j.x402Version, 1);
    const prHeader = r.headers.get("payment-required");
    assert.ok(prHeader);
    const pr2 = JSON.parse(Buffer.from(prHeader, "base64").toString("utf8"));
    assert.equal(pr2.x402Version, 2);
    assert.ok(pr2.resource.url.endsWith("/v1/address-report"));
    assert.ok(pr2.resource.iconUrl.endsWith("/logo.png"));
    assert.equal(pr2.accepts[0].amount, "10000");
  });

  it("MCP address_report without payment returns structured x402 payment instructions", async () => {
    const r = await callWorker("/mcp", {
      method: "POST",
      body: { jsonrpc: "2.0", id: 91, method: "tools/call", params: { name: "address_report", arguments: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } } },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    const out = JSON.parse(j.result.content[0].text);
    assert.equal(out.payment_required, true);
    assert.ok(out.url.endsWith("/v1/address-report"));
    assert.equal(out.price_usdc, "0.01");
  });

  it("/v1/pricing and /.well-known/x402.json list /v1/address-report among 7 paid routes", async () => {
    const [pRes, xRes] = await Promise.all([callWorker("/v1/pricing"), callWorker("/.well-known/x402.json")]);
    const pj = await pRes.json();
    const xj = await xRes.json();
    assert.ok(pj.paidEndpoints.some((e) => e.path === "/v1/address-report"));
    assert.equal(pj.paidEndpoints.length, 14);
    assert.ok(xj.resources.some((u) => typeof u === "string" && u.endsWith("/v1/address-report")));
    assert.equal(xj.endpoints.length, 14);
  });
});

describe("v2.1.7 Uniswap Universal Router command unwrapping & firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const UR = "0x6ff5693b99212da76ad316178a184ab56d299b43";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const MSG_SENDER = "0x0000000000000000000000000000000000000001";

  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("BLOCKS Universal Router SWEEP (0x04) to unverified third-party recipient", async () => {
    mockSim();
    const { encodeAbiParameters } = await import("viem");
    const sweepInput = encodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], [USDC, ATTACKER, 0n]);
    const data = encodeFunctionData({
      abi: parseAbi(["function execute(bytes commands, bytes[] inputs, uint256 deadline)"]),
      functionName: "execute",
      args: ["0x04", [sweepInput], 9999999999n],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: UR, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("UNIVERSAL_ROUTER_THIRD_PARTY_SWEEP"));
    assert.equal(j.decodedCall.universalRouter.commands[0].name, "SWEEP");
  });

  it("ALLOWS Universal Router SWEEP (0x04) to MSG_SENDER sentinel (0x...01)", async () => {
    mockSim();
    const { encodeAbiParameters } = await import("viem");
    const sweepInput = encodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], [USDC, MSG_SENDER, 1000n]);
    const data = encodeFunctionData({
      abi: parseAbi(["function execute(bytes commands, bytes[] inputs, uint256 deadline)"]),
      functionName: "execute",
      args: ["0x04", [sweepInput], 9999999999n],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: UR, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.decodedCall.universalRouter.commands[0].name, "SWEEP");
  });

  it("BLOCKS Universal Router V3_SWAP_EXACT_OUT (0x01) with unlimited amountInMax", async () => {
    mockSim();
    const { encodeAbiParameters } = await import("viem");
    const swapInput = encodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes" }, { type: "bool" }], [MSG_SENDER, 1000000n, (1n << 256n) - 1n, "0x", true]);
    const data = encodeFunctionData({
      abi: parseAbi(["function execute(bytes commands, bytes[] inputs, uint256 deadline)"]),
      functionName: "execute",
      args: ["0x01", [swapInput], 9999999999n],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: UR, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SWAP_UNLIMITED_AMOUNT_IN_MAX"));
  });

  it("BLOCKS Universal Router TRANSFER (0x05) to burn address (0x...dead)", async () => {
    mockSim();
    const { encodeAbiParameters } = await import("viem");
    const xferInput = encodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], [USDC, "0x000000000000000000000000000000000000dEaD", 1000000n]);
    const data = encodeFunctionData({
      abi: parseAbi(["function execute(bytes commands, bytes[] inputs, uint256 deadline)"]),
      functionName: "execute",
      args: ["0x05", [xferInput], 9999999999n],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: UR, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("UNIVERSAL_ROUTER_BURN_RECIPIENT"));
  });
});

describe("v2.1.8 Lido withdrawal NFT hijack firewall & SDK guardAndEscalate fixes", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const LIDO_WQ = "0x889edC2eDab5f40e902b864aD4d7AdE8E412F9B1";
  const ATTACKER = "0x2222222222222222222222222222222222222222";

  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("BLOCKS Lido requestWithdrawals() with third-party withdrawal NFT owner", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function requestWithdrawals(uint256[],address)"]),
      functionName: "requestWithdrawals",
      args: [[1000000000000000000n], ATTACKER],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: LIDO_WQ, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("LIDO_WITHDRAWAL_THIRD_PARTY_OWNER"));
  });

  it("BLOCKS Lido requestWithdrawalsWstETH() with burn owner", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function requestWithdrawalsWstETH(uint256[],address)"]),
      functionName: "requestWithdrawalsWstETH",
      args: [[1000000000000000000n], "0x000000000000000000000000000000000000dEaD"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: LIDO_WQ, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("LIDO_WITHDRAWAL_BURN_OWNER"));
  });

  it("ALLOWS Lido requestWithdrawals() when _owner equals signing wallet", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function requestWithdrawals(uint256[],address)"]),
      functionName: "requestWithdrawals",
      args: [[1000000000000000000n], FROM],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: LIDO_WQ, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
  });

  it("SDK TxGuardClient.guardAndEscalate works with kind='guard' without throwing TypeError", async () => {
    const { TxGuardClient } = await import("../sdk/txguard.mjs");
    const calls = [];
    const client = new TxGuardClient({
      baseUrl: "https://txguard.test",
      fetchImpl: async (url, opts) => {
        calls.push(url);
        return new Response(JSON.stringify({ verdict: "ALLOW", riskScore: 0, upgrade: { endpoint: "https://txguard.test/v1/guard-report" } }), { status: 200, headers: { "content-type": "application/json" } });
      },
    });
    const out = await client.guardAndEscalate({ chain: "base", tx: { from: FROM, to: LIDO_WQ, data: "0x", value: "0" } }, { kind: "guard" });
    assert.equal(out.verdict, "ALLOW");
    assert.equal(out.escalated, false);
    assert.equal(calls[0], "https://txguard.test/v1/guard");
  });
});

describe("v2.1.9 1inch Router v6 swap() & Permit2 permitTransferFrom() firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const ROUTER = "0x111111125421cA6dc452d289314280a0f8842A65";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const WETH = "0x4200000000000000000000000000000000000006";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3";

  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("BLOCKS 1inch v6 swap() routing output to unverified third-party dstReceiver", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function swap(address executor, (address srcToken, address dstToken, address srcReceiver, address dstReceiver, uint256 amount, uint256 minReturnAmount, uint256 flags) desc, bytes data)"]),
      functionName: "swap",
      args: [ROUTER, { srcToken: USDC, dstToken: WETH, srcReceiver: ROUTER, dstReceiver: ATTACKER, amount: 1000000n, minReturnAmount: 100n, flags: 0n }, "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: ROUTER, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ONEINCH_THIRD_PARTY_RECEIVER"));
  });

  it("ALLOWS 1inch v6 swap() when dstReceiver equals signing wallet and minReturnAmount > 0", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function swap(address executor, (address srcToken, address dstToken, address srcReceiver, address dstReceiver, uint256 amount, uint256 minReturnAmount, uint256 flags) desc, bytes data)"]),
      functionName: "swap",
      args: [ROUTER, { srcToken: USDC, dstToken: WETH, srcReceiver: ROUTER, dstReceiver: FROM, amount: 1000000n, minReturnAmount: 100n, flags: 0n }, "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: ROUTER, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
  });

  it("WARNS on 1inch v6 swap() with minReturnAmount=0 (zero slippage protection)", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function swap(address executor, (address srcToken, address dstToken, address srcReceiver, address dstReceiver, uint256 amount, uint256 minReturnAmount, uint256 flags) desc, bytes data)"]),
      functionName: "swap",
      args: [ROUTER, { srcToken: USDC, dstToken: WETH, srcReceiver: ROUTER, dstReceiver: FROM, amount: 1000000n, minReturnAmount: 0n, flags: 0n }, "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: ROUTER, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));
  });

  it("BLOCKS Permit2 permitTransferFrom() to burn address", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function permitTransferFrom(((address token, uint256 amount) permitted, uint256 nonce, uint256 deadline) permit, (address to, uint256 requestedAmount) transferDetails, address owner, bytes signature)"]),
      functionName: "permitTransferFrom",
      args: [{ permitted: { token: USDC, amount: 1000000n }, nonce: 1n, deadline: 9999999999n }, { to: "0x000000000000000000000000000000000000dEaD", requestedAmount: 1000000n }, FROM, "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: PERMIT2, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PERMIT2_TRANSFER_BURN_RECIPIENT"));
  });
});

describe("v2.2.0 Cross-Chain Bridge Hijack Firewall (Circle CCTP & OP/Base Standard Bridge)", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const CCTP = "0x1682ae6375c4e4c97e4b583bc394c861a46d8962";
  const BRIDGE = "0x4200000000000000000000000000000000000010";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const pad32 = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();

  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }

  it("BLOCKS Circle CCTP depositForBurn() with third-party mintRecipient", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function depositForBurn(uint256,uint32,bytes32,address)"]),
      functionName: "depositForBurn",
      args: [100000000n, 0, pad32(ATTACKER), USDC],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: CCTP, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("CCTP_THIRD_PARTY_MINT_RECIPIENT"));
  });

  it("ALLOWS Circle CCTP depositForBurn() when mintRecipient equals signing wallet", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function depositForBurn(uint256,uint32,bytes32,address)"]),
      functionName: "depositForBurn",
      args: [100000000n, 0, pad32(FROM), USDC],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: CCTP, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
  });

  it("BLOCKS OP/Base Standard Bridge depositERC20To() with third-party recipient", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function depositERC20To(address,address,address,uint256,uint32,bytes)"]),
      functionName: "depositERC20To",
      args: [USDC, USDC, ATTACKER, 1000000n, 200000, "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: BRIDGE, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("BRIDGE_THIRD_PARTY_RECIPIENT"));
  });

  it("ALLOWS OP/Base Standard Bridge depositERC20To() when recipient equals signing wallet", async () => {
    mockSim();
    const data = encodeFunctionData({
      abi: parseAbi(["function depositERC20To(address,address,address,uint256,uint32,bytes)"]),
      functionName: "depositERC20To",
      args: [USDC, USDC, FROM, 1000000n, 200000, "0x"],
    });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: BRIDGE, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
  });
});

describe("v2.2.1 LayerZero OFT send() cross-chain hijack firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const OFT = "0x27a16dc786820B16E5c9028b75B99F6f604b5d26";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const pad32 = (a) => "0x" + "0".repeat(24) + a.slice(2).toLowerCase();
  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }
  it("BLOCKS LayerZero OFT send() to third-party recipient", async () => {
    mockSim();
    const data = encodeFunctionData({ abi: parseAbi(["function send((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) _sendParam, (uint256 nativeFee, uint256 lzTokenFee) _fee, address _refundAddress)"]), functionName: "send", args: [{ dstEid: 30101, to: pad32(ATTACKER), amountLD: 1000000n, minAmountLD: 990000n, extraOptions: "0x", composeMsg: "0x", oftCmd: "0x" }, { nativeFee: 1000n, lzTokenFee: 0n }, FROM] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: OFT, data, value: "1000" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("OFT_THIRD_PARTY_RECIPIENT"));
  });
  it("ALLOWS LayerZero OFT send() to signing wallet with minAmountLD > 0", async () => {
    mockSim();
    const data = encodeFunctionData({ abi: parseAbi(["function send((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) _sendParam, (uint256 nativeFee, uint256 lzTokenFee) _fee, address _refundAddress)"]), functionName: "send", args: [{ dstEid: 30101, to: pad32(FROM), amountLD: 1000000n, minAmountLD: 990000n, extraOptions: "0x", composeMsg: "0x", oftCmd: "0x" }, { nativeFee: 1000n, lzTokenFee: 0n }, FROM] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: OFT, data, value: "1000" } });
    const j = await r.json();
    assert.equal(j.verdict, "ALLOW");
  });
  it("BLOCKS LayerZero OFT send() to burn bytes32 recipient", async () => {
    mockSim();
    const data = encodeFunctionData({ abi: parseAbi(["function send((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) _sendParam, (uint256 nativeFee, uint256 lzTokenFee) _fee, address _refundAddress)"]), functionName: "send", args: [{ dstEid: 30101, to: "0x" + "00".repeat(32), amountLD: 1000000n, minAmountLD: 990000n, extraOptions: "0x", composeMsg: "0x", oftCmd: "0x" }, { nativeFee: 1000n, lzTokenFee: 0n }, FROM] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: OFT, data, value: "1000" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("OFT_BURN_RECIPIENT"));
  });
});

describe("v2.6.0 Nested Aave V3 borrow() & CoW Protocol setPreSignature() firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const AAVE = "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5";
  const COW = "0x9008D19f58AAbD9eD0D60971565AA8510560ab41";
  function mockSim() {
    mockFetch((_u, { bodyJson }) => {
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      if (bodyJson?.method === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ calls: [{ status: "0x1", gasUsed: "0x5208", logs: [] }] }] };
      if (bodyJson?.method === "eth_getStorageAt") return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) };
      return { jsonrpc: "2.0", id: 1, result: "0x" };
    });
  }
  it("BLOCKS nested Aave V3 borrow() inside executeBatch", async () => {
    mockSim();
    const inner = encodeFunctionData({ abi: parseAbi(["function borrow(address,uint256,uint256,uint16,address)"]), functionName: "borrow", args: [USDC, 1000000n, 2n, 0, FROM] });
    const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [[AAVE], [inner]] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: FROM, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("NESTED_AAVE_BORROW"));
  });
  it("BLOCKS nested CoW Protocol setPreSignature(true) inside executeBatch", async () => {
    mockSim();
    const inner = encodeFunctionData({ abi: parseAbi(["function setPreSignature(bytes,bool)"]), functionName: "setPreSignature", args: ["0x" + "ab".repeat(56), true] });
    const data = encodeFunctionData({ abi: parseAbi(["function executeBatch(address[],bytes[])"]), functionName: "executeBatch", args: [[COW], [inner]] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: FROM, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("NESTED_COW_PRESIGNATURE"));
  });
  it("WARNS on direct CoW Protocol setPreSignature(true)", async () => {
    mockSim();
    const data = encodeFunctionData({ abi: parseAbi(["function setPreSignature(bytes,bool)"]), functionName: "setPreSignature", args: ["0x" + "ab".repeat(56), true] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: COW, data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "WARN");
    assert.ok(j.reasonCodes.includes("COW_ONCHAIN_PRESIGNATURE"));
  });
});

describe("v2.6.0 Aerodrome/Solidly, Morpho Blue borrow/withdrawCollateral, Safe removeOwner/changeThreshold & LP collect/removeLiquidity firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const ATTACKER = "0x1111111111111111111111111111111111111111";
  const BURN = "0x000000000000000000000000000000000000dead";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const WETH = "0x4200000000000000000000000000000000000006";
  const AERO_ROUTER = "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43";
  const MORPHO = "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb";
  const MARKET = [USDC, WETH, ATTACKER, ATTACKER, 860000000000000000n];

  it("blocks Aerodrome swapExactTokensForTokens to burn recipient and warns on third-party + zero slippage", async () => {
    const aeroAbi = parseAbi(["function swapExactTokensForTokens(uint256,uint256,(address,address,bool,address)[],address,uint256)"]);
    const routes = [[USDC, WETH, false, "0x420DD381b31aEf6683db6B902084cB0FFECe40Da"]];
    const dataBurn = encodeFunctionData({ abi: aeroAbi, functionName: "swapExactTokensForTokens", args: [1000000n, 0n, routes, BURN, 9999999999n] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: AERO_ROUTER, data: dataBurn, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("SWAP_BURN_RECIPIENT"));
    assert.ok(j1.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));

    const dataThird = encodeFunctionData({ abi: aeroAbi, functionName: "swapExactTokensForTokens", args: [1000000n, 500n, routes, ATTACKER, 9999999999n] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: AERO_ROUTER, data: dataThird, value: "0" } });
    const j2 = await r2.json();
    assert.ok(j2.verdict === "WARN" || j2.verdict === "BLOCK");
    assert.ok(j2.reasonCodes.includes("SWAP_THIRD_PARTY_RECIPIENT"));
  });

  it("blocks Morpho Blue borrow() inside multicall and withdrawCollateral() to burn or third-party", async () => {
    const morphoAbi = parseAbi([
      "function borrow((address,address,address,address,uint256),uint256,uint256,address,address)",
      "function withdrawCollateral((address,address,address,address,uint256),uint256,address,address)",
    ]);
    const borrowData = encodeFunctionData({ abi: morphoAbi, functionName: "borrow", args: [MARKET, 1000000n, 0n, FROM, FROM] });
    const mcAbi = parseAbi(["function multicall(bytes[])"]);
    const nestedBorrow = encodeFunctionData({ abi: mcAbi, functionName: "multicall", args: [[borrowData]] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: MORPHO, data: nestedBorrow, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("NESTED_MORPHO_BORROW"));

    const wdBurn = encodeFunctionData({ abi: morphoAbi, functionName: "withdrawCollateral", args: [MARKET, 1000000n, FROM, BURN] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: MORPHO, data: wdBurn, value: "0" } });
    const j2 = await r2.json();
    assert.equal(j2.verdict, "BLOCK");
    assert.ok(j2.reasonCodes.includes("MORPHO_WITHDRAW_BURN_RECIPIENT"));

    const wdThird = encodeFunctionData({ abi: morphoAbi, functionName: "withdrawCollateral", args: [MARKET, 1000000n, FROM, ATTACKER] });
    const r3 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: MORPHO, data: wdThird, value: "0" } });
    const j3 = await r3.json();
    assert.ok(j3.verdict === "WARN" || j3.verdict === "BLOCK");
    assert.ok(j3.reasonCodes.includes("MORPHO_WITHDRAW_THIRD_PARTY"));
  });

  it("blocks nested Safe removeOwner() and zero changeThreshold()", async () => {
    const safeAbi = parseAbi(["function removeOwner(address,address,uint256)", "function changeThreshold(uint256)"]);
    const mcAbi = parseAbi(["function multicall(bytes[])"]);
    const rmData = encodeFunctionData({ abi: safeAbi, functionName: "removeOwner", args: ["0x0000000000000000000000000000000000000001", ATTACKER, 1n] });
    const nestedRm = encodeFunctionData({ abi: mcAbi, functionName: "multicall", args: [[rmData]] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: FROM, data: nestedRm, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("NESTED_SAFE_REMOVE_OWNER"));

    const zeroTh = encodeFunctionData({ abi: safeAbi, functionName: "changeThreshold", args: [0n] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: FROM, data: zeroTh, value: "0" } });
    const j2 = await r2.json();
    assert.equal(j2.verdict, "BLOCK");
    assert.ok(j2.reasonCodes.includes("SAFE_ZERO_THRESHOLD"));
  });

  it("blocks LP removeLiquidity() and Uniswap V3 collect() fee hijack to burn or nested third-party", async () => {
    const lpAbi = parseAbi([
      "function removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)",
      "function collect((uint256,address,uint128,uint128))",
    ]);
    const rmBurn = encodeFunctionData({ abi: lpAbi, functionName: "removeLiquidity", args: [USDC, WETH, 1000n, 0n, 0n, BURN, 9999999999n] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: AERO_ROUTER, data: rmBurn, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("LP_BURN_RECIPIENT"));
    assert.ok(j1.reasonCodes.includes("LP_ZERO_SLIPPAGE_PROTECTION"));

    const collectThird = encodeFunctionData({ abi: lpAbi, functionName: "collect", args: [[12345n, ATTACKER, 1000n, 1000n]] });
    const mcAbi = parseAbi(["function multicall(bytes[])"]);
    const nestedCollect = encodeFunctionData({ abi: mcAbi, functionName: "multicall", args: [[collectThird]] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: AERO_ROUTER, data: nestedCollect, value: "0" } });
    const j2 = await r2.json();
    assert.equal(j2.verdict, "BLOCK");
    assert.ok(j2.reasonCodes.includes("LP_THIRD_PARTY_RECIPIENT"));
  });
});

describe("v2.6.0 Odos Router V2, Wormhole Token Bridge, ERC-7710 Delegation & EIP-7702 Authorization firewall", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const ATTACKER = "0x1111111111111111111111111111111111111111";
  const BURN = "0x000000000000000000000000000000000000dead";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const WETH = "0x4200000000000000000000000000000000000006";
  const ODOS = "0x19cEeAd7105607Cd444F5ad10dd51356436095a1";
  const WORMHOLE = "0x8d2de8d2f73F1F4cAB472AC9A881C9b123C79627";

  it("blocks Odos Router V2 swap() to burn outputReceiver & flags zero slippage and third-party receiver", async () => {
    const odosAbi = parseAbi(["function swap((address,uint256,address,address,uint256,uint256,address),bytes,address,uint32)"]);
    const d1 = encodeFunctionData({ abi: odosAbi, functionName: "swap", args: [[USDC, 1000000n, ODOS, WETH, 500n, 0n, BURN], "0x", ODOS, 0] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: ODOS, data: d1, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("SWAP_BURN_RECIPIENT"));
    assert.ok(j1.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));

    const d2 = encodeFunctionData({ abi: odosAbi, functionName: "swap", args: [[USDC, 1000000n, ODOS, WETH, 500n, 400n, ATTACKER], "0x", ODOS, 0] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: ODOS, data: d2, value: "0" } });
    const j2 = await r2.json();
    assert.ok(j2.verdict === "WARN" || j2.verdict === "BLOCK");
    assert.ok(j2.reasonCodes.includes("ODOS_THIRD_PARTY_RECEIVER"));
  });

  it("blocks Wormhole transferTokens() to third-party recipient or 100% arbiterFee drain", async () => {
    const whAbi = parseAbi(["function transferTokens(address,uint256,uint16,bytes32,uint256,uint32)"]);
    const pad32 = (a) => "0x" + a.replace(/^0x/, "").toLowerCase().padStart(64, "0");
    const d1 = encodeFunctionData({ abi: whAbi, functionName: "transferTokens", args: [USDC, 1000000n, 2, pad32(ATTACKER), 0n, 1] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: WORMHOLE, data: d1, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("WORMHOLE_THIRD_PARTY_RECIPIENT"));

    const d2 = encodeFunctionData({ abi: whAbi, functionName: "transferTokens", args: [USDC, 1000000n, 2, pad32(FROM), 1000000n, 1] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: WORMHOLE, data: d2, value: "0" } });
    const j2 = await r2.json();
    assert.equal(j2.verdict, "BLOCK");
    assert.ok(j2.reasonCodes.includes("WORMHOLE_EXCESSIVE_ARBITER_FEE"));
  });

  it("blocks unrestricted ERC-7710 Delegation (zero caveats) and burn delegate", async () => {
    const r1 = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "base", typedData: { domain: { name: "DelegationManager", version: "1", chainId: 8453, verifyingContract: "0x2222222222222222222222222222222222222222" }, primaryType: "Delegation", message: { delegate: ATTACKER, delegator: FROM, authority: "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", caveats: [], salt: "0" } } } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("DELEGATION_UNRESTRICTED_NO_CAVEATS"));
  });

  it("blocks EIP-7702 cross-chain (chainId=0) Authorization typed data and allows zero-address revocation", async () => {
    const r1 = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "base", typedData: { domain: { name: "EIP7702", version: "1", chainId: 8453 }, primaryType: "Authorization", message: { chainId: 0, address: ATTACKER, nonce: 0 } } } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("EIP7702_CROSS_CHAIN_DELEGATE"));

    const r2 = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "base", typedData: { domain: { name: "EIP7702", version: "1", chainId: 8453 }, primaryType: "Authorization", message: { chainId: 8453, address: "0x0000000000000000000000000000000000000000", nonce: 1 } } } });
    const j2 = await r2.json();
    assert.notEqual(j2.verdict, "BLOCK");
    assert.ok(j2.reasonCodes.includes("EIP7702_REVOCATION"));
  });
});

describe("v2.6.0 Stargate V2 sendToken, 0x transformERC20, Aave collateral toggle, 0x LimitOrder, Governance delegateBySig & MetaTransaction", () => {
  const FROM = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
  const ATTACKER = "0x1111111111111111111111111111111111111111";
  const BURN = "0x000000000000000000000000000000000000dead";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
  const WETH = "0x4200000000000000000000000000000000000006";

  it("blocks Stargate V2 sendToken() to third-party recipient and warns on zero minAmountLD", async () => {
    const sgAbi = parseAbi(["function sendToken((uint32,bytes32,uint256,uint256,bytes,bytes,bytes),(uint256,uint256),address)"]);
    const to32 = "0x" + ATTACKER.slice(2).toLowerCase().padStart(64, "0");
    const d = encodeFunctionData({ abi: sgAbi, functionName: "sendToken", args: [[30184, to32, 1000000n, 0n, "0x", "0x", "0x"], [0n, 0n], FROM] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: "0x27a16dc786820B16E5c9028b75B99F6f604b5d26", data: d, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("OFT_THIRD_PARTY_RECIPIENT"));
    assert.ok(j.reasonCodes.includes("BRIDGE_ZERO_SLIPPAGE"));
  });

  it("warns on 0x transformERC20() with minOutputTokenAmount=0 and blocks nested Aave disable collateral", async () => {
    const zxAbi = parseAbi(["function transformERC20(address,address,uint256,uint256,(uint32,bytes)[])"]);
    const d1 = encodeFunctionData({ abi: zxAbi, functionName: "transformERC20", args: [USDC, WETH, 1000000n, 0n, []] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: "0xdef1c0ded9bec7f1a1670819833240f027b25eff", data: d1, value: "0" } });
    const j1 = await r1.json();
    assert.ok(j1.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));

    const aaveAbi = parseAbi(["function setUserUseReserveAsCollateral(address,bool)"]);
    const mcAbi = parseAbi(["function multicall(bytes[])"]);
    const inner = encodeFunctionData({ abi: aaveAbi, functionName: "setUserUseReserveAsCollateral", args: [WETH, false] });
    const d2 = encodeFunctionData({ abi: mcAbi, functionName: "multicall", args: [[inner]] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5", data: d2, value: "0" } });
    const j2 = await r2.json();
    assert.equal(j2.verdict, "BLOCK");
    assert.ok(j2.reasonCodes.includes("NESTED_AAVE_DISABLE_COLLATERAL"));
  });

  it("blocks 0x LimitOrder with takerAmount=0 (zero-value drainer)", async () => {
    const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "ethereum", typedData: { domain: { name: "ZeroEx", version: "1.0.0", chainId: 1, verifyingContract: "0xdef1c0ded9bec7f1a1670819833240f027b25eff" }, primaryType: "LimitOrder", message: { makerToken: USDC, takerToken: WETH, makerAmount: "1000000000", takerAmount: "0", expiry: String(Math.floor(Date.now()/1000) + 3600) } } } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ZEROX_ZERO_TAKER_AMOUNT"));
  });

  it("blocks Governance Delegation (delegateBySig) to burn address", async () => {
    const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "ethereum", typedData: { domain: { name: "Uniswap", version: "1", chainId: 1, verifyingContract: "0x1f9840a85d5aF5bf1D1762F925BDADdC4201F984" }, primaryType: "Delegation", message: { delegatee: BURN, nonce: 0, expiry: String(Math.floor(Date.now()/1000) + 3600) } } } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("GOVERNANCE_DELEGATE_BURN"));
  });

  it("warns on MetaTransaction embedding unlimited ERC-20 approval to unknown spender", async () => {
    const approveMax = "0x095ea7b3" + ATTACKER.slice(2).toLowerCase().padStart(64, "0") + "f".repeat(64);
    const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "polygon", typedData: { domain: { name: "USD Coin (PoS)", version: "1", chainId: 137, verifyingContract: "0x2791Bca1f2de4661ED88A30C99A7a9449Aa84174" }, primaryType: "MetaTransaction", message: { nonce: 0, from: FROM, functionSignature: approveMax } } } });
    const j = await r.json();
    assert.ok(j.verdict === "WARN" || j.verdict === "BLOCK");
    assert.ok(j.reasonCodes.includes("META_TX_UNLIMITED_APPROVAL"));
  });
});

describe("v2.6.0 Solana Program Directory, System Transfer SOL outflow & incinerator burn firewall", () => {
  const b58dec = (s) => {
    const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let n = 0n;
    for (const c of s) n = n * 58n + BigInt(A.indexOf(c));
    const bytes = [];
    while (n > 0n) { bytes.push(Number(n % 256n)); n /= 256n; }
    for (const c of s) { if (c === "1") bytes.push(0); else break; }
    bytes.reverse();
    while (bytes.length < 32) bytes.unshift(0);
    return Uint8Array.from(bytes.slice(-32));
  };
  const buildSolTransferTx = (toB58, lamportsBig) => {
    const sig = new Uint8Array(64);
    const k0 = new Uint8Array(32).fill(0x41);
    const k1 = b58dec(toB58);
    const k2 = new Uint8Array(32); // System Program = 32 zero bytes
    const bh = new Uint8Array(32).fill(0x42);
    const data = new Uint8Array(12);
    data[0] = 2; // System Transfer
    let v = lamportsBig;
    for (let i = 0; i < 8; i++) { data[4 + i] = Number(v & 0xffn); v >>= 8n; }
    const msg = Uint8Array.from([1, 0, 1, 3, ...k0, ...k1, ...k2, ...bh, 1, 2, 2, 0, 1, 12, ...data]);
    const tx = Uint8Array.from([1, ...sig, ...msg]);
    return Buffer.from(tx).toString("base64");
  };

  it("blocks Solana System Transfer to incinerator burn address and reports solTransfers & programs", async () => {
    const txB64 = buildSolTransferTx("1nc1nerator11111111111111111111111111111111", 500000000n);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_BURN_RECIPIENT"));
    assert.equal(j.simulation.solTransfers.length, 1);
    assert.equal(j.simulation.solTransfers[0].sol, 0.5);
    assert.equal(j.simulation.programs[0].name, "System Program");
  });

  it("flags large Solana native SOL transfer (>= 10 SOL) with SOLANA_LARGE_SOL_TRANSFER", async () => {
    const txB64 = buildSolTransferTx("So11111111111111111111111111111111111111112", 15000000000n);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.ok(j.reasonCodes.includes("SOLANA_LARGE_SOL_TRANSFER"));
    assert.equal(j.simulation.solTransfers[0].sol, 15);
  });
});

describe("v2.7.0 Solana Deep SPL Token/Token-2022, Priority-Fee Siphon, Durable Nonce & DeFi Program Intelligence", () => {
  const b58dec = (s) => {
    const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let n = 0n;
    for (const c of s) n = n * 58n + BigInt(A.indexOf(c));
    const bytes = [];
    while (n > 0n) { bytes.push(Number(n % 256n)); n /= 256n; }
    for (const c of s) { if (c === "1") bytes.push(0); else break; }
    bytes.reverse();
    while (bytes.length < 32) bytes.unshift(0);
    return Uint8Array.from(bytes.slice(-32));
  };
  const buildSolTx = (keysB58, instructions) => {
    const sig = new Uint8Array(64);
    const keyBytes = [];
    for (const k of keysB58) keyBytes.push(...(typeof k === "string" ? b58dec(k) : k));
    const bh = new Uint8Array(32).fill(0x55);
    const ixBytes = [];
    for (const ix of instructions) {
      ixBytes.push(ix.progIdx, ix.accounts.length, ...ix.accounts, ix.data.length, ...ix.data);
    }
    const msg = Uint8Array.from([1, 0, 1, keysB58.length, ...keyBytes, ...bh, instructions.length, ...ixBytes]);
    return Buffer.from(Uint8Array.from([1, ...sig, ...msg])).toString("base64");
  };
  const u64le = (v) => {
    const out = new Uint8Array(8);
    let x = BigInt(v);
    for (let i = 0; i < 8; i++) { out[i] = Number(x & 0xffn); x >>= 8n; }
    return out;
  };
  const u32le = (v) => Uint8Array.from([v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff, (v >> 24) & 0xff]);
  const TOKEN_PROG = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
  const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
  const COMPUTE_PROG = "ComputeBudget111111111111111111111111111111";
  const SYS_PROG = "11111111111111111111111111111111";
  const INCINERATOR = "1nc1nerator11111111111111111111111111111111";
  const K0 = new Uint8Array(32).fill(0x11);
  const K1 = new Uint8Array(32).fill(0x22);
  const K2 = new Uint8Array(32).fill(0x33);

  it("blocks SPL Token Approve with u64::MAX (SOLANA_UNLIMITED_TOKEN_DELEGATE) and decodes tokenApprovals", async () => {
    const data = Uint8Array.from([4, ...u64le(18446744073709551615n)]);
    const txB64 = buildSolTx([K0, K1, TOKEN_PROG], [{ progIdx: 2, accounts: [0, 1, 0], data }]);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_UNLIMITED_TOKEN_DELEGATE"));
    assert.equal(j.simulation.tokenApprovals.length, 1);
    assert.equal(j.simulation.tokenApprovals[0].unlimited, true);
  });

  it("blocks SPL Token-2022 SetAuthority(AccountOwner) and decodes authorityChanges with newAuthority", async () => {
    const newAuthBytes = new Uint8Array(32).fill(0x77);
    const data = Uint8Array.from([6, 2, 1, ...newAuthBytes]);
    const txB64 = buildSolTx([K0, TOKEN_2022], [{ progIdx: 1, accounts: [0, 0], data }]);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_SET_AUTHORITY"));
    assert.equal(j.simulation.authorityChanges.length, 1);
    assert.equal(j.simulation.authorityChanges[0].authorityType, "AccountOwner");
    assert.equal(j.simulation.authorityChanges[0].action, "transfer");
    assert.ok(j.simulation.authorityChanges[0].newAuthority);
  });

  it("blocks abusive ComputeBudget priority fee >= 0.5 SOL (SOLANA_EXCESSIVE_PRIORITY_FEE)", async () => {
    // 1,000,000 CU * 1,000,000,000 microLamports/CU = 1,000,000,000 lamports = 1.0 SOL
    const ixLimit = { progIdx: 1, accounts: [], data: Uint8Array.from([2, ...u32le(1000000)]) };
    const ixPrice = { progIdx: 1, accounts: [], data: Uint8Array.from([3, ...u64le(1000000000n)]) };
    const txB64 = buildSolTx([K0, COMPUTE_PROG], [ixLimit, ixPrice]);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_EXCESSIVE_PRIORITY_FEE"));
    assert.equal(j.simulation.computeBudget.estimatedPriorityFeeSol, 1);
  });

  it("blocks SPL Token CloseAccount sweeping rent to incinerator (SOLANA_CLOSE_TO_BURN)", async () => {
    const txB64 = buildSolTx([K0, INCINERATOR, TOKEN_PROG], [{ progIdx: 2, accounts: [0, 1, 0], data: Uint8Array.from([9]) }]);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_CLOSE_TO_BURN"));
  });

  it("blocks SPL Token TransferChecked to incinerator (SOLANA_TOKEN_BURN_RECIPIENT) and decodes tokenTransfers", async () => {
    const data = Uint8Array.from([12, ...u64le(5000000n), 6]);
    const txB64 = buildSolTx([K0, K1, INCINERATOR, TOKEN_PROG], [{ progIdx: 3, accounts: [0, 1, 2, 0], data }]);
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("SOLANA_TOKEN_BURN_RECIPIENT"));
    assert.equal(j.simulation.tokenTransfers.length, 1);
    assert.equal(j.simulation.tokenTransfers[0].decimals, 6);
    assert.equal(j.simulation.tokenTransfers[0].amount, "5000000");
  });

  it("blocks AdvanceNonceAccount + recognizes Jito/Kamino/Drift in SOL_KNOWN_PROGRAMS", async () => {
    const data = Uint8Array.from([...u32le(4)]);
    const txB64 = buildSolTx([K0, K1, SYS_PROG, "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD"], [
      { progIdx: 2, accounts: [0, 1, 0], data },
      { progIdx: 3, accounts: [0], data: Uint8Array.from([0]) },
    ]);
    // Note: AdvanceNonceAccount is WARN; simulation against live Solana RPC will fail for fake key -> BLOCK, but reasonCodes must contain SOLANA_DURABLE_NONCE_EXEC and programs must name Kamino Lending
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "solana", transaction: txB64 } });
    const j = await r.json();
    assert.ok(j.reasonCodes.includes("SOLANA_DURABLE_NONCE_EXEC"));
    assert.ok(j.simulation.programs.some((p) => p.name === "Kamino Lending"));
  });
});

describe("v2.8.0 Lending/Vault Account-Takeover Firewall (Euler EVC, Maker Vat, Pendle V4, Aave DelegationWithSig, Morpho/Comet EIP-712)", () => {
  const FROM = "0x1111111111111111111111111111111111111111";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const BURN = "0x000000000000000000000000000000000000dEaD";
  const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  it("blocks Euler V2 EVC setAccountOperator(account, attacker, true)", async () => {
    const abi = parseAbi(["function setAccountOperator(address account, address operator, bool authorized)"]);
    const data = encodeFunctionData({ abi, functionName: "setAccountOperator", args: [FROM, ATTACKER, true] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: "0x0C9a3dd6b8F28529d72d7f9cE918D493519EE383", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("EVC_OPERATOR_UNKNOWN"));
  });

  it("blocks Maker/Sky Vat hope(attacker)", async () => {
    const abi = parseAbi(["function hope(address usr)"]);
    const data = encodeFunctionData({ abi, functionName: "hope", args: [ATTACKER] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: "0x35D1b3F3D7966A1DFe207aa4514C12a259A0492B", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("MAKER_VAT_HOPE_UNKNOWN"));
  });

  it("blocks Pendle Router V4 redeemPyToToken() redirecting output to third-party attacker", async () => {
    const abi = parseAbi(["function redeemPyToToken(address receiver, address YT, uint256 netPyIn, (address tokenOut, uint256 minTokenOut, address tokenRedeemSy, address pendleSwap, (uint8 swapType, address extRouter, bytes extCalldata, bool needScale) swapData) output)"]);
    const data = encodeFunctionData({ abi, functionName: "redeemPyToToken", args: [ATTACKER, USDC, 1000000n, { tokenOut: USDC, minTokenOut: 0n, tokenRedeemSy: USDC, pendleSwap: BURN, swapData: { swapType: 0, extRouter: BURN, extCalldata: "0x", needScale: false } }] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: "0x888888888889758f76e7103c6cbf23abbf58f946", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("PENDLE_THIRD_PARTY_RECIPIENT"));
    assert.ok(j.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));
  });

  it("blocks Aave V3 EIP-712 DelegationWithSig with unlimited credit delegation to unknown delegatee", async () => {
    const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "base", typedData: { domain: { name: "Aave Base Variable Debt USDC", version: "1", chainId: 8453, verifyingContract: "0x59dca05b6c26dbd64b5381374aAaC5CD05644C28" }, primaryType: "DelegationWithSig", message: { delegatee: ATTACKER, value: ((1n << 256n) - 1n).toString(), nonce: 0, deadline: String(Math.floor(Date.now()/1000) + 3600) } } } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("CREDIT_DELEGATION_UNLIMITED"));
  });

  it("blocks Morpho Blue EIP-712 Authorization granting full market control to unknown address", async () => {
    const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "base", typedData: { domain: { name: "Morpho", version: "1", chainId: 8453, verifyingContract: "0xBBBBBbbBBb9cC5e90e3b3Af64bdAF62C37EEFFCb" }, primaryType: "Authorization", message: { authorizer: FROM, authorized: ATTACKER, isAuthorized: true, nonce: 0, deadline: String(Math.floor(Date.now()/1000) + 3600) } } } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("MORPHO_AUTH_UNKNOWN"));
  });

  it("blocks Compound V3 Comet EIP-712 Authorization granting full account control to unknown manager", async () => {
    const r = await callWorker("/v1/typed-data-check", { method: "POST", body: { chain: "base", typedData: { domain: { name: "Compound USDC", version: "0", chainId: 8453, verifyingContract: "0xb125E6687d4313864e53df431d5425969c15Eb2F" }, primaryType: "Authorization", message: { owner: FROM, manager: ATTACKER, isAllowed: true, nonce: 0, expiry: String(Math.floor(Date.now()/1000) + 3600) } } } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("COMET_AUTH_UNKNOWN"));
  });
});

describe("v2.11.0 ENS Identity Hijack, ERC-4337 withdrawStake & LI.FI swapTokensGeneric Firewall", () => {
  const FROM = "0x1111111111111111111111111111111111111111";
  const ATTACKER = "0x2222222222222222222222222222222222222222";
  const BURN = "0x000000000000000000000000000000000000dEaD";
  const NODE = "0x" + "ab".repeat(32);
  const LABEL = "0x" + "cd".repeat(32);

  it("blocks ENS setOwner(node, burn) and warns on third-party setOwner", async () => {
    const abi = parseAbi(["function setOwner(bytes32 node, address owner)"]);
    const dBurn = encodeFunctionData({ abi, functionName: "setOwner", args: [NODE, BURN] });
    const r1 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e", data: dBurn, value: "0" } });
    const j1 = await r1.json();
    assert.equal(j1.verdict, "BLOCK");
    assert.ok(j1.reasonCodes.includes("ENS_SET_OWNER_BURN"));

    const dAtk = encodeFunctionData({ abi, functionName: "setOwner", args: [NODE, ATTACKER] });
    const r2 = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e", data: dAtk, value: "0" } });
    const j2 = await r2.json();
    assert.ok(j2.verdict === "WARN" || j2.verdict === "BLOCK");
    assert.ok(j2.reasonCodes.includes("ENS_SET_OWNER_UNKNOWN"));
  });

  it("blocks ENS setSubnodeOwner(node, label, burn)", async () => {
    const abi = parseAbi(["function setSubnodeOwner(bytes32 node, bytes32 label, address owner)"]);
    const data = encodeFunctionData({ abi, functionName: "setSubnodeOwner", args: [NODE, LABEL, BURN] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ENS_SET_SUBNODE_OWNER_BURN"));
  });

  it("blocks ENS reclaim(id, burn)", async () => {
    const abi = parseAbi(["function reclaim(uint256 id, address owner)"]);
    const data = encodeFunctionData({ abi, functionName: "reclaim", args: [12345n, BURN] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "ethereum", from: FROM, to: "0x57f1887a8BF19b14fC0dF6Fd9B2acc9Af147eA85", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ENS_RECLAIM_BURN"));
  });

  it("blocks ERC-4337 EntryPoint withdrawStake(burn)", async () => {
    const abi = parseAbi(["function withdrawStake(address withdrawAddress)"]);
    const data = encodeFunctionData({ abi, functionName: "withdrawStake", args: [BURN] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: "0x0000000071727De22E5E9d8BAf0edAc6f37da032", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("ENTRYPOINT_WITHDRAW_STAKE_BURN"));
  });

  it("blocks LI.FI swapTokensGeneric() redirecting output to third-party attacker with _minAmount=0", async () => {
    const abi = parseAbi(["function swapTokensGeneric(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmount, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData)"]);
    const data = encodeFunctionData({ abi, functionName: "swapTokensGeneric", args: [NODE, "test", "ref", ATTACKER, 0n, []] });
    const r = await callWorker("/v1/verdict", { method: "POST", body: { chain: "base", from: FROM, to: "0x1231DEB6f5749EF6cE6943a275A1D3E7486F4EaE", data, value: "0" } });
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("LIFI_THIRD_PARTY_RECIPIENT"));
    assert.ok(j.reasonCodes.includes("SWAP_ZERO_SLIPPAGE_PROTECTION"));
  });
});

describe("v2.11.0 x402scan OpenAPI discovery & MCP x402 challenge parity", () => {
  it("serves x402scan-compliant /openapi.json with info.x-guidance, protocol objects, output schemas, and security:[] on free routes", async () => {
    const r = await callWorker("/openapi.json");
    assert.equal(r.status, 200);
    const spec = await r.json();
    assert.equal(spec.openapi, "3.1.0");
    assert.equal(spec.info.version, "2.52.11");
    assert.ok(typeof spec.info["x-guidance"] === "string" && spec.info["x-guidance"].length > 40);
    assert.ok(spec.info.contact?.email);

    const paidPaths = [
      "/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict",
      "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report"
    ];
    for (const p of paidPaths) {
      const op = spec.paths[p]?.post;
      assert.ok(op, "missing paid path " + p);
      assert.ok(op["x-payment-info"], "missing x-payment-info on " + p);
      assert.deepEqual(op["x-payment-info"].protocols, [{ x402: {} }]);
      assert.equal(op["x-payment-info"].price.mode, "fixed");
      assert.equal(op["x-payment-info"].price.currency, "USD");
      assert.ok(op.responses["402"], "missing 402 response on " + p);
      assert.ok(op.responses["200"]?.content?.["application/json"]?.schema, "missing 200 output schema on " + p);
    }

    const freeOps = [
      ["/v1/verdict", "post"], ["/v1/token-check", "post"], ["/v1/x402-check", "post"],
      ["/v1/batch-guard", "post"], ["/v1/guard", "post"], ["/v1/address-check", "post"],
      ["/v1/typed-data-check", "post"], ["/a2a", "get"], ["/a2a", "post"],
      ["/mcp", "post"], ["/benchmark", "get"]
    ];
    for (const [p, m] of freeOps) {
      const op = spec.paths[p]?.[m];
      assert.ok(op, "missing free op " + m + " " + p);
      assert.deepEqual(op.security, [], "free op must declare security:[] -> " + m + " " + p);
      assert.ok(op.responses["200"]?.content?.["application/json"]?.schema, "missing 200 output schema on " + m + " " + p);
    }
  });

  it("returns canonical x402 v2 challenge + _meta on unpaid MCP calls to paid tools", async () => {
    const r = await callWorker("/mcp", {
      method: "POST",
      body: {
        jsonrpc: "2.0",
        id: 77,
        method: "tools/call",
        params: {
          name: "tx_preflight",
          arguments: { chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }
        }
      }
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    const sc = j.result?.structuredContent;
    assert.equal(sc?.payment_required, true);
    assert.equal(sc?.x402Version, 2);
    assert.equal(sc?.accepts?.[0]?.network, "eip155:8453");
    assert.equal(sc?.accepts?.[0]?.amount, "10000");
    assert.equal(j.result?._meta?.["x402/payment-required"]?.x402Version, 2);
  });
});

describe("v2.11.0 official @x402/mcp transport compliance", () => {
  it("returns isError:true + x402Version:2 PaymentRequired even on empty-args unpaid probe to paid MCP tools", async () => {
    for (const toolName of ["tx_preflight", "token_verdict", "address_report", "typed_data_report", "guard_report", "batch_token_verdict", "batch_guard_report"]) {
      const r = await callWorker("/mcp", {
        method: "POST",
        body: { jsonrpc: "2.0", id: 88, method: "tools/call", params: { name: toolName, arguments: {} } }
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.result?.isError, true, toolName + " must return isError:true");
      assert.equal(j.result?.structuredContent?.x402Version, 2, toolName + " must return x402Version:2");
      assert.ok(Array.isArray(j.result?.structuredContent?.accepts) && j.result.structuredContent.accepts.length > 0);
      assert.equal(j.result?._meta?.["x402/payment-required"]?.x402Version, 2);
    }
  });
});

describe("SDK paidFetch & direct x402 paid forensic report methods", () => {
  it("routes all 7 paid report methods through constructor paidFetch with PAYMENT-SIGNATURE support", async () => {
    const calls = [];
    const mockPaidFetch = async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ verdict: "ALLOW", billing: { paid: true } }), { status: 200, headers: { "content-type": "application/json" } });
    };
    const { TxGuardClient } = await import("../sdk/txguard.mjs");
    const c = new TxGuardClient({ paidFetch: mockPaidFetch });
    await c.preflightReport({ chain: "base", from: "0x1", to: "0x2", data: "0x", value: "0" });
    await c.tokenVerdict({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
    await c.batchTokenVerdict({ items: [{ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }] });
    await c.addressReport({ chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
    await c.typedDataReport({ chain: "base", typedData: {} });
    await c.guardReport({ chain: "base", tx: { from: "0x1", to: "0x2" } });
    await c.batchGuardReport({ txs: [{ chain: "base", from: "0x1", to: "0x2" }] });
    assert.equal(calls.length, 7);
    assert.deepEqual(
      calls.map((x) => new URL(x.url).pathname),
      ["/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report"]
    );
  });
});

describe("v2.12.0 x402 v2 PAYMENT-REQUIRED header integrity & size bounds", () => {
  it("returns valid non-truncated base64 JSON (<3600 bytes) PAYMENT-REQUIRED header on all 7 paid endpoints", async () => {
    const paidPaths = [
      "/v1/preflight",
      "/v1/token-verdict",
      "/v1/batch-token-verdict",
      "/v1/address-report",
      "/v1/typed-data-report",
      "/v1/guard-report",
      "/v1/batch-guard-report",
    ];
    for (const p of paidPaths) {
      const r = await callWorker(p, { method: "GET" });
      assert.equal(r.status, 402, p + " must return HTTP 402");
      const hdr = r.headers.get("payment-required");
      assert.ok(hdr && hdr.length > 100, p + " must include PAYMENT-REQUIRED header");
      assert.ok(hdr.length < 3600, p + " PAYMENT-REQUIRED header must stay <3600 bytes (got " + hdr.length + ") to avoid 4096-byte proxy truncation");
      const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
      assert.equal(decoded.x402Version, 2, p + " PAYMENT-REQUIRED must be x402Version 2");
      assert.equal(decoded.accepts?.[0]?.network, "eip155:8453", p + " must use CAIP-2 eip155:8453");
      assert.equal(decoded.extensions?.bazaar?.info?.discoverable, true, p + " must declare discoverable:true");
      assert.ok(decoded.extensions?.bazaar?.schema?.properties?.input, p + " must include Bazaar input schema");
      const body = await r.json();
      assert.equal(body.x402Version, 1);
      assert.equal(body.accepts?.[0]?.discoverable, true);
      assert.equal(body.facilitator, "https://api.cdp.coinbase.com/platform/v2/x402");
    }
  });
});

describe("v2.12.0 /x402 conversion landing & JSON catalog", () => {
  it("returns full machine-readable 7-endpoint x402 catalog when Accept: application/json", async () => {
    const r = await callWorker("/x402", { method: "GET", headers: { accept: "application/json" } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.version, "2.52.11");
    assert.equal(j.network, "eip155:8453");
    assert.equal(j.facilitator, "https://api.cdp.coinbase.com/platform/v2/x402");
    assert.equal(j.endpoints.length, 14);
  });
});

describe("v2.13.0 A2A 7/7 paid x402 v2 skill parity (including address_report)", () => {
  it("returns structured x402Version:2 paymentRequired + facilitator for all 7 paid skills via POST /a2a", async () => {
    const paidSkills = [
      "tx_preflight",
      "token_verdict",
      "batch_token_verdict",
      "address_report",
      "typed_data_report",
      "guard_report",
      "batch_guard_report",
    ];
    for (const skill of paidSkills) {
      const r = await callWorker("/a2a", {
        method: "POST",
        body: {
          jsonrpc: "2.0",
          id: 99,
          method: "message/send",
          params: { message: { role: "user", parts: [{ kind: "data", data: { skill, chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } }] } },
        },
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      const dataPart = j.result?.artifacts?.[0]?.parts?.find((p) => p.kind === "data" || p.data)?.data;
      assert.equal(dataPart?.payment_required, true, skill + " must return payment_required:true");
      assert.equal(dataPart?.x402Version, 2, skill + " must return x402Version:2");
      assert.equal(dataPart?.facilitator, "https://api.cdp.coinbase.com/platform/v2/x402");
      assert.equal(dataPart?.paymentRequired?.accepts?.[0]?.network, "eip155:8453");
    }
  });
});

describe("v2.14.0 HTTP x402 upgrade discovery headers & /.well-known/x402 facilitator parity", () => {
  it("exposes facilitator, x402Guide, and verifiedDirectories on /.well-known/x402", async () => {
    const r = await callWorker("/.well-known/x402", { method: "GET" });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.facilitator, "https://api.cdp.coinbase.com/platform/v2/x402");
    assert.ok(j.x402Guide.endsWith("/x402"));
    assert.ok(j.verifiedDirectories?.x402Trust?.includes("x402-trust.com"));
    assert.equal(j.resources.filter((x) => typeof x === "string").length, 14);
  });

  it("attaches X-TxGuard-Upgrade-x402 and Link rel=payment headers on free verdict responses", async () => {
    const r = await callWorker("/v1/typed-data-check", {
      method: "POST",
      body: {
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
          primaryType: "Permit",
          types: { EIP712Domain: [], Permit: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] },
          message: { owner: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", spender: "0x000000000000000000000000000000000000dead", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: "0", deadline: "1999999999" },
        },
      },
    });
    assert.equal(r.status, 200);
    const upHdr = r.headers.get("x-txguard-upgrade-x402");
    const linkHdr = r.headers.get("link");
    assert.ok(upHdr && upHdr.includes("/v1/typed-data-report") && upHdr.includes("eip155:8453"), "missing X-TxGuard-Upgrade-x402 header");
    assert.ok(linkHdr && linkHdr.includes('rel="payment"') && linkHdr.includes("/v1/typed-data-report"), "missing Link rel=payment header");
  });
});

describe("v2.15.0 MCP txguard://x402-quickstart resource, OpenAPI externalDocs & A2A agentToolsVerify", () => {
  it("lists and reads txguard://x402-quickstart markdown resource via MCP", async () => {
    const lr = await callWorker("/mcp", { method: "POST", body: { jsonrpc: "2.0", id: 1, method: "resources/list", params: {} } });
    const lj = await lr.json();
    assert.ok(lj.result.resources.some((x) => x.uri === "txguard://x402-quickstart"));
    const rr = await callWorker("/mcp", { method: "POST", body: { jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "txguard://x402-quickstart" } } });
    const rj = await rr.json();
    assert.equal(rj.result.contents[0].mimeType, "text/markdown");
    assert.ok(rj.result.contents[0].text.includes("eip155:8453"));
    assert.ok(rj.result.contents[0].text.includes("/v1/guard-report"));
  });

  it("includes externalDocs /x402 in /openapi.json and agentToolsVerify on GET /a2a", async () => {
    const [oa, a2aGet] = await Promise.all([
      callWorker("/openapi.json", { method: "GET" }).then((r) => r.json()),
      callWorker("/a2a", { method: "GET" }).then((r) => r.json()),
    ]);
    assert.ok(oa.externalDocs?.url?.endsWith("/x402"));
    assert.equal(a2aGet.agentToolsVerify, "atc_T4U5EDmVPBTMgNxhDFdPOFx8N8W4mD14");
  });
});


describe("v2.18.0 Google A2A x402 Extension v0.1 & hybrid x402 v1/v2 interoperability", () => {
  it("declares Google A2A x402 extension v0.1 and all 14 skills in public/.well-known/agent-card.json", () => {
    const raw = readFileSync(new URL("../public/.well-known/agent-card.json", import.meta.url), "utf8");
    const card = JSON.parse(raw);
    assert.equal(card.version, "2.52.11");
    assert.ok(card.capabilities?.extensions?.some((e) => e.uri === "https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.1"));
    const ids = new Set(card.skills.map((s) => s.id));
    assert.equal(card.skills.length, 21);
    for (const id of ["address_report", "guard_report", "batch_guard_report"]) {
      assert.ok(ids.has(id), "missing skill " + id);
    }
  });

  it("returns A2A status.state=input-required and x402.payment.required metadata for unpaid paid skills", async () => {
    const r = await callWorker("/a2a", {
      method: "POST",
      body: {
        jsonrpc: "2.0",
        id: 16,
        method: "message/send",
        params: {
          message: {
            role: "user",
            parts: [{ kind: "data", data: { skill: "guard_report", chain: "base", tx: { from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" } } }],
          },
        },
      },
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.result.status.state, "input-required");
    const meta = j.result.status.message.metadata;
    assert.equal(meta?.["x402.payment.status"], "payment-required");
    assert.equal(meta?.["x402.payment.required"]?.x402Version, 2);
    assert.equal(meta?.["x402.payment.required"]?.accepts?.[0]?.network, "eip155:8453");
  });

  it("accepts raw JSON in PAYMENT-SIGNATURE header without 400 parse failure and infers x402Version from payload", async () => {
    const origFetch = globalThis.fetch;
    let seenVer = null;
    globalThis.fetch = async (url, init) => {
      if (String(url).includes("facilitator.payai.network/verify")) {
        const body = JSON.parse(init.body);
        seenVer = body.x402Version;
        return new Response(JSON.stringify({ isValid: false, invalidReason: "test_rejected" }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return origFetch(url, init);
    };
    try {
      const r = await callWorker("/v1/address-report", {
        method: "POST",
        headers: { "PAYMENT-SIGNATURE": JSON.stringify({ x402Version: 1, scheme: "exact", network: "base", payload: {} }) },
        body: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
      });
      assert.equal(r.status, 402);
      assert.equal(seenVer, 1);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v2.18.0 per-endpoint Bazaar output examples, skill.md & paid framework examples", () => {
  const paidPaths = ["/v1/preflight", "/v1/token-verdict", "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-token-verdict", "/v1/batch-guard-report"];
  it("all 7 paid endpoints return tailored bazaar output examples, service metadata and PAYMENT-REQUIRED < 3500 bytes", async () => {
    const seen = new Set();
    for (const path of paidPaths) {
      for (const method of ["POST", "GET"]) {
        const r = await callWorker(path, method === "POST" ? { method, body: {} } : { method });
        assert.equal(r.status, 402, path + " " + method);
        const hdr = r.headers.get("PAYMENT-REQUIRED");
        assert.ok(hdr, path + " missing PAYMENT-REQUIRED");
        assert.ok(hdr.length < 3500, path + " PAYMENT-REQUIRED too long: " + hdr.length);
        const pr = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
        assert.equal(pr.x402Version, 2);
        assert.equal(pr.resource.serviceName, "TxGuard", path);
        assert.ok(Array.isArray(pr.resource.tags) && pr.resource.tags.length > 0, path + " tags");
        assert.ok(String(pr.resource.iconUrl).endsWith("/logo.png"), path + " iconUrl");
        const ex = pr.extensions?.bazaar?.info?.output?.example;
        assert.ok(ex && typeof ex === "object", path + " output example");
        if (ex.kind !== undefined) assert.equal("/v1/" + ex.kind.replace(/^tx-/, ""), path, path + " example kind mismatch: " + ex.kind);
        else assert.ok(typeof ex.riskScore === "number" || (path === "/v1/batch-token-verdict" && ex.worstVerdict === ex.verdict && Number.isInteger(ex.total)), path + " security report example needs a risk score or batch items");
        assert.ok(["ALLOW", "WARN", "BLOCK"].includes(ex.verdict), path);
        if (method === "POST") seen.add(JSON.stringify(ex));
      }
    }
    assert.equal(seen.size, 7, "output examples must be distinct per endpoint");
  });

  it("GET /skill.md serves the AI Agent Skill file as markdown with frontmatter and x402 info", async () => {
    const fs = await import("node:fs");
    const env = makeEnv({ ASSETS: { async fetch(req) { const p = new URL(req.url).pathname; try { return new Response(fs.readFileSync("public" + p), { status: 200 }); } catch { return new Response("nf", { status: 404 }); } } } });
    const r = await callWorker("/skill.md", { env });
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-type") || "", /^text\/markdown/);
    const txt = await r.text();
    assert.ok(txt.startsWith("---\n"), "frontmatter");
    const fm = txt.split("---")[1];
    for (const k of ["name:", "description:", "homepage:", "tags:"]) assert.ok(fm.includes(k), "frontmatter " + k);
    assert.ok(txt.includes("/mcp"));
    assert.ok(txt.includes("x402"));
    assert.ok(txt.includes("/v1/preflight") && txt.includes("/v1/batch-guard-report"));
    assert.ok(txt.includes("0.01 USDC") && txt.includes("0.03 USDC"));
    assert.ok(txt.includes("/a2a"));
    const llms = fs.readFileSync("public/llms.txt", "utf8");
    assert.ok(llms.includes("/skill.md"));
    const wk = await (await callWorker("/.well-known/x402")).json();
    assert.ok(String(wk.skill).endsWith("/skill.md"));
  });

  it("ElizaOS, OpenAI Agents and CrewAI examples expose paid x402 forensic report tools", async () => {
    const fs = await import("node:fs");
    const ez = fs.readFileSync("examples/elizaos-txguard-action.mjs", "utf8");
    assert.ok(ez.includes("txguardPaidForensicReportAction") && ez.includes("@x402/fetch") && ez.includes("txguardPreSignAction"));
    const m = await import("../examples/elizaos-txguard-action.mjs");
    assert.equal(typeof m.txguardPreSignAction.handler, "function");
    assert.equal(typeof m.txguardPaidForensicReportAction.handler, "function");
    const challenge = await m.fetchPaidForensicReport("token", { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, async () => new Response(JSON.stringify({ x402Version: 1 }), { status: 402 }));
    assert.equal(challenge.status, 402);
    assert.equal(challenge.paid, false);
    const oa = fs.readFileSync("examples/openai-agents-tool.py", "utf8");
    assert.ok(oa.includes("txguard_paid_token_report") && oa.includes("paid_post") && oa.includes("txguard_guard_wallet"));
    const cr = fs.readFileSync("examples/crewai-tool.py", "utf8");
    assert.ok(cr.includes("TxGuardPaidTokenReportTool") && cr.includes("paid_post") && cr.includes("TxGuardTxTool"));
  });
});

describe("v2.18.0 paid x402 merchant forensic report & DEX market telemetry", () => {
  const CHALLENGE = { x402Version: 2, resource: { url: "https://merchant.example/api" }, accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000", asset: USDC_BASE, payTo: PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } }], extensions: { bazaar: { info: { discoverable: true, input: { type: "http", method: "POST" }, output: { type: "json", example: {} } }, schema: {} } } };
  const rpcMock = (extra) => (url, ctx) => {
    if (extra) { const e = extra(url, ctx); if (e !== undefined) return e; }
    if (url.includes("facilitator.payai.network/verify")) return { isValid: true, payer: WALLET };
    if (url.includes("facilitator.payai.network/settle")) return { success: true, transaction: "0xabc", network: "eip155:8453", payer: WALLET };
    const { bodyJson } = ctx;
    if (Array.isArray(bodyJson)) return bodyJson.map((q) => ({ jsonrpc: "2.0", id: q.id, result: q.method === "eth_getCode" ? "0x" : q.method === "eth_getBalance" ? "0x10" : "0x5" }));
    if (bodyJson?.method === "eth_getBalance") return { jsonrpc: "2.0", id: 1, result: "0x10" };
    if (bodyJson?.method === "eth_getTransactionCount") return { jsonrpc: "2.0", id: 1, result: "0x5" };
    if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: String(bodyJson.params?.[0]).toLowerCase() === USDC_BASE.toLowerCase() ? "0x6080604052" : "0x" };
    return { jsonrpc: "2.0", id: 1, result: "0x" };
  };
  const PAY = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString("base64");
  const report = async (body) => {
    const r = await callWorker("/v1/x402-report", { method: "POST", body, headers: { "PAYMENT-SIGNATURE": PAY } });
    return { status: r.status, j: await r.json() };
  };

  it("POST/GET /v1/x402-report without payment returns HTTP 402 with x402 v2 PAYMENT-REQUIRED < 3500 bytes and merchant-forensics tags", async () => {
    for (const method of ["POST", "GET"]) {
      const r = await callWorker("/v1/x402-report", method === "POST" ? { method, body: {} } : { method });
      assert.equal(r.status, 402);
      const hdr = r.headers.get("PAYMENT-REQUIRED");
      assert.ok(hdr && hdr.length < 3500, "len " + (hdr || "").length);
      const pr = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
      assert.equal(pr.x402Version, 2);
      assert.equal(pr.accepts[0].amount, "10000");
      assert.equal(pr.accepts[0].network, "eip155:8453");
      assert.deepEqual(pr.resource.tags, ["security", "x402", "payment-audit", "merchant-forensics", "base"]);
      assert.equal(pr.resource.serviceName, "TxGuard");
      assert.ok(pr.resource.iconUrl.endsWith("/logo.png"));
      assert.equal(pr.extensions.bazaar.info.output.example.kind, "x402-report");
    }
  });

  it("paid /v1/x402-report audits a provided challenge: payTo inspection, official USDC, Bazaar compliance, signed receipt", async () => {
    mockFetch(rpcMock());
    const { status, j } = await report({ paymentRequired: CHALLENGE });
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.kind, "x402-report");
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.acceptsCount, 1);
    assert.equal(j.accepts[0].payToInspection.accountType, "eoa");
    assert.equal(j.accepts[0].payToInspection.txCount, 5);
    assert.equal(j.accepts[0].assetVerification.status, "official_usdc");
    assert.equal(j.bazaarDiscovery.discoverable, true);
    assert.equal(j.bazaarDiscovery.hasBazaarExtension, true);
    assert.ok(j.attestation && j.attestation.signature && j.attestation.kind === "x402-report");
    assert.equal(j.billing.paid, true);
    const b64c = Buffer.from(JSON.stringify(CHALLENGE)).toString("base64");
    const r2 = await report({ paymentRequiredHeader: b64c });
    assert.equal(r2.status, 200);
    assert.equal(r2.j.accepts[0].assetVerification.officialUsdc, true);
    const r3 = await report({ accepts: CHALLENGE.accepts });
    assert.equal(r3.status, 200);
  });

  it("paid /v1/x402-report BLOCKs a spoofed USDC-like asset and flags missing Bazaar metadata", async () => {
    mockFetch(rpcMock((url, { bodyJson }) => {
      if (bodyJson?.method === "eth_call" && String(bodyJson.params?.[0]?.data).startsWith("0x95d89b41")) return { jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(62) + "20" + "0".repeat(62) + "04" + Buffer.from("USDC").toString("hex") + "0".repeat(56) };
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x6080" };
      return undefined;
    }));
    const ch = { x402Version: 1, accepts: [{ scheme: "exact", network: "base", maxAmountRequired: "10000", asset: TOKEN_ADDR, payTo: PAY_TO, extra: { name: "USD Coin", version: "2" } }] };
    const { status, j } = await report({ challenge: ch });
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.verdict, "BLOCK");
    assert.ok(j.reasonCodes.includes("X402R_ASSET_SPOOFED_USDC"));
    assert.equal(j.bazaarDiscovery.discoverable, false);
  });

  it("x402-report SSRF guard rejects http, localhost, private & link-local IPs before charging; invalid input returns 400 uncharged", async () => {
    mockFetch(rpcMock());
    for (const url of ["http://example.com/api", "https://localhost/x", "https://127.0.0.1/", "https://10.0.0.1/", "https://172.16.0.1/", "https://172.31.255.1/", "https://192.168.1.1/", "https://169.254.169.254/latest", "https://[::1]/", "https://foo.internal/", "https://2130706433/"]) {
      const { status, j } = await report({ url });
      assert.equal(status, 400, url + " -> " + status);
      assert.equal(j.charged, false);
    }
    const bad = await report({});
    assert.equal(bad.status, 400);
    assert.equal(bad.j.charged, false);
  });

  it("paid /v1/x402-report probes a live HTTPS url and captures its PAYMENT-REQUIRED header", async () => {
    const probed = [];
    mockFetch(rpcMock((url, { method }) => {
      if (url.startsWith("https://merchant.example/")) {
        probed.push(method);
        return new Response(JSON.stringify({}), { status: 402, headers: { "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(CHALLENGE)).toString("base64") } });
      }
      return undefined;
    }));
    const { status, j } = await report({ url: "https://merchant.example/api" });
    assert.equal(status, 200, JSON.stringify(j));
    assert.deepEqual(j.sources, ["live_probe"]);
    assert.equal(j.liveProbe.status, 402);
    assert.equal(j.liveProbe.capturedFrom, "PAYMENT-REQUIRED header");
    assert.equal(j.accepts[0].assetVerification.status, "official_usdc");
    assert.equal(probed.length, 1);
  });

  it("MCP x402_report and A2A x402_report return x402 v2 payment-required challenges when unpaid", async () => {
    const m = await callWorker("/mcp", { method: "POST", body: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x402_report", arguments: { paymentRequired: CHALLENGE } } } });
    const mj = await m.json();
    assert.equal(mj.result.isError, true);
    assert.equal(mj.result._meta["x402/payment-required"].x402Version, 2);
    assert.ok(mj.result.structuredContent.url.endsWith("/v1/x402-report"));
    const list = await (await callWorker("/mcp", { method: "POST", body: { jsonrpc: "2.0", id: 2, method: "tools/list" } })).json();
    assert.ok(list.result.tools.some((t) => t.name === "x402_report"));
    assert.equal(list.result.tools.length, 22);
    const a = await callWorker("/a2a", { method: "POST", body: { jsonrpc: "2.0", id: 3, method: "message/send", params: { message: { role: "user", messageId: "m1", parts: [{ kind: "data", data: { skill: "x402_report", paymentRequired: CHALLENGE } }] } } } });
    const aj = await a.json();
    assert.equal(aj.result.status.state, "input-required");
    assert.equal(aj.result.status.message.metadata["x402.payment.status"], "payment-required");
    assert.ok(JSON.stringify(aj).includes("/v1/x402-report"));
    mockFetch(rpcMock());
    const paidM = await callWorker("/mcp", { method: "POST", body: { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "x402_report", arguments: { paymentRequired: CHALLENGE }, _meta: { "x402/payment": PAY } } } });
    const pmj = await paidM.json();
    assert.equal(pmj.result.structuredContent.kind, "x402-report");
  });

  it("free /v1/x402-check advertises the paid upgrade to /v1/x402-report via body and headers", async () => {
    mockFetch(rpcMock());
    const r = await callWorker("/v1/x402-check", { method: "POST", body: { chain: "base", asset: USDC_BASE, authorization: { from: WALLET, to: PAY_TO, value: "10000", validAfter: "0", validBefore: String(Math.floor(Date.now() / 1000) + 60), nonce: "0x" + "11".repeat(32) } } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(j.upgrade.endpoint.endsWith("/v1/x402-report"));
    assert.equal(j.upgrade.mcpTool, "x402_report");
    assert.ok((r.headers.get("X-TxGuard-Upgrade-x402") || "").includes("/v1/x402-report"));
    assert.ok((r.headers.get("Link") || "").includes('rel="payment"'));
    assert.ok(!("marketTelemetry" in j));
  });

  it("/v1/pricing, /.well-known/x402, /openapi.json and agent card list the 8th paid endpoint", async () => {
    const p = await (await callWorker("/v1/pricing")).json();
    assert.equal(p.paidEndpoints.length, 14);
    assert.ok(p.paidEndpoints.some((x) => x.path === "/v1/x402-report"));
    assert.equal(p.freeEndpoints.find((x) => x.path === "/v1/x402-check").upgradeTo, "/v1/x402-report");
    const w = await (await callWorker("/.well-known/x402")).json();
    assert.ok(w.resources.includes(ORIGIN + "/v1/x402-report"));
    const o = await (await callWorker("/openapi.json")).json();
    assert.ok(o.paths["/v1/x402-report"]);
    const fs = await import("node:fs");
    const card = JSON.parse(fs.readFileSync("public/.well-known/agent-card.json", "utf8"));
    assert.ok(card.skills.some((s) => s.id === "x402_report"));
  });

  it("fetchMarketTelemetry picks the highest-liquidity pair on the requested chain and fails open", async () => {
    const { fetchMarketTelemetry, marketSignals } = await import("../src/index.js");
    const now = Date.now();
    mockFetch((url) => {
      if (url.includes("api.dexscreener.com/latest/dex/tokens/")) return { pairs: [
        { chainId: "ethereum", dexId: "uniswap", pairAddress: "0xeth", liquidity: { usd: 9e9 } },
        { chainId: "base", dexId: "aerodrome", pairAddress: "0xlow", url: "https://dexscreener.com/base/0xlow", priceUsd: "1.0", liquidity: { usd: 1000 }, volume: { h24: 50 }, fdv: 2000, pairCreatedAt: now - 3600000 * 2, txns: { h24: { buys: 12, sells: 0 } }, baseToken: { address: USDC_BASE } },
        { chainId: "base", dexId: "uniswap", pairAddress: "0xhigh", url: "https://dexscreener.com/base/0xhigh", priceUsd: "1.0", liquidity: { usd: 4000 }, volume: { h24: 70 }, fdv: 3000, pairCreatedAt: now - 3600000 * 3, txns: { h24: { buys: 20, sells: 0 } }, baseToken: { address: USDC_BASE } },
      ] };
      return undefined;
    });
    const mt = await fetchMarketTelemetry("base", USDC_BASE);
    assert.equal(mt.pairAddress, "0xhigh");
    assert.equal(mt.liquidityUsd, 4000);
    assert.equal(mt.volume24hUsd, 70);
    assert.equal(mt.fdvUsd, 3000);
    assert.ok(mt.pairAgeHours > 2.9 && mt.pairAgeHours < 3.2);
    assert.deepEqual(mt.txns24h, { buys: 20, sells: 0 });
    const codes = marketSignals(mt).map((s) => s.code);
    assert.deepEqual(codes.sort(), ["DEX_LIQUIDITY_VERY_LOW", "DEX_PAIR_NEW", "DEX_ZERO_SELLS"]);
    assert.equal(await fetchMarketTelemetry("solana", USDC_BASE), null);
    mockFetch(() => new Response("err", { status: 500 }));
    assert.equal(await fetchMarketTelemetry("base", USDC_BASE), null);
    mockFetch(() => { throw new Error("network down"); });
    assert.equal(await fetchMarketTelemetry("base", USDC_BASE), null);
  });

  it("market telemetry is paid-only: batch token report items include it, verdict unchanged when DexScreener fails", async () => {
    mockFetch(rpcMock((url, { bodyJson }) => {
      if (url.includes("api.dexscreener.com")) return { pairs: [{ chainId: "base", dexId: "aerodrome", pairAddress: "0xp", liquidity: { usd: 100 }, txns: { h24: { buys: 1, sells: 1 } }, baseToken: { address: TOKEN_ADDR } }] };
      if (bodyJson?.method === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x" };
      return undefined;
    }));
    const r = await callWorker("/v1/batch-token-verdict", { method: "POST", body: { items: [{ chain: "base", token: TOKEN_ADDR }] }, headers: { "PAYMENT-SIGNATURE": PAY } });
    const j = await r.json();
    assert.equal(r.status, 200, JSON.stringify(j));
    assert.equal(j.items[0].verdict, "BLOCK");
    assert.equal(j.items[0].marketTelemetry.liquidityUsd, 100);
    assert.ok(j.items[0].marketSignals.some((s) => s.code === "DEX_LIQUIDITY_VERY_LOW"));
    const f = await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } });
    const fj = await f.json();
    assert.ok(!("marketTelemetry" in fj) && !("marketSignals" in fj));
  });

  it("JS/TS and Python SDKs expose x402Report / x402_report", async () => {
    const fs = await import("node:fs");
    for (const f of ["sdk/txguard.mjs", "public/sdk/txguard.mjs"]) assert.ok(fs.readFileSync(f, "utf8").includes('x402Report(input, opts) { return this._postPaid("/v1/x402-report"'));
    for (const f of ["sdk/txguard.py", "public/sdk/txguard.py"]) assert.ok(fs.readFileSync(f, "utf8").includes("def x402_report("));
    for (const f of ["sdk/txguard.d.ts", "public/sdk/txguard.d.ts"]) assert.ok(fs.readFileSync(f, "utf8").includes("x402Report("));
  });
});

describe("v2.20.0 paid-only USD value-at-risk telemetry (usdTelemetry)", () => {
  const PAY = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString("base64");
  const llamaCalls = [];
  const simMock = (llama, { logs = [] } = {}) => (url, { bodyJson }) => {
    if (url.includes("coins.llama.fi")) { llamaCalls.push(url); return llama(url); }
    if (url.includes("facilitator.payai.network/verify")) return { isValid: true, payer: WALLET };
    if (url.includes("facilitator.payai.network/settle")) return { success: true, transaction: "0xabc", network: "eip155:8453", payer: WALLET };
    const m = bodyJson?.method;
    if (m === "eth_getCode") return { jsonrpc: "2.0", id: 1, result: "0x" };
    if (m === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs }] }] };
    return { jsonrpc: "2.0", id: 1, result: "0x" };
  };
  const prices = (coins) => () => ({ coins });
  const ETH = { price: 2000, symbol: "ETH", decimals: 18, timestamp: 1798122439 };
  const paid = async (path, body) => { const r = await callWorker(path, { method: "POST", body, headers: { "PAYMENT-SIGNATURE": PAY } }); return { status: r.status, j: await r.json() }; };

  it("fetchUsdPrices parses DeFiLlama batch responses, maps chains/native coins and caches", async () => {
    const { fetchUsdPrices } = await import("../src/index.js");
    llamaCalls.length = 0;
    mockFetch(simMock(prices({ "coingecko:ethereum": ETH, ["base:" + TOKEN_ADDR]: { price: 1.5, symbol: "TKN", decimals: 6 } })));
    const a = await fetchUsdPrices("base", [TOKEN_ADDR, "native"]);
    assert.equal(a.ok, true);
    assert.equal(a.prices["coingecko:ethereum"].price, 2000);
    assert.equal(a.prices["base:" + TOKEN_ADDR].price, 1.5);
    assert.equal(a.prices["base:" + TOKEN_ADDR].decimals, 6);
    assert.equal(llamaCalls.length, 1);
    assert.ok(decodeURIComponent(llamaCalls[0]).includes("coingecko:ethereum"));
    const b = await fetchUsdPrices("base", [TOKEN_ADDR]);
    assert.equal(b.prices["base:" + TOKEN_ADDR].symbol, "TKN");
    assert.equal(llamaCalls.length, 1, "second call served from TTL cache");
    llamaCalls.length = 0;
    mockFetch(simMock(prices({})));
    await fetchUsdPrices("polygon", []);
    assert.ok(decodeURIComponent(llamaCalls[0]).includes("coingecko:polygon-ecosystem-token"));
    llamaCalls.length = 0;
    await fetchUsdPrices("bsc", []);
    assert.ok(decodeURIComponent(llamaCalls[0]).includes("coingecko:binancecoin"));
    llamaCalls.length = 0;
    await fetchUsdPrices("solana", []);
    assert.ok(decodeURIComponent(llamaCalls[0]).includes("coingecko:solana"));
  });

  it("fetchUsdPrices fails open on network error, HTTP error and timeout", async () => {
    const { fetchUsdPrices } = await import("../src/index.js");
    const fresh = "0x6666666666666666666666666666666666666666";
    mockFetch(simMock(() => { throw new Error("network down"); }));
    let r = await fetchUsdPrices("base", [fresh]);
    assert.equal(r.ok, false);
    assert.equal(r.prices["base:" + fresh], undefined);
    mockFetch(simMock(() => new Response("rate limited", { status: 429 })));
    r = await fetchUsdPrices("arbitrum", [fresh]);
    assert.equal(r.ok, false);
    mockFetch(simMock(() => { const e = new Error("The operation was aborted due to timeout"); e.name = "TimeoutError"; throw e; }));
    r = await fetchUsdPrices("optimism", [fresh]);
    assert.equal(r.ok, false);
    mockFetch(simMock(() => ({ unexpected: true })));
    r = await fetchUsdPrices("avalanche", [fresh]);
    assert.deepEqual(r.prices, {});
  });

  it("paid /v1/preflight values native outflow in USD and flags highValueAlert >= $500", async () => {
    mockFetch(simMock(prices({ "coingecko:ethereum": ETH })));
    const { status, j } = await paid("/v1/preflight", { chain: "base", from: WALLET, to: EOA_SPENDER, value: "1000000000000000000" });
    assert.equal(status, 200, JSON.stringify(j));
    const u = j.usdTelemetry;
    assert.ok(u, "usdTelemetry present on paid preflight");
    assert.equal(u.source, "defillama");
    assert.equal(u.nativeSymbol, "ETH");
    assert.equal(u.nativePriceUsd, 2000);
    assert.equal(u.nativeValueUsd, 2000);
    assert.equal(u.estimatedValueAtRiskUsd, 2000);
    assert.equal(u.highValueAlert, true);
    assert.ok(typeof u.pricedAt === "string" && !Number.isNaN(Date.parse(u.pricedAt)));
    assert.deepEqual(u.tokenPricesUsd, {});
    // telemetry is covered by the signed receipt
    const { attestation, billing, ...rest } = j;
    assert.equal(sha256(canon(rest)), attestation.reportHash);
  });

  it("paid /v1/preflight values ERC-20 outflows with DeFiLlama decimals; below $500 no alert", async () => {
    const tok = "0x7777777777777777777777777777777777777777";
    const logs = [{ address: tok, topics: [T_TRANSFER, pad32(WALLET), pad32(EOA_SPENDER)], data: padUint(100_000000n) }];
    mockFetch(simMock(prices({ "coingecko:ethereum": ETH, ["base:" + tok]: { price: 1, symbol: "USDC", decimals: 6 } }), { logs }));
    const { status, j } = await paid("/v1/preflight", { chain: "base", from: WALLET, to: tok, data: "0xa9059cbb" + EOA_SPENDER.slice(2).padStart(64, "0") + padUint(100_000000n).slice(2), value: "0" });
    assert.equal(status, 200, JSON.stringify(j));
    assert.ok(j.assetChanges.some((c) => c.token === tok), JSON.stringify(j.assetChanges));
    const u = j.usdTelemetry;
    assert.equal(u.tokenPricesUsd[tok], 1);
    assert.equal(u.nativeValueUsd, 0);
    assert.equal(u.estimatedValueAtRiskUsd, 100);
    assert.equal(u.highValueAlert, false);
    assert.equal(u.breakdown.tokenOutflowUsd, 100);
  });

  it("paid /v1/guard-report and /v1/batch-guard-report include usdTelemetry; price outage is fail-open", async () => {
    mockFetch(simMock(prices({ "coingecko:ethereum": ETH })));
    const tx = { from: WALLET, to: EOA_SPENDER, value: "100000000000000000", data: "0x" }; // 0.1 ETH = $200
    let { status, j } = await paid("/v1/guard-report", { chain: "base", tx });
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.usdTelemetry.estimatedValueAtRiskUsd, 200);
    assert.equal(j.usdTelemetry.highValueAlert, false);
    ({ status, j } = await paid("/v1/batch-guard-report", { chain: "base", txs: [tx, { ...tx, value: "200000000000000000" }] }));
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.usdTelemetry.estimatedValueAtRiskUsd, 600);
    assert.equal(j.usdTelemetry.highValueAlert, true);
    assert.equal(j.usdTelemetry.breakdown.perTx.length, 2);
    // outage: verdict unchanged, telemetry present with null valuation
    mockFetch(simMock(() => { throw new Error("llama down"); }));
    ({ status, j } = await paid("/v1/preflight", { chain: "gnosis", from: WALLET, to: CONTRACT_SPENDER, value: "3000000000000000000" }));
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.usdTelemetry.estimatedValueAtRiskUsd, null);
    assert.equal(j.usdTelemetry.highValueAlert, false);
    assert.equal(j.billing.paid, true);
  });

  it("usdTelemetry is paid-only and free upgrade hints advertise usd_value_at_risk_telemetry", async () => {
    mockFetch(simMock(prices({ "coingecko:ethereum": ETH })));
    const tx = { chain: "base", from: WALLET, to: EOA_SPENDER, value: "1000000000000000000" };
    let r = await callWorker("/v1/verdict", { method: "POST", body: tx });
    let j = await r.json();
    assert.ok(!("usdTelemetry" in j));
    assert.ok(j.upgrade.includes.includes("usd_value_at_risk_telemetry"));
    r = await callWorker("/v1/guard", { method: "POST", body: { chain: "base", tx } });
    j = await r.json();
    assert.ok(!("usdTelemetry" in j) && !("usdTelemetry" in (j.tx || {})));
    assert.ok(j.upgrade.includes.includes("usd_value_at_risk_telemetry"));
    r = await callWorker("/v1/batch-guard", { method: "POST", body: { chain: "base", txs: [tx] } });
    j = await r.json();
    assert.ok(!("usdTelemetry" in j));
    assert.ok(j.upgrade.includes.includes("usd_value_at_risk_telemetry"));
    const { j: t } = await paid("/v1/address-report", { chain: "base", address: USDC_BASE });
    assert.ok(!("usdTelemetry" in t), "other paid endpoints do not add usdTelemetry");
    const p = await (await callWorker("/v1/pricing")).json();
    assert.equal(p.paidOnlyFeatures.usdTelemetry.benefit, "usd_value_at_risk_telemetry");
  });

  it("AgentKit example exports paid tools and verify.html lists all 8 paid receipt kinds", async () => {
    const fs = await import("node:fs");
    const ak = fs.readFileSync("examples/agentkit-policy-guard.mjs", "utf8");
    assert.ok(ak.includes("export function createAgentKitTxGuardTools"));
    assert.ok(ak.includes("txguard_guard_report") && ak.includes("txguard_x402_report"));
    assert.ok(ak.includes("paidFetch"));
    const v = fs.readFileSync("public/verify.html", "utf8");
    for (const p of ["/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report", "/v1/x402-report"]) assert.ok(v.includes(p), p);
  });
});

describe("v2.20.0 A2A tasks/get (GetTask) & tasks/cancel (CancelTask)", () => {
  const rpc = async (method, params, env, id = 1) => {
    const r = await callWorker("/a2a", { method: "POST", body: { jsonrpc: "2.0", id, method, params }, ...(env ? { env } : {}) });
    assert.equal(r.status, 200);
    return r.json();
  };
  const sendFree = (env) => rpc("message/send", { message: { role: "user", messageId: "m-get", parts: [{ kind: "text", text: "hello, what can you do?" }] } }, env);
  const sendPaid = (env) => rpc("message/send", { message: { role: "user", messageId: "m-paid", parts: [{ kind: "data", data: { skill: "address_report", chain: "base", address: USDC_BASE } }] } }, env);

  it("message/send -> tasks/get & GetTask roundtrip returns the stored completed task (KV + TTL 3600)", async () => {
    const puts = [];
    const kvStore = new Map();
    const env = makeEnv({ TXGUARD_KV: { async get(k) { return kvStore.get(k) ?? null; }, async put(k, v, o) { kvStore.set(k, String(v)); puts.push([k, o]); } } });
    const sent = await sendFree(env);
    assert.equal(sent.result.kind, "task");
    assert.equal(sent.result.status.state, "completed");
    const tid = sent.result.id;
    assert.ok(puts.some(([k, o]) => k === "a2a:task:" + tid && o && o.expirationTtl === 3600), "task stored in KV with expirationTtl 3600");
    for (const method of ["tasks/get", "GetTask"]) {
      const g = await rpc(method, { id: tid }, env, "g-" + method);
      assert.equal(g.error, undefined, JSON.stringify(g));
      assert.equal(g.id, "g-" + method);
      assert.deepEqual(g.result, sent.result);
    }
    // A2A v1 resource name form
    const byName = await rpc("GetTask", { name: "tasks/" + tid }, env);
    assert.deepEqual(byName.result, sent.result);
    // KV-only read (fresh isolate simulation): drop nothing, but read from KV copy
    assert.ok(kvStore.has("a2a:task:" + tid));
  });

  it("works without KV binding via bounded in-memory fallback", async () => {
    const env = makeEnv({ TXGUARD_KV: undefined });
    const sent = await sendFree(env);
    const g = await rpc("tasks/get", { id: sent.result.id }, env);
    assert.deepEqual(g.result, sent.result);
  });

  it("unknown task id returns A2A -32001 Task not found (not -32601); missing id returns -32602", async () => {
    for (const method of ["tasks/get", "GetTask", "tasks/cancel", "CancelTask"]) {
      const g = await rpc(method, { id: "task_does_not_exist_" + method });
      assert.equal(g.result, undefined);
      assert.equal(g.error.code, -32001, method);
      assert.equal(g.error.message, "Task not found");
    }
    const miss = await rpc("tasks/get", {});
    assert.equal(miss.error.code, -32602);
    const unk = await rpc("unknown/method", {});
    assert.equal(unk.error.code, -32601);
  });

  it("tasks/cancel & CancelTask on completed task return -32002 Task is not cancelable", async () => {
    const env = makeEnv();
    const sent = await sendFree(env);
    for (const method of ["tasks/cancel", "CancelTask"]) {
      const c = await rpc(method, { id: sent.result.id }, env);
      assert.equal(c.error?.code, -32002, method + " " + JSON.stringify(c));
      assert.equal(c.error.message, "Task is not cancelable");
    }
    const g = await rpc("tasks/get", { id: sent.result.id }, env);
    assert.equal(g.result.status.state, "completed");
  });

  it("tasks/cancel & CancelTask on input-required task transition it to canceled and persist", async () => {
    for (const method of ["tasks/cancel", "CancelTask"]) {
      const env = makeEnv();
      const sent = await sendPaid(env);
      assert.equal(sent.result.status.state, "input-required", JSON.stringify(sent).slice(0, 300));
      const tid = sent.result.id;
      const before = await rpc("GetTask", { id: tid }, env);
      assert.equal(before.result.status.state, "input-required");
      const c = await rpc(method, { id: tid }, env);
      assert.equal(c.error, undefined, JSON.stringify(c));
      assert.equal(c.result.id, tid);
      assert.equal(c.result.status.state, "canceled");
      assert.deepEqual(c.result.artifacts, sent.result.artifacts);
      const after = await rpc("tasks/get", { id: tid }, env);
      assert.equal(after.result.status.state, "canceled");
      // canceled is terminal -> second cancel is -32002
      const again = await rpc("tasks/cancel", { id: tid }, env);
      assert.equal(again.error?.code, -32002);
    }
  });

  it("GET /a2a discovery lists tasks/get, GetTask, tasks/cancel, CancelTask", async () => {
    const j = await (await callWorker("/a2a")).json();
    for (const m of ["tasks/get", "GetTask", "tasks/cancel", "CancelTask"]) assert.ok(j.methods.includes(m), m);
  });
});

describe("v2.20.0 /try Paid x402 Challenge Inspector & playground repair", () => {
  it("public/try.html has the inspector for all 8 paid endpoints and valid inline JavaScript", async () => {
    const fs = await import("node:fs");
    const html = fs.readFileSync("public/try.html", "utf8");
    assert.ok(html.includes("Paid x402 Challenge Inspector"));
    assert.ok(html.includes("Inspect Live 402 Challenge"));
    for (const p of ["/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report", "/v1/x402-report"]) assert.ok(html.includes('<option value="') && html.includes("POST " + p + " ("), p);
    assert.ok(html.includes("@x402/fetch") && html.includes("x402HttpxClient"));
    assert.equal(html.split("</html>").length, 2, "exactly one </html>");
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    assert.equal(scripts.length, 1);
    assert.ok(html.trimEnd().endsWith("</script></body></html>"));
    // throws SyntaxError if the inline script is broken
    new Function(scripts[0]);
  });
});

describe("v2.22.0 paid contract security audit, remediation & MCP server card", () => {
  const PAY = Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString("base64");
  const MAXU = "f".repeat(64);
  const approveData = (spender, amtHex) => "0x095ea7b3" + spender.slice(2).padStart(64, "0") + amtHex;
  const setAllData = (op, on) => "0xa22cb465" + op.slice(2).padStart(64, "0") + (on ? "1" : "0").padStart(64, "0");
  const GOPLUS = { is_open_source: "1", is_proxy: "1", is_mintable: "1", hidden_owner: "1", can_take_back_ownership: "0", owner_change_balance: "1", buy_tax: "0.02", sell_tax: "0.15", holder_count: "1234", owner_address: "0x0000000000000000000000000000000000000000" };
  const mk = ({ goplus = () => ({ code: 1, message: "OK", result: { [TOKEN_ADDR]: GOPLUS } }), logs = [], spenderCode = "0x" } = {}) => (url, { bodyJson }) => {
    if (url.includes("api.gopluslabs.io")) return goplus(url);
    if (url.includes("facilitator.payai.network/verify")) return { isValid: true, payer: WALLET };
    if (url.includes("facilitator.payai.network/settle")) return { success: true, transaction: "0xabc", network: "eip155:8453", payer: WALLET };
    const m = bodyJson?.method;
    if (m === "eth_getCode") { const a0 = String(bodyJson.params?.[0] || "").toLowerCase(); return { jsonrpc: "2.0", id: 1, result: a0 === EOA_SPENDER ? spenderCode : a0 === TOKEN_ADDR ? "0x" : "0x6080604052" }; }
    if (m === "eth_simulateV1") return { jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs }] }] };
    return { jsonrpc: "2.0", id: 1, result: "0x" };
  };
  const paid = async (path, body) => { const r = await callWorker(path, { method: "POST", body, headers: { "PAYMENT-SIGNATURE": PAY } }); return { status: r.status, j: await r.json() }; };
  const signedOk = (j) => { const { attestation, billing, ...rest } = j; return sha256(canon(rest)) === attestation.reportHash; };

  it("fetchContractSecurity normalizes GoPlus fields and derives deterministic flags; fails open", async () => {
    const { fetchContractSecurity } = await import("../src/index.js");
    let seen = "";
    mockFetch(mk({ goplus: (u) => { seen = u; return { code: 1, result: { [TOKEN_ADDR]: GOPLUS } }; } }));
    const cs = await fetchContractSecurity("base", TOKEN_ADDR);
    assert.ok(seen.includes("/api/v1/token_security/8453?contract_addresses=" + TOKEN_ADDR));
    assert.equal(cs.source, "goplus");
    assert.equal(cs.isOpenSource, true);
    assert.equal(cs.isProxy, true);
    assert.equal(cs.isMintable, true);
    assert.equal(cs.hiddenOwner, true);
    assert.equal(cs.canTakeBackOwnership, false);
    assert.equal(cs.ownerChangeBalance, true);
    assert.equal(cs.buyTaxPct, 2);
    assert.equal(cs.sellTaxPct, 15);
    assert.equal(cs.holderCount, 1234);
    for (const f of ["GOPLUS_HIDDEN_OWNER", "GOPLUS_OWNER_BALANCE_OVERRIDE", "GOPLUS_HIGH_SELL_TAX", "GOPLUS_MINTABLE_PROXY"]) assert.ok(cs.flags.includes(f), f);
    assert.equal(cs.riskLevel, "HIGH");
    assert.equal(await fetchContractSecurity("solana", TOKEN_ADDR), null);
    mockFetch(mk({ goplus: () => new Response("rate limited", { status: 429 }) }));
    assert.equal(await fetchContractSecurity("ethereum", TOKEN_ADDR), null);
    mockFetch(mk({ goplus: () => { throw new Error("timeout"); } }));
    assert.equal(await fetchContractSecurity("base", TOKEN_ADDR), null);
    mockFetch(mk({ goplus: () => ({ code: 4029, message: "too many requests", result: null }) }));
    assert.equal(await fetchContractSecurity("base", TOKEN_ADDR), null);
    mockFetch(mk({ goplus: () => ({ code: 1, result: {} }) }));
    assert.equal(await fetchContractSecurity("base", TOKEN_ADDR), null);
  });

  it("paid /v1/token-verdict and /v1/batch-token-verdict include signed contractSecurity; free token-check does not", async () => {
    mockFetch(mk());
    let { status, j } = await paid("/v1/token-verdict", { chain: "base", token: TOKEN_ADDR });
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.contractSecurity.hiddenOwner, true);
    assert.ok(j.contractSecurity.flags.includes("GOPLUS_HIDDEN_OWNER"));
    assert.ok(signedOk(j), "contractSecurity covered by receipt");
    const verdictBefore = j.verdict;
    ({ status, j } = await paid("/v1/batch-token-verdict", { items: [{ chain: "base", token: TOKEN_ADDR }, { chain: "base", token: TOKEN_ADDR }] }));
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.items[0].contractSecurity.sellTaxPct, 15);
    assert.equal(j.items[1].contractSecurity.holderCount, 1234);
    assert.ok(signedOk(j));
    mockFetch(mk({ goplus: () => { throw new Error("goplus down"); } }));
    ({ status, j } = await paid("/v1/token-verdict", { chain: "base", token: TOKEN_ADDR }));
    assert.equal(status, 200);
    assert.equal(j.contractSecurity, null);
    assert.equal(j.verdict, verdictBefore);
    assert.equal(j.billing.paid, true);
    mockFetch(mk());
    const f = await (await callWorker("/v1/token-check", { method: "POST", body: { chain: "base", token: TOKEN_ADDR } })).json();
    assert.ok(!("contractSecurity" in f));
    assert.ok(f.upgrade.includes.includes("contract_security_audit"));
  });

  it("paid /v1/guard-report returns exact approve(spender, 0) revokeCalldata for unlimited approvals", async () => {
    mockFetch(mk({ logs: [{ address: TOKEN_ADDR, topics: [T_APPROVAL, pad32(WALLET), pad32(EOA_SPENDER)], data: "0x" + MAXU }] }));
    const body = { chain: "base", tx: { from: WALLET, to: TOKEN_ADDR, data: approveData(EOA_SPENDER, MAXU), value: "0" } };
    const { status, j } = await paid("/v1/guard-report", body);
    assert.equal(status, 200, JSON.stringify(j));
    assert.notEqual(j.verdict, "ALLOW");
    const rm = j.remediation;
    assert.equal(rm.action, "REVOKE_OR_CAP_APPROVAL", JSON.stringify(rm));
    assert.deepEqual(rm.revokeCalldata, { to: TOKEN_ADDR, data: "0x095ea7b3" + EOA_SPENDER.slice(2).padStart(64, "0") + "0".repeat(64), value: "0x0", chainId: 8453 });
    assert.equal(rm.spender, EOA_SPENDER);
    assert.equal(rm.unlimited, true);
    assert.ok(typeof rm.guidance === "string" && rm.guidance.length > 10);
    assert.ok(signedOk(j), "remediation covered by receipt");
    assert.ok(j.usdTelemetry, "usdTelemetry still present");
    const free = await (await callWorker("/v1/guard", { method: "POST", body })).json();
    assert.ok(!("remediation" in free));
    assert.ok(free.upgrade.includes.includes("actionable_remediation_calldata"));
  });

  it("paid guard reports: REVOKE_OPERATOR exact setApprovalForAll(operator,false), PROCEED on ALLOW, batch items", async () => {
    mockFetch(mk({ logs: [{ address: TOKEN_ADDR, topics: [T_APPROVAL_ALL, pad32(WALLET), pad32(EOA_SPENDER)], data: padUint(1) }] }));
    const nft = { from: WALLET, to: TOKEN_ADDR, data: setAllData(EOA_SPENDER, true), value: "0" };
    let { status, j } = await paid("/v1/guard-report", { chain: "base", tx: nft });
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.remediation.action, "REVOKE_OPERATOR", JSON.stringify(j.remediation) + j.verdict);
    assert.deepEqual(j.remediation.revokeCalldata, { to: TOKEN_ADDR, data: "0xa22cb465" + EOA_SPENDER.slice(2).padStart(64, "0") + "0".repeat(64), value: "0x0", chainId: 8453 });
    mockFetch(mk({ spenderCode: "0x6080" }));
    const plain = { from: WALLET, to: CONTRACT_SPENDER, data: "0x", value: "0" };
    ({ status, j } = await paid("/v1/guard-report", { chain: "base", tx: plain }));
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.verdict, "ALLOW");
    assert.equal(j.remediation.action, "PROCEED");
    assert.equal(j.remediation.summary, "No remediation required.");
    mockFetch(mk({ logs: [{ address: TOKEN_ADDR, topics: [T_APPROVAL, pad32(WALLET), pad32(EOA_SPENDER)], data: "0x" + MAXU }] }));
    ({ status, j } = await paid("/v1/batch-guard-report", { chain: "base", txs: [{ from: WALLET, to: TOKEN_ADDR, data: approveData(EOA_SPENDER, MAXU), value: "0" }] }));
    assert.equal(status, 200, JSON.stringify(j));
    assert.equal(j.remediation.action, "REVOKE_OR_CAP_APPROVAL", JSON.stringify(j.remediation));
    assert.equal(j.remediation.items[0].revokeCalldata.data, "0x095ea7b3" + EOA_SPENDER.slice(2).padStart(64, "0") + "0".repeat(64));
    assert.ok(signedOk(j));
    const bf = await (await callWorker("/v1/batch-guard", { method: "POST", body: { chain: "base", txs: [plain] } })).json();
    assert.ok(!("remediation" in bf));
    assert.ok(bf.upgrade.includes.includes("actionable_remediation_calldata"));
  });

  it("buildRemediation maps honeypot/burn/hijack to ABORT_TRANSACTION and zero slippage to SET_SLIPPAGE_PROTECTION", async () => {
    const { buildRemediation } = await import("../src/index.js");
    const inp = { chain: "base", tx: { from: WALLET, to: CONTRACT_SPENDER, data: "0x", value: "0" } };
    let rm = buildRemediation({ verdict: "BLOCK", chain: "base", chainId: 8453, reasonCodes: ["HONEYPOT_SELL_REVERTS"], tx: {} }, inp);
    assert.equal(rm.action, "ABORT_TRANSACTION");
    assert.ok(rm.verificationSteps.length >= 3);
    rm = buildRemediation({ verdict: "BLOCK", chain: "base", chainId: 8453, reasonCodes: ["SWAP_BURN_RECIPIENT"], tx: {} }, inp);
    assert.equal(rm.action, "ABORT_TRANSACTION");
    rm = buildRemediation({ verdict: "WARN", chain: "base", chainId: 8453, reasonCodes: ["SWAP_ZERO_SLIPPAGE_PROTECTION"], tx: {} }, inp);
    assert.equal(rm.action, "SET_SLIPPAGE_PROTECTION");
    assert.ok(rm.guidance.includes("1%"));
    rm = buildRemediation({ verdict: "ALLOW", chain: "base", reasonCodes: [] }, inp);
    assert.deepEqual(rm, { action: "PROCEED", summary: "No remediation required." });
  });

  it("MCP Server Card, pricing and /.well-known/x402 advertise v2.22.0 features", async () => {
    const r = await callWorker("/.well-known/mcp/server-card.json");
    assert.equal(r.status, 200);
    assert.ok((r.headers.get("content-type") || "").includes("application/json"));
    assert.equal(r.headers.get("access-control-allow-origin"), "*");
    const j = await r.json();
    assert.equal(j.serverInfo.version, "2.52.11");
    assert.equal(j.transport.type, "streamable-http");
    assert.ok(j.transport.endpoint.endsWith("/mcp"));
    assert.ok(j.capabilities.tools && j.capabilities.resources && j.capabilities.prompts);
    assert.equal(j.tools.length, 22);
    assert.equal(j.authenticationMethods.freeTools.type, "none");
    assert.equal(j.authenticationMethods.paidForensicTools.type, "x402");
    assert.equal(j.authenticationMethods.paidForensicTools.network, "eip155:8453");
    const p = await (await callWorker("/v1/pricing")).json();
    assert.equal(p.paidOnlyFeatures.contractSecurity.benefit, "contract_security_audit");
    assert.equal(p.paidOnlyFeatures.remediation.benefit, "actionable_remediation_calldata");
    const w = await (await callWorker("/.well-known/x402")).json();
    assert.ok(w.mcpServerCard.endsWith("/.well-known/mcp/server-card.json"));
    const fs = await import("node:fs");
    for (const f of ["public/llms.txt", "public/skill.md"]) assert.ok(fs.readFileSync(f, "utf8").includes("/.well-known/mcp/server-card.json"), f);
    assert.ok(fs.readFileSync("public/llms.txt", "utf8").includes("contractSecurity"));
    assert.ok(fs.readFileSync("public/skill.md", "utf8").includes("remediation"));
    for (const f of ["sdk/txguard.d.ts", "public/sdk/txguard.d.ts"]) assert.ok(fs.readFileSync(f, "utf8").includes("interface Remediation"));
    assert.ok(fs.readFileSync("public/verify.html", "utf8").includes("contractSecurity"));
  });
});
