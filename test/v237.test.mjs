import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import worker, { RES, parseChainParam, ServiceUnavailable } from "../src/index.js";

const ENV = {
  PAY_TO: "0xf6C853C8729D87761b1223E7f375b4b06b353D60",
  SIGNER_KEY: "0x" + "11".repeat(32),
  TXGUARD_KV: (() => {
    const m = new Map();
    return {
      async get(k) { return m.has(k) ? m.get(k) : null; },
      async put(k, v) { m.set(k, v); },
      async list({ prefix = "" } = {}) {
        return { keys: [...m.keys()].filter(k => k.startsWith(prefix)).map(name => ({ name })), list_complete: true };
      },
    };
  })(),
};

async function req(p, init = {}) {
  return worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev" + p, init), ENV, { waitUntil() {} });
}

describe("v2.38.0 P0 #1: Strict x402 v2 resource.tags <= 5 across ALL 14 paid endpoints", () => {
  it("every RES entry has tags.length <= 5", () => {
    const entries = Object.values(RES);
    assert.equal(entries.length, 14);
    for (const R of entries) {
      assert.ok(Array.isArray(R.tags), R.path + " missing tags");
      assert.ok(R.tags.length <= 5, R.path + " has " + R.tags.length + " tags (must be <= 5)");
    }
  });

  it("every live 402 PAYMENT-REQUIRED header decodes with resource.tags.length <= 5", async () => {
    for (const R of Object.values(RES)) {
      const r = await req(R.path, { method: "GET" });
      assert.equal(r.status, 402, R.path + " should return 402");
      const hdr = r.headers.get("PAYMENT-REQUIRED");
      assert.ok(hdr, R.path + " missing PAYMENT-REQUIRED header");
      const pr = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
      assert.equal(pr.x402Version, 2);
      assert.ok(Array.isArray(pr.resource?.tags), R.path + " header missing resource.tags");
      assert.ok(pr.resource.tags.length <= 5, R.path + " header has " + pr.resource.tags.length + " tags");
    }
  });
});

describe("v2.38.0 P0 #2: Numeric chainId & CAIP-2 eip155:* support + HTTP 400 on unknown chain/chainId", () => {
  it("parseChainParam maps numeric IDs, CAIP-2, and solana cleanly", () => {
    assert.equal(parseChainParam({ chainId: 1 }), "ethereum");
    assert.equal(parseChainParam({ chainId: 8453 }), "base");
    assert.equal(parseChainParam({ chainId: 42161 }), "arbitrum");
    assert.equal(parseChainParam({ chainId: 10 }), "optimism");
    assert.equal(parseChainParam({ chainId: 137 }), "polygon");
    assert.equal(parseChainParam({ chainId: 56 }), "bsc");
    assert.equal(parseChainParam({ chainId: 43114 }), "avalanche");
    assert.equal(parseChainParam({ chainId: 59144 }), "linea");
    assert.equal(parseChainParam({ chain: "eip155:1" }), "ethereum");
    assert.equal(parseChainParam({ chain: "eip155:8453" }), "base");
    assert.equal(parseChainParam({ chain: "solana:mainnet" }), "solana");
    assert.equal(parseChainParam({}), "base");
    assert.throws(() => parseChainParam({ chainId: 999999 }));
    assert.throws(() => parseChainParam({ chain: "unknown-chain" }));
  });

  it("POST /v1/token-check, /v1/address-check, /v1/verdict, /v1/guard return HTTP 400 on invalid chainId 999999", async () => {
    const cases = [
      ["/v1/token-check", { chainId: 999999, token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }],
      ["/v1/address-check", { chainId: 999999, address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }],
      ["/v1/verdict", { chainId: 999999, from: "0x000000000000000000000000000000000000dead", to: "0x000000000000000000000000000000000000dead", data: "0x" }],
      ["/v1/guard", { chainId: 999999, from: "0x000000000000000000000000000000000000dead", to: "0x000000000000000000000000000000000000dead", data: "0x" }],
    ];
    for (const [ep, body] of cases) {
      const r = await req(ep, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      assert.equal(r.status, 400, ep + " should return 400 for chainId 999999, got " + r.status);
    }
  });
});

describe("v2.38.0 P0 #3: EIP-7702 authorizationList forwarded in /v1/guard & /v1/batch-guard", () => {
  it("POST /v1/guard detects EIP-7702 unverified delegation with both authorizationList and authorization_list", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const b = JSON.parse(opts?.body || "{}");
      if (b.method === "eth_simulateV1") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", logs: [], returnData: "0x" }] }] }));
      }
      if (b.method === "eth_getCode") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }));
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x0" }));
    };
    try {
      const auth = [{ chainId: 8453, address: "0x0000000000000000000000000000000000001337", nonce: 0 }];
      for (const key of ["authorizationList", "authorization_list"]) {
        const r = await req("/v1/guard", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            chainId: 8453,
            from: "0xf6C853C8729D87761b1223E7f375b4b06b353D60",
            to: "0xf6C853C8729D87761b1223E7f375b4b06b353D60",
            data: "0x",
            [key]: auth,
          }),
        });
        assert.equal(r.status, 200);
        const j = await r.json();
        assert.ok(j.reasonCodes.includes("EIP7702_UNVERIFIED_DELEGATION"), key + " not detected in /v1/guard: " + JSON.stringify(j.reasonCodes));
        assert.notEqual(j.verdict, "ALLOW");
      }
      // Also test /v1/batch-guard
      const br = await req("/v1/batch-guard", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chainId: 8453,
          txs: [{
            from: "0xf6C853C8729D87761b1223E7f375b4b06b353D60",
            to: "0xf6C853C8729D87761b1223E7f375b4b06b353D60",
            data: "0x",
            authorization_list: auth,
          }],
        }),
      });
      assert.equal(br.status, 200);
      const bj = await br.json();
      assert.ok(bj.reasonCodes.includes("EIP7702_UNVERIFIED_DELEGATION"), "not detected in /v1/batch-guard");
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v2.38.0 P1 #2: Solana RPC failure returns HTTP 503 with Retry-After (not 500)", () => {
  it("POST /v1/token-check on Solana returns 503 when all Solana RPCs fail", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async () => new Response("upstream down", { status: 502 });
    try {
      const r = await req("/v1/token-check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chain: "solana", token: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" }),
      });
      assert.equal(r.status, 503);
      assert.equal(r.headers.get("retry-after"), "2");
      const j = await r.json();
      assert.equal(j.charged, false);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("v2.38.0 P2s: MCP credit_pass/credit_balance, x402-check extreme EOA BLOCK, agent-card & skills.sh", () => {
  it("MCP tools/list exposes 21 tools including credit_pass & credit_balance, and credit_balance works", async () => {
    const r = await req("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    const j = await r.json();
    const names = j.result.tools.map(t => t.name);
    assert.equal(names.length, 22);
    assert.ok(names.includes("credit_pass"));
    assert.ok(names.includes("credit_balance"));

    // Seed a credit pass and query via MCP credit_balance
    const testKey = "txg_" + "a".repeat(32);
    await ENV.TXGUARD_KV.put("cred:" + testKey, JSON.stringify({ credits: 142, totalPurchased: 150, totalSpent: 8, expiresAt: "2027-03-26T00:00:00.000Z" }));
    const br = await req("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "credit_balance", arguments: { key: testKey } } }),
    });
    const bj = await br.json();
    assert.equal(bj.result.structuredContent.ok, true);
    assert.equal(bj.result.structuredContent.credits, 142);
  });

  it("POST /v1/x402-check escalates >=$10k EOA authorization with extreme expiry to BLOCK", async () => {
    const origFetch = globalThis.fetch;
    globalThis.fetch = async (url, opts) => {
      const b = JSON.parse(opts?.body || "{}");
      if (b.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }));
      if (b.method === "eth_blockNumber") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x100" }));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) }));
    };
    try {
      const r = await req("/v1/x402-check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          chainId: 8453,
          asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          authorization: {
            from: "0xf6C853C8729D87761b1223E7f375b4b06b353D60",
            to: "0x0000000000000000000000000000000000001337",
            value: "10000000000", // $10,000 USDC
            validAfter: "0",
            validBefore: "9999999999",
            nonce: "0x" + "22".repeat(32),
          },
        }),
      });
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "BLOCK");
      assert.ok(j.reasonCodes.includes("X402_HIGH_VALUE"));
      assert.ok(j.reasonCodes.includes("X402_EXTREME_EOA_AUTH"));
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("agent-card.json reflects 14 paid endpoints ($0.005-$1.00) and skills.sh.json + adapters exist", () => {
    const card = JSON.parse(fs.readFileSync(path.join(process.cwd(), "public/.well-known/agent-card.json"), "utf8"));
    assert.equal(card.version, "2.52.12");
    assert.ok(card.capabilities.extensions[0].description.includes("14 paid x402 endpoints"));
    assert.ok(card.capabilities.extensions[2].description.includes("14 paid x402 endpoints"));

    const skills = JSON.parse(fs.readFileSync(path.join(process.cwd(), "skills.sh.json"), "utf8"));
    assert.equal(skills.skills.length, 3);
    assert.equal(skills.repository, "https://github.com/idioma/txguard");
    for (const s of skills.skills) {
      assert.ok(fs.existsSync(path.join(process.cwd(), s.path, "SKILL.md")));
    }
    for (const af of ["agentkit-txguard-provider.ts", "elizaos-plugin-txguard.ts", "vercel-ai-tools.ts", "txguard-client.mjs"]) {
      assert.ok(fs.existsSync(path.join(process.cwd(), "adapters", af)));
    }
  });
});
