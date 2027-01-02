import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import worker, { pumpCheck, addressScreen, safeSwap, creditCost, runTokenVerdictParallel } from "../src/index.js";
import { TxGuardClient } from "../sdk/txguard.mjs";

const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const TEST_SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SENDER = "0x1111111111111111111111111111111111111111";
const MEME_TOK = "0x9999999999999999999999999999999999999999";

function makeEnv(initialKv = {}) {
  const kv = new Map(Object.entries(initialKv));
  return {
    kv,
    PAY_TO,
    TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY,
    TXGUARD_KV: {
      async get(k) { return kv.get(k) ?? null; },
      async put(k, v) { kv.set(k, String(v)); },
    },
    ASSETS: { async fetch(req) { return new Response("asset:" + new URL(req.url).pathname, { status: 200 }); } },
  };
}
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };

async function withMockFetch(handler, fn) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init) => handler(String(url), init || {});
  try { return await fn(); } finally { globalThis.fetch = orig; }
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
}

describe("v2.36.0: Bounded HTTP 402 headers (<3.5KB) & bodies (<6KB) across all 13 paid endpoints", () => {
  const ALL_13 = [
    ["/v1/preflight", "10000"],
    ["/v1/token-verdict", "10000"],
    ["/v1/batch-token-verdict", "30000"],
    ["/v1/address-report", "10000"],
    ["/v1/typed-data-report", "10000"],
    ["/v1/guard-report", "10000"],
    ["/v1/batch-guard-report", "30000"],
    ["/v1/x402-report", "10000"],
    ["/v1/pump-check", "5000"],
    ["/v1/address-screen", "5000"],
    ["/v1/safe-swap", "15000"],
    ["/v1/wallet-audit", "50000"],
    ["/v1/credit-pass", "1000000"],
  ];
  for (const [path, amt] of ALL_13) {
    it(`${path} returns 402 with PAYMENT-REQUIRED < 3500B and JSON body < 6000B`, async () => {
      const r = await worker.fetch(new Request(ORIGIN + path, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), makeEnv(), ctx);
      assert.equal(r.status, 402);
      const hdr = r.headers.get("payment-required") || "";
      const txt = await r.text();
      assert.ok(hdr.length > 100 && hdr.length < 3500, `${path} hdr=${hdr.length}B`);
      assert.ok(txt.length > 100 && txt.length < 6000, `${path} body=${txt.length}B`);
      const body = JSON.parse(txt);
      assert.equal(body.paymentRequired.accepts[0].amount, amt);
    });
  }
});

describe("v2.36.0: POST /v1/pump-check ($0.005 / 1 credit)", () => {
  it("flags EVM honeypot + high sell tax + zero DEX sells as BLOCK / AVOID", async () => {
    const env = makeEnv();
    await withMockFetch(async (url) => {
      if (url.includes("dexscreener.com")) {
        return jsonResp({ pairs: [{ chainId: "base", baseToken: { address: MEME_TOK }, dexId: "uniswap", pairAddress: "0xpair", priceUsd: "0.001", liquidity: { usd: 2500 }, volume: { h24: 900 }, fdv: 10000, pairCreatedAt: Date.now() - 1800_000, txns: { h24: { buys: 25, sells: 0 } } }] });
      }
      if (url.includes("gopluslabs.io/api/v1/token_security")) {
        return jsonResp({ code: 1, result: { [MEME_TOK]: { is_honeypot: "1", buy_tax: "0.05", sell_tax: "0.65", is_open_source: "0", is_proxy: "1", is_mintable: "1", hidden_owner: "1" } } });
      }
      return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x60806040" });
    }, async () => {
      const rep = await pumpCheck({ chain: "base", token: MEME_TOK }, env);
      assert.equal(rep.kind, "pump-check");
      assert.equal(rep.verdict, "BLOCK");
      assert.equal(rep.pumpVerdict, "AVOID");
      assert.equal(rep.honeypot, true);
      assert.equal(rep.sellTaxPct, 65);
      assert.equal(rep.liquidityUsd, 2500);
      assert.ok(rep.reasonCodes.includes("GOPLUS_HONEYPOT"));
      assert.ok(rep.reasonCodes.includes("DEX_ZERO_SELLS"));
    });
  });

  it("charges 1 credit via Credit Pass on POST /v1/pump-check and caches enrichment in KV", async () => {
    const key = "txg_" + "a".repeat(32);
    const env = makeEnv({ ["cred:" + key]: JSON.stringify({ credits: 10, totalPurchased: 10, totalSpent: 0, expiresAt: "2027-06-01T00:00:00.000Z" }) });
    let goplusCalls = 0;
    await withMockFetch(async (url) => {
      if (url.includes("dexscreener.com")) {
        return jsonResp({ pairs: [{ chainId: "base", baseToken: { address: USDC_BASE.toLowerCase() }, dexId: "aerodrome", liquidity: { usd: 5000000 }, volume: { h24: 1000000 }, txns: { h24: { buys: 100, sells: 95 } } }] });
      }
      if (url.includes("gopluslabs.io/api/v1/token_security")) {
        goplusCalls++;
        return jsonResp({ code: 1, result: { [USDC_BASE.toLowerCase()]: { is_honeypot: "0", buy_tax: "0", sell_tax: "0", is_open_source: "1" } } });
      }
      return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x60806040" });
    }, async () => {
      const r1 = await worker.fetch(new Request(ORIGIN + "/v1/pump-check", { method: "POST", headers: { "content-type": "application/json", "X-TxGuard-Key": key }, body: JSON.stringify({ chain: "base", token: USDC_BASE }) }), env, ctx);
      assert.equal(r1.status, 200);
      const j1 = await r1.json();
      assert.equal(j1.verdict, "ALLOW");
      assert.equal(j1.pumpVerdict, "SAFE");
      assert.equal(j1.billing.creditsCharged, 1);
      assert.equal(j1.billing.creditsRemaining, 9);
      assert.ok(j1.attestation?.signature);
      // Second call hits 60s KV/memory cache (goplusCalls stays 1)
      const r2 = await worker.fetch(new Request(ORIGIN + "/v1/pump-check", { method: "POST", headers: { "content-type": "application/json", "X-TxGuard-Key": key }, body: JSON.stringify({ chain: "base", token: USDC_BASE }) }), env, ctx);
      assert.equal(r2.status, 200);
      assert.equal(goplusCalls, 1);
    });
  });

  it("screens Solana Token-2022 permanent delegate / non-transferable mint", async () => {
    const solMint = "So11111111111111111111111111111111111111113";
    await withMockFetch(async (url) => {
      if (url.includes("dexscreener.com")) return jsonResp({ pairs: [] });
      return jsonResp({ jsonrpc: "2.0", id: 1, result: { value: { owner: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", data: { parsed: { type: "mint", info: { mintAuthority: "Auth111", freezeAuthority: "Auth222", extensions: [{ extension: "nonTransferable", state: {} }] } } } } } });
    }, async () => {
      const rep = await pumpCheck({ chain: "solana", token: solMint }, makeEnv());
      assert.equal(rep.verdict, "BLOCK");
      assert.equal(rep.honeypot, true);
      assert.ok(rep.reasonCodes.includes("NON_TRANSFERABLE"));
    });
  });
});

describe("v2.36.0: POST /v1/address-screen ($0.005 / 1 credit)", () => {
  it("flags sanctioned + phishing + drainer address as BLOCK / SANCTIONED_OR_MALICIOUS", async () => {
    const bad = "0x2222222222222222222222222222222222222222";
    await withMockFetch(async (url) => {
      if (url.includes("gopluslabs.io/api/v1/address_security")) {
        return jsonResp({ code: 1, result: { sanctioned: "1", phishing_activities: "1", stealing_attack: "1", mixer: "1" } });
      }
      return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x" });
    }, async () => {
      const rep = await addressScreen({ chain: "base", address: bad }, makeEnv());
      assert.equal(rep.kind, "address-screen");
      assert.equal(rep.verdict, "BLOCK");
      assert.equal(rep.screenResult, "SANCTIONED_OR_MALICIOUS");
      assert.equal(rep.sanctioned, true);
      assert.equal(rep.phishing, true);
      assert.equal(rep.drainer, true);
      assert.equal(rep.mixer, true);
    });
  });

  it("returns ALLOW / CLEAN for known protocol USDC and charges 1 credit", async () => {
    const key = "txg_" + "b".repeat(32);
    const env = makeEnv({ ["cred:" + key]: JSON.stringify({ credits: 5, totalPurchased: 5, totalSpent: 0, expiresAt: "2027-06-01T00:00:00.000Z" }) });
    await withMockFetch(async (url) => {
      if (url.includes("gopluslabs.io/api/v1/address_security")) return jsonResp({ code: 1, result: {} });
      return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x60806040" });
    }, async () => {
      const r = await worker.fetch(new Request(ORIGIN + "/v1/address-screen", { method: "POST", headers: { "content-type": "application/json", "X-TxGuard-Key": key }, body: JSON.stringify({ chain: "base", address: USDC_BASE }) }), env, ctx);
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.verdict, "ALLOW");
      assert.equal(j.screenResult, "CLEAN");
      assert.equal(j.billing.creditsCharged, 1);
      assert.ok(j.knownLabel && j.knownLabel.includes("USDC"));
    });
  });
});

describe("v2.36.0: POST /v1/safe-swap ($0.015 / 2 credits + 0.15% SwapRail fee)", () => {
  it("OMITS unsignedTx when tokenOut is a honeypot / exceeds maxSellTaxPct (BLOCK)", async () => {
    await withMockFetch(async (url) => {
      if (url.includes("swaprail.aiutino-sfida.workers.dev/v1/build")) {
        return jsonResp({ tx: { to: "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5", data: "0xabcdef", value: "10000000000000000" }, quote: { amountOut: "99999", feeBps: 15, router: "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5" } });
      }
      if (url.includes("gopluslabs.io/api/v1/token_security")) {
        return jsonResp({ code: 1, result: { [MEME_TOK]: { is_honeypot: "1", sell_tax: "0.45", buy_tax: "0.05" } } });
      }
      if (url.includes("dexscreener.com")) return jsonResp({ pairs: [] });
      return jsonResp({ jsonrpc: "2.0", id: 1, result: "0x" });
    }, async () => {
      const rep = await safeSwap({ chain: "base", tokenIn: "native", tokenOut: MEME_TOK, amountIn: "10000000000000000", sender: SENDER, maxSellTaxPct: 10 }, makeEnv());
      assert.equal(rep.kind, "safe-swap");
      assert.equal(rep.verdict, "BLOCK");
      assert.equal(rep.unsignedTx, undefined, "unsignedTx MUST be omitted on BLOCK");
      assert.equal(rep.blockedUnsignedTxOmitted, true);
      assert.equal(rep.feeBps, 15);
      assert.ok(rep.reasonCodes.includes("SELL_TAX_EXCEEDS_MAX") || rep.reasonCodes.includes("GOPLUS_TOKEN_BLOCK"));
    });
  });

  it("returns unsignedTx + SwapRail 15 bps quote when tokenOut is native and preflight succeeds; charges 2 credits", async () => {
    const key = "txg_" + "c".repeat(32);
    const env = makeEnv({ ["cred:" + key]: JSON.stringify({ credits: 10, totalPurchased: 10, totalSpent: 0, expiresAt: "2027-06-01T00:00:00.000Z" }) });
    const router = "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5";
    await withMockFetch(async (url, init) => {
      if (url.includes("swaprail.aiutino-sfida.workers.dev/v1/build")) {
        return jsonResp({ tx: { to: router, data: "0x12345678", value: "0" }, quote: { amountOut: "5000000000000000", feeBps: 15, router } });
      }
      const b = init.body ? JSON.parse(init.body) : {};
      if (Array.isArray(b)) {
        return jsonResp(b.map((r) => ({ jsonrpc: "2.0", id: r.id, result: r.method === "eth_getCode" ? "0x60806040" : "0x1" })));
      }
      if (b.method === "eth_simulateV1") {
        return jsonResp({ jsonrpc: "2.0", id: b.id, result: [{ number: "0x10", calls: [{ status: "0x1", returnData: "0x", logs: [], gasUsed: "0x5208" }] }] });
      }
      if (b.method === "eth_getCode") return jsonResp({ jsonrpc: "2.0", id: b.id, result: "0x60806040" });
      return jsonResp({ jsonrpc: "2.0", id: b.id, result: "0x1" });
    }, async () => {
      const r = await worker.fetch(new Request(ORIGIN + "/v1/safe-swap", { method: "POST", headers: { "content-type": "application/json", "X-TxGuard-Key": key }, body: JSON.stringify({ chain: "base", tokenIn: USDC_BASE, tokenOut: "native", amountIn: "10000000", sender: SENDER }) }), env, ctx);
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.kind, "safe-swap");
      assert.ok(j.unsignedTx && j.unsignedTx.to === router);
      assert.equal(j.feeBps, 15);
      assert.equal(j.billing.creditsCharged, 2);
      assert.equal(j.billing.creditsRemaining, 8);
      assert.ok(j.attestation?.signature);
    });
  });

  it("creditCost returns 1 for $0.005 endpoints and 2 for $0.015 safe-swap", () => {
    assert.equal(creditCost({ price: "5000", credits: 1 }), 1);
    assert.equal(creditCost({ price: "15000", credits: 2 }), 2);
  });
});

describe("v2.36.0: Zero-credential packaging, SEP-1649 server card & JS SDK methods", () => {
  it("has pyproject.toml, smithery.yaml, static server-card.json (19 tools) & 1-click install deeplinks", () => {
    assert.ok(existsSync(new URL("../pyproject.toml", import.meta.url)));
    assert.ok(existsSync(new URL("../smithery.yaml", import.meta.url)));
    const card = JSON.parse(readFileSync(new URL("../public/.well-known/mcp/server-card.json", import.meta.url), "utf8"));
    assert.equal(card.serverInfo.version, "2.52.11");
    assert.equal(card.tools.length, 22);
    for (const name of ["pump_check", "address_screen", "safe_swap"]) {
      assert.ok(card.tools.some((t) => t.name === name), "server-card has " + name);
    }
    const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
    for (const needle of ["cursor://anysphere.cursor-deeplink/mcp/install", "vscode:mcp/install?", "claude mcp add --transport http txguard", "npx -y github:idioma/txguard", "pip install git+https://github.com/idioma/txguard.git", "deploy.workers.cloudflare.com"]) {
      assert.ok(readme.includes(needle), "README includes " + needle);
    }
    const docs = readFileSync(new URL("../public/docs.html", import.meta.url), "utf8");
    assert.ok(docs.includes("cursor://anysphere.cursor-deeplink/mcp/install"));
    assert.ok(docs.includes("pip install git+https://github.com/idioma/txguard.git"));
  });

  it("TxGuardClient exposes pumpCheck, addressScreen & safeSwap", () => {
    const c = new TxGuardClient({ apiKey: "txg_" + "1".repeat(32) });
    assert.equal(typeof c.pumpCheck, "function");
    assert.equal(typeof c.addressScreen, "function");
    assert.equal(typeof c.safeSwap, "function");
  });
});
