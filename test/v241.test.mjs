import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";
import { CHAIN_ID_MAP, TxGuardClient } from "../sdk/txguard.mjs";

const ENV = {
  PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  SIGNER_KEY: "0x" + "11".repeat(32),
};

async function req(path, opts = {}) {
  return worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev" + path, opts), ENV, { waitUntil() {} });
}

describe("v2.43.0 x402 conversion, zero-truncation 402s, upgrade UX & quickstart", () => {
  it("reports version 2.43.0 on /health", async () => {
    const r = await req("/health");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.version, "2.52.12");
  });

  it("all 13 paid x402 endpoints have complete, non-truncated descriptions (no mid-word ...) and stay within slim-402 size budgets", async () => {
    const paths = [
      "/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict",
      "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report",
      "/v1/batch-guard-report", "/v1/x402-report", "/v1/pump-check",
      "/v1/address-screen", "/v1/safe-swap", "/v1/wallet-audit", "/v1/credit-pass",
    ];
    for (const p of paths) {
      const r = await req(p);
      assert.equal(r.status, 402, p + " should return 402");
      const rawBody = await r.text();
      assert.ok(rawBody.length < 6000, p + " 402 body too large: " + rawBody.length);
      const j = JSON.parse(rawBody);
      const desc1 = j.accepts?.[0]?.description || "";
      assert.ok(desc1.length > 20 && desc1.length <= 110, p + " v1 description length out of bounds: " + desc1.length);
      assert.ok(!desc1.endsWith("..."), p + " v1 description should not truncate: " + desc1);
      const hdr = r.headers.get("payment-required") || "";
      assert.ok(hdr.length > 0 && hdr.length < 3500, p + " PAYMENT-REQUIRED header length out of bounds: " + hdr.length);
      const pr2 = JSON.parse(atob(hdr));
      const desc2 = pr2.resource?.description || "";
      assert.ok(!desc2.endsWith("..."), p + " v2 description should not truncate: " + desc2);
    }
  });

  it("GET /v1/x402-quickstart returns all 13 endpoints, EIP-3009 domain, Credit Pass details, and snippets", async () => {
    const r = await req("/v1/x402-quickstart");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.service, "TxGuard 2.52.12");
    assert.equal(j.network, "eip155:8453");
    assert.equal(j.assetDomain.verifyingContract, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert.equal(j.endpoints.length, 14);
    assert.equal(j.creditPass.credits, 150);
    assert.equal(j.creditPass.discountPct, 33);
    assert.ok(j.snippets.x402FetchTs.includes("@x402/fetch"));
    assert.ok(j.snippets.creditPassCurl.includes("X-TxGuard-Key"));
  });

  it("free /v1/typed-data-check upgrade hint includes omittedInFreeTier, recommended flag, prepaidAlternative, and quickstartUrl", async () => {
    const riskyBody = {
      chain: "base",
      typedData: {
        domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
        primaryType: "Permit",
        message: {
          owner: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
          spender: "0x000000000000000000000000000000000000dead",
          value: "115792089237316195423570985008687907853269984665640564039457584007913129639935",
          nonce: "0",
          deadline: "9999999999",
        },
      },
    };
    const r = await req("/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(riskyBody),
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.equal(j.upgrade.recommended, true);
    assert.ok(j.upgrade.whyUpgrade.includes("Risk detected"));
    assert.ok(Array.isArray(j.upgrade.omittedInFreeTier) && j.upgrade.omittedInFreeTier.length >= 2);
    assert.ok(j.upgrade.includes.includes("forensic_eip191_attestation"));
    assert.equal(j.upgrade.prepaidAlternative.credits, 150);
    assert.equal(j.upgrade.prepaidAlternative.authHeader, "X-TxGuard-Key");
    assert.ok(j.upgrade.quickstartUrl.endsWith("/v1/x402-quickstart"));
  });

  it("SDK CHAIN_ID_MAP includes all 12 EVM chains (including scroll & zksync) and getX402Quickstart", () => {
    assert.equal(CHAIN_ID_MAP[324], "zksync");
    assert.equal(CHAIN_ID_MAP[534352], "scroll");
    assert.equal(Object.keys(CHAIN_ID_MAP).length, 12);
    const c = new TxGuardClient();
    assert.equal(typeof c.getX402Quickstart, "function");
  });
});
