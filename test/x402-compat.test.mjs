// v2.22.0: strict x402 v2 client-compatibility suite.
// Validates every paid endpoint's HTTP 402 (PAYMENT-REQUIRED header + JSON body, GET and POST)
// against the x402 v2 PaymentRequired shape consumed by @x402/fetch v2 and PayAI/CDP Bazaar crawlers,
// plus the /.well-known/x402 discovery manifest (x402Version: 2 + accepts[] for all 8 paid endpoints).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";

const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const TEST_SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

const PAID = [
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
  ["/v1/starter-pass", "100000"],
];

function makeEnv() {
  const kv = new Map();
  return {
    PAY_TO,
    TXGUARD_SIGNER_KEY: TEST_SIGNER_KEY,
    TXGUARD_KV: { async get(k) { return kv.get(k) ?? null; }, async put(k, v) { kv.set(k, String(v)); } },
    ASSETS: { async fetch(req) { return new Response("asset:" + new URL(req.url).pathname, { status: 200 }); } },
  };
}
const ctx = { waitUntil(p) { Promise.resolve(p).catch(() => {}); } };
async function call(path, method = "GET") {
  const init = { method, headers: {} };
  if (method === "POST") { init.body = "{}"; init.headers["content-type"] = "application/json"; }
  return worker.fetch(new Request(ORIGIN + path, init), makeEnv(), ctx);
}

// x402 v2 amount is an atomic-unit decimal string ("10000"); accept a JSON number too, but it must be numeric.
function assertNumericAmount(amount, expected, label) {
  assert.ok(typeof amount === "string" || typeof amount === "number", label + " amount must be a string or number");
  assert.match(String(amount), /^[0-9]+$/, label + " amount must be numeric atomic units");
  assert.equal(String(amount), expected, label + " amount");
}

function assertV2PaymentRequired(pr, path, expectedAmount, label) {
  assert.equal(pr.x402Version, 2, label + " x402Version === 2");
  assert.equal(typeof pr.resource, "object", label + " resource must be an object");
  assert.equal(pr.resource.url, ORIGIN + path, label + " resource.url");
  assert.equal(pr.resource.mimeType, "application/json", label + " resource.mimeType");
  assert.ok(typeof pr.resource.description === "string" && pr.resource.description.length > 10, label + " resource.description");
  assert.ok(Array.isArray(pr.accepts) && pr.accepts.length >= 1, label + " accepts[]");
  const a = pr.accepts[0];
  assert.equal(a.scheme, "exact", label + " accepts[0].scheme");
  assert.equal(a.network, "eip155:8453", label + " accepts[0].network");
  assert.equal(a.asset.toLowerCase(), USDC_BASE.toLowerCase(), label + " accepts[0].asset = Base USDC");
  assert.equal(a.payTo.toLowerCase(), PAY_TO.toLowerCase(), label + " accepts[0].payTo = mission wallet");
  assertNumericAmount(a.amount, expectedAmount, label + " accepts[0]");
  assert.equal(typeof a.maxTimeoutSeconds, "number", label + " maxTimeoutSeconds");
  assert.equal(a.extra?.name, "USD Coin", label + " extra.name");
  assert.equal(a.extra?.version, "2", label + " extra.version");
  const info = pr.extensions?.bazaar?.info;
  assert.ok(info, label + " extensions.bazaar.info");
  assert.ok(info.input && typeof info.input === "object", label + " extensions.bazaar.info.input");
  assert.equal(info.input.type, "http", label + " bazaar input.type");
  assert.ok(info.output && typeof info.output === "object", label + " extensions.bazaar.info.output");
  assert.ok(info.output.example && typeof info.output.example === "object", label + " extensions.bazaar.info.output.example");
}

describe("v2.22.0 x402 v2 client compatibility: 8 paid endpoints x GET/POST", () => {
  for (const [path, amount] of PAID) {
    for (const method of ["GET", "POST"]) {
      it(`${method} ${path} returns an x402 v2 PaymentRequired (header + body)`, async () => {
        const r = await call(path, method);
        assert.equal(r.status, 402, `${method} ${path} status`);
        const hdr = r.headers.get("payment-required");
        assert.ok(hdr, `${method} ${path} PAYMENT-REQUIRED header present`);
        assert.ok(hdr.length < 3500, `${method} ${path} PAYMENT-REQUIRED header < 3500 bytes (got ${hdr.length})`);
        assert.match(hdr, /^[A-Za-z0-9+/=]+$/, `${method} ${path} header is base64`);
        const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
        assertV2PaymentRequired(decoded, path, amount, `${method} ${path} header`);

        const body = await r.json();
        // The JSON body keeps x402Version 1 for legacy v1 clients and mirrors the v2 PaymentRequired as body.paymentRequired.
        const bodyV2 = body.x402Version === 2 ? body : body.paymentRequired;
        assert.ok(bodyV2, `${method} ${path} body carries the x402 v2 PaymentRequired`);
        assertV2PaymentRequired(bodyV2, path, amount, `${method} ${path} body`);
        assert.deepEqual(bodyV2, decoded, `${method} ${path} body v2 PaymentRequired equals decoded header`);
        // v1 body compatibility preserved
        assert.equal(body.x402Version, 1);
        assert.equal(body.accepts[0].scheme, "exact");
        assert.equal(body.accepts[0].payTo.toLowerCase(), PAY_TO.toLowerCase());
      });
    }
  }
});

describe("v2.22.0 /.well-known/x402 manifest v2 compatibility", () => {
  for (const wk of ["/.well-known/x402", "/.well-known/x402.json"]) {
    it(`${wk} has x402Version 2 and 8 standard v2 accepts[] entries, keeping legacy fields`, async () => {
      const r = await call(wk);
      assert.equal(r.status, 200);
      const j = await r.json();
      assert.equal(j.x402Version, 2);
      assert.ok(Array.isArray(j.accepts));
      assert.equal(j.accepts.length, 14);
      const seen = new Set();
      for (const a of j.accepts) {
        const path = new URL(a.resource).pathname;
        const exp = PAID.find(([p]) => p === path);
        assert.ok(exp, "accepts[].resource is a paid endpoint: " + a.resource);
        seen.add(path);
        assert.equal(a.scheme, "exact");
        assert.equal(a.network, "eip155:8453");
        assert.equal(a.asset.toLowerCase(), USDC_BASE.toLowerCase());
        assert.equal(a.payTo.toLowerCase(), PAY_TO.toLowerCase());
        assertNumericAmount(a.amount, exp[1], path);
        assert.equal(typeof a.maxTimeoutSeconds, "number");
        assert.ok(typeof a.description === "string" && a.description.length > 10);
        assert.equal(a.mimeType, "application/json");
        assert.equal(a.extra?.name, "USD Coin");
        assert.equal(a.extra?.version, "2");
      }
      assert.equal(seen.size, 14, "all paid endpoints present in accepts[]");
      // per-resource accepts[] (Saylor Agent Bazaar / CDP Bazaar manifest shape)
      assert.equal(j.endpoints.length, 14);
      for (const ep of j.endpoints) {
        assert.equal(ep.url, ep.resource);
        assert.ok(Array.isArray(ep.accepts) && ep.accepts.length === 1, ep.resource + " endpoints[].accepts[]");
        assert.equal(ep.accepts[0].scheme, "exact");
        assert.equal(ep.accepts[0].network, "eip155:8453");
        assert.equal(ep.accepts[0].payTo.toLowerCase(), PAY_TO.toLowerCase());
      }
      // legacy fields preserved for x402scan, Handora, 402index, x402-trust
      assert.equal(j.version, 1);
      assert.equal(j.payTo, PAY_TO);
      assert.equal(j.asset, USDC_BASE);
      assert.equal(j.network, "base");
      assert.equal(j.networkId, "eip155:8453");
      assert.equal(j.facilitator, "https://api.cdp.coinbase.com/platform/v2/x402");
      assert.equal(j.resources.filter((x) => typeof x === "string").length, 14);
      assert.ok(j.verifiedDirectories?.x402scan && j.verifiedDirectories?.handora);
      assert.equal(j.endpoints[0].outputSchema.input.type, "http");
    });
  }

  it("manifest accepts[] match the live 402 PAYMENT-REQUIRED accepts[] for each endpoint", async () => {
    const j = await (await call("/.well-known/x402")).json();
    for (const [path, amount] of PAID) {
      const r = await call(path, "POST");
      const pr = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString("utf8"));
      const m = j.accepts.find((a) => a.resource === ORIGIN + path);
      for (const k of ["scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds"]) assert.equal(m[k], pr.accepts[0][k], path + " " + k);
      assert.deepEqual(m.extra, pr.accepts[0].extra);
      assert.equal(m.amount, amount);
    }
  });

  it("landing page and /x402 guide show copy-paste @x402/fetch and Python x402 snippets", () => {
    for (const f of ["../public/index.html", "../public/x402-guide.html"]) {
      const s = readFileSync(new URL(f, import.meta.url), "utf8");
      assert.ok(s.includes("@x402/fetch"), f + " @x402/fetch");
      assert.ok(s.includes("register_exact_evm_client"), f + " python x402");
      assert.ok(s.includes("/v1/token-verdict") && s.includes("/v1/guard-report"), f + " endpoints");
    }
    const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
    assert.ok(readme.includes("## Self-Hosting (Run Your Own Instance)"));
    for (const c of ["git clone https://github.com/idioma/txguard.git", "npm install", "npm test", "npx wrangler dev", "npx wrangler deploy"]) assert.ok(readme.includes(c), "README " + c);
  });
});
