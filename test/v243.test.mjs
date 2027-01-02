import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, { classifyClient, buildDeepReportTeaser } from "../src/index.js";

function makeMemKv() {
  const store = new Map();
  return {
    store,
    async get(k) { return store.has(k) ? store.get(k) : null; },
    async put(k, v) { store.set(k, String(v)); },
    async delete(k) { store.delete(k); },
    async list({ prefix = "" } = {}) {
      const keys = [...store.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name }));
      return { keys, list_complete: true };
    },
  };
}

function makeEnv(kv = makeMemKv()) {
  return {
    PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
    TXGUARD_KV: kv,
    ASSETS: { fetch: async () => new Response("ok", { status: 200 }) },
  };
}

async function call(path, init = {}, env = makeEnv()) {
  const pending = [];
  const ctx = { waitUntil: (p) => pending.push(Promise.resolve(p).catch(() => {})) };
  const res = await worker.fetch(new Request("https://txguard.aiutino-sfida.workers.dev" + path, init), env, ctx);
  await Promise.all(pending);
  return res;
}

describe("v2.43.0 conversion telemetry, /stats breakdown & case-specific deepReportTeaser", () => {
  it("classifyClient maps real-world User-Agents and protocol paths to fixed privacy-safe families", () => {
    const mk = (ua) => new Request("https://txguard.aiutino-sfida.workers.dev/", ua ? { headers: { "user-agent": ua } } : {});
    assert.equal(classifyClient(mk("X402blockchains listing review"), "/v1/preflight"), "x402scan");
    assert.equal(classifyClient(mk("x402scan/1.0"), "/v1/preflight"), "x402scan");
    assert.equal(classifyClient(mk("mcpbeat/0.1 (+https://mcpbeat.com/bot/; liveness check)"), "/mcp"), "bot");
    assert.equal(classifyClient(mk("AgentValCon-collector/1.0 (+https://agentconcierge.biz/)"), "/mcp"), "bot");
    assert.equal(classifyClient(mk("histor/0.14.32 (+https://histor.modelmarket.dev/#crawler)"), "/mcp"), "bot");
    assert.equal(classifyClient(mk("nofreecrawl-checker/1.0 (+https://nofreecrawl.com/list)"), "/v1/pump-check"), "bot");
    assert.equal(classifyClient(mk("@x402/fetch 2.35.0"), "/v1/preflight"), "x402-fetch");
    assert.equal(classifyClient(mk("python-httpx/0.28.1"), "/v1/pump-check"), "python");
    assert.equal(classifyClient(mk("Claude-Code/1.0"), "/mcp"), "mcp");
    assert.equal(classifyClient(mk(""), "/mcp"), "mcp");
    assert.equal(classifyClient(mk(""), "/a2a"), "a2a");
    assert.equal(classifyClient(mk("curl/8.7.1"), "/v1/verdict"), "curl");
    assert.equal(classifyClient(mk("node"), "/openapi.json"), "node");
    assert.equal(classifyClient(mk("Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"), "/v1/verdict"), "browser");
    assert.equal(classifyClient(mk(""), "/v1/verdict"), "other");
  });

  it("/stats exposes conversion, byEndpoint, and byClientType counters with zero personal data", async () => {
    const kv = makeMemKv();
    const env = makeEnv(kv);

    // 1) Free endpoint call (curl)
    const rFree = await call("/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "curl/8.7.1" },
      body: JSON.stringify({
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
          primaryType: "Permit",
          message: { owner: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", spender: "0x000000000000000000000000000000000000dead", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: "0", deadline: "9999999999" },
        },
      }),
    }, env);
    assert.equal(rFree.status, 200);

    // 2) Unpaid 402 probe from python-httpx
    const r402 = await call("/v1/pump-check", {
      method: "GET",
      headers: { "user-agent": "python-httpx/0.28.1" },
    }, env);
    assert.equal(r402.status, 402);

    // 3) Malformed payment attempt from x402-fetch (counts as 402 + paymentAttemptFailures)
    const rBadPay = await call("/v1/preflight", {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "x402-fetch/2.0", "payment-signature": "not-valid-base64!!!" },
      body: JSON.stringify({ chain: "base" }),
    }, env);
    assert.equal(rBadPay.status, 402);

    // 4) MCP protocol liveness check from mcpbeat (bot)
    const rMcp = await call("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "mcpbeat/0.1 (+https://mcpbeat.com/bot/; liveness check)" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }, env);
    assert.equal(rMcp.status, 200);

    // 5) Read /stats
    const rStats = await call("/stats", {}, env);
    assert.equal(rStats.status, 200);
    const st = await rStats.json();

    // Existing fields intact
    assert.equal(typeof st.freeChecks, "number");
    assert.equal(typeof st.paidReports, "number");
    assert.ok(st.txChecks && st.tokenChecks);

    // New telemetry fields
    assert.ok(st.telemetrySince.includes("2.43.0"));
    assert.equal(st.conversion.challenges402, 2);
    assert.equal(st.conversion.paymentAttemptFailures, 1);
    assert.equal(st.conversion.challengeToPaidPct, 0);
    assert.equal(st.byEndpoint.free["/v1/typed-data-check"], 1);
    assert.equal(st.byEndpoint.challenges402["/v1/pump-check"], 1);
    assert.equal(st.byEndpoint.challenges402["/v1/preflight"], 1);
    assert.equal(st.byEndpoint.protocol["/mcp"], 1);
    assert.equal(st.byClientType.curl, 1);
    assert.equal(st.byClientType.python, 1);
    assert.equal(st.byClientType["x402-fetch"], 1);
    assert.equal(st.byClientType.bot, 1);

    // Privacy check: no raw user-agent or IP stored in KV keys or /stats
    const rawStats = JSON.stringify(st);
    assert.ok(!rawStats.includes("mcpbeat/0.1"));
    assert.ok(!rawStats.includes("python-httpx/0.28.1"));
    assert.ok(!rawStats.includes("curl/8.7.1"));
    for (const k of kv.store.keys()) {
      assert.ok(!k.includes("mcpbeat") && !k.includes("httpx"));
    }
  });

  it("free /v1/typed-data-check includes case-specific deepReportTeaser inside upgrade without breaking v2.41 fields", async () => {
    const r = await call("/v1/typed-data-check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        typedData: {
          domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
          primaryType: "Permit",
          message: { owner: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", spender: "0x000000000000000000000000000000000000dead", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: "0", deadline: "9999999999" },
        },
      }),
    });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.verdict, "BLOCK");
    assert.equal(j.upgrade.recommended, true);
    const teaser = j.upgrade.deepReportTeaser;
    assert.ok(teaser, "deepReportTeaser must be attached");
    assert.ok(teaser.headline.includes("BLOCK"), "headline should reference BLOCK");
    assert.ok(teaser.headline.includes("revokeCalldata"), "headline should highlight approval remediation");
    assert.ok(Array.isArray(teaser.triggeredSignals) && teaser.triggeredSignals.length >= 1);
    assert.ok(Array.isArray(teaser.unlocksForThisCase) && teaser.unlocksForThisCase.length >= 2);
    assert.ok(teaser.sameInputReplay.includes("/v1/typed-data-report"));
    assert.ok(teaser.sameInputReplay.includes("X-TxGuard-Key"));
  });

  it("buildDeepReportTeaser attaches half-price $0.005 cheaperOption for token-check and address-check", () => {
    const tokTeaser = buildDeepReportTeaser(
      "https://txguard.aiutino-sfida.workers.dev",
      "token-check",
      { verdict: "BLOCK", riskScore: 92, reasonCodes: ["SELL_FAILED", "TOKEN_UPGRADEABLE_PROXY"] },
      { path: "/v1/token-verdict" }
    );
    assert.ok(tokTeaser.headline.includes("SELL_FAILED"));
    assert.ok(tokTeaser.headline.includes("GoPlus"));
    assert.equal(tokTeaser.cheaperOption.endpoint, "https://txguard.aiutino-sfida.workers.dev/v1/pump-check");
    assert.equal(tokTeaser.cheaperOption.mcpTool, "pump_check");
    assert.equal(tokTeaser.cheaperOption.priceUsdc, "0.005");
    assert.equal(tokTeaser.cheaperOption.savingsPct, 50);
    assert.equal(tokTeaser.cheaperOption.sameInputBody, true);

    const addrTeaser = buildDeepReportTeaser(
      "https://txguard.aiutino-sfida.workers.dev",
      "address-check",
      { verdict: "WARN", riskScore: 55, reasonCodes: ["UNKNOWN_UPGRADEABLE_PROXY"] },
      { path: "/v1/address-report" }
    );
    assert.ok(addrTeaser.headline.includes("UNKNOWN_UPGRADEABLE_PROXY"));
    assert.equal(addrTeaser.cheaperOption.endpoint, "https://txguard.aiutino-sfida.workers.dev/v1/address-screen");
    assert.equal(addrTeaser.cheaperOption.mcpTool, "address_screen");
    assert.equal(addrTeaser.cheaperOption.priceUsdc, "0.005");
    assert.equal(addrTeaser.cheaperOption.savingsPct, 50);

    const allowTeaser = buildDeepReportTeaser(
      "https://txguard.aiutino-sfida.workers.dev",
      "verdict",
      { verdict: "ALLOW", riskScore: 5, reasonCodes: [] },
      { path: "/v1/preflight" }
    );
    assert.ok(allowTeaser.headline.includes("ALLOW (riskScore 5/100)"));
    assert.equal(allowTeaser.cheaperOption, undefined);
  });

  it("GET /health reports 2.43.0", async () => {
    const r = await call("/health");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.version, "2.52.10");
  });
});
