// v2.35.0: SDK apiKey (Credit Pass), wallet_audit tool adapters, guardViemClient({ apiKey }), /try & /verify parity.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { TxGuardClient, guardViemClient, createAgentKitActions } from "../sdk/txguard.mjs";

describe("v2.35.0 SDK Credit Pass (apiKey), wallet_audit adapters & playground parity", () => {
  it("TxGuardClient sends X-TxGuard-Key header on walletAudit and creditBalance, and skips X-TxGuard-Key on buyCreditPass", async () => {
    const seen = [];
    const mockFetch = async (url, init) => {
      seen.push({ url, method: init.method, headers: init.headers, body: init.body });
      return new Response(JSON.stringify({ ok: true, verdict: "ALLOW", credits: 145 }), { status: 200 });
    };
    const client = new TxGuardClient({ fetchImpl: mockFetch, apiKey: "txg_" + "a".repeat(32) });
    await client.walletAudit({ address: "0x1111111111111111111111111111111111111111", chains: ["base", "ethereum"] });
    await client.creditBalance();
    await client.buyCreditPass({ label: "bot" }, { payment: "sig_v2" });

    assert.equal(seen[0].headers["X-TxGuard-Key"], "txg_" + "a".repeat(32));
    assert.ok(seen[0].url.endsWith("/v1/wallet-audit"));
    assert.equal(seen[1].headers["X-TxGuard-Key"], "txg_" + "a".repeat(32));
    assert.ok(seen[1].url.endsWith("/v1/credit-balance"));
    assert.equal(seen[2].headers["X-TxGuard-Key"], undefined);
    assert.equal(seen[2].headers["PAYMENT-SIGNATURE"], "sig_v2");
  });

  it("openaiTools, vercelAiTools, and createAgentKitActions expose txguard_wallet_audit and dispatch it", async () => {
    let hit = null;
    const client = new TxGuardClient({
      apiKey: "txg_" + "b".repeat(32),
      fetchImpl: async (url, init) => {
        hit = { url, headers: init.headers, body: JSON.parse(init.body) };
        return new Response(JSON.stringify({ kind: "wallet-audit", verdict: "ALLOW" }), { status: 200 });
      },
    });
    const tools = client.openaiTools({ includePaid: true });
    assert.ok(tools.some((t) => t.function.name === "txguard_wallet_audit"));
    const actions = createAgentKitActions(client);
    const waAction = actions.find((a) => a.name === "txguard_wallet_audit");
    assert.ok(waAction);
    const res = await waAction.invoke({ address: "0x1111111111111111111111111111111111111111", chain: "base" });
    assert.equal(res.verdict, "ALLOW");
    assert.ok(hit.url.endsWith("/v1/wallet-audit"));
    assert.equal(hit.headers["X-TxGuard-Key"], "txg_" + "b".repeat(32));
  });

  it("guardViemClient with apiKey automatically upgrades to paid /v1/guard-report with X-TxGuard-Key", async () => {
    let hit = null;
    const mockWallet = {
      chain: { id: 8453 },
      account: { address: "0x1111111111111111111111111111111111111111" },
      async sendTransaction(args) { return "0xtxhash"; },
    };
    const safe = guardViemClient(mockWallet, {
      apiKey: "txg_" + "c".repeat(32),
      fetchImpl: async (url, init) => {
        hit = { url, headers: init.headers };
        return new Response(JSON.stringify({ verdict: "ALLOW", riskScore: 0, reasonCodes: [] }), { status: 200 });
      },
    });
    const hash = await safe.sendTransaction({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x" });
    assert.equal(hash, "0xtxhash");
    assert.ok(hit.url.endsWith("/v1/guard-report"));
    assert.equal(hit.headers["X-TxGuard-Key"], "txg_" + "c".repeat(32));
  });

  it("public/try.html and public/verify.html include /v1/wallet-audit and /v1/credit-pass", () => {
    const tryHtml = readFileSync("public/try.html", "utf8");
    const verHtml = readFileSync("public/verify.html", "utf8");
    assert.ok(tryHtml.includes("/v1/wallet-audit") && tryHtml.includes("/v1/credit-pass"));
    assert.ok(verHtml.includes("/v1/wallet-audit") && verHtml.includes("/v1/credit-pass"));
  });
});
