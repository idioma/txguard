import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const TEST_SIGNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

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

describe("v2.42.0 real-client x402, MCP Streamable HTTP & A2A compatibility fixes", () => {
  it("MCP tools/call unpaid challenges report exact price_usdc for $0.005, $0.015, $0.01 and $1.00 endpoints with synced resource metadata", async () => {
    const cases = [
      ["pump_check", { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, "0.005"],
      ["address_screen", { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, "0.005"],
      ["safe_swap", { chain: "base", tokenIn: "0x4200000000000000000000000000000000000006", tokenOut: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amountIn: "1000" }, "0.015"],
      ["tx_preflight", { chain: "base", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }, "0.01"],
      ["credit_pass", {}, "1.00"],
    ];
    for (const [name, args, expectedPrice] of cases) {
      const res = await worker.fetch(new Request(ORIGIN + "/mcp", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: name, method: "tools/call", params: { name, arguments: args } }),
      }), makeEnv(), ctx);
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.result.isError, true);
      assert.equal(j.result.structuredContent.price_usdc, expectedPrice, `MCP ${name} price_usdc`);
      const ch = j.result._meta["x402/payment-required"];
      assert.equal(ch.x402Version, 2);
      assert.equal(ch.resource.serviceName, "TxGuard");
      assert.ok(Array.isArray(ch.resource.tags) && ch.resource.tags.length > 0 && ch.resource.tags.length <= 5);
      assert.ok(ch.resource.description.length <= 110, `MCP ${name} description <= 110`);
    }
  });

  it("A2A message/send unpaid challenges report exact price_usdc for $0.005 and $0.015 skills", async () => {
    for (const [skill, expectedPrice] of [["pump_check", "0.005"], ["address_screen", "0.005"], ["safe_swap", "0.015"]]) {
      const res = await worker.fetch(new Request(ORIGIN + "/a2a", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0", id: skill, method: "message/send",
          params: { message: { messageId: "m_" + skill, role: "user", parts: [{ kind: "data", data: { skill, chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } }] } }
        }),
      }), makeEnv(), ctx);
      assert.equal(res.status, 200);
      const j = await res.json();
      assert.equal(j.result.status.state, "input-required");
      const dataPart = j.result.status.message.parts.find((p) => p.kind === "data");
      assert.equal(dataPart.data.price_usdc, expectedPrice, `A2A ${skill} price_usdc`);
      const textPart = j.result.status.message.parts.find((p) => p.kind === "text");
      assert.ok(textPart.text.includes(expectedPrice + " USDC"), `A2A ${skill} summary includes ${expectedPrice} USDC`);
    }
  });

  it("DELETE /mcp returns 405 Method Not Allowed with Allow: POST, OPTIONS per MCP Streamable HTTP spec", async () => {
    const res = await worker.fetch(new Request(ORIGIN + "/mcp", { method: "DELETE" }), makeEnv(), ctx);
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("allow"), "POST, OPTIONS");
  });

  it("GET /a2a lists tasks/list, ListTasks, and credit_pass (20 skills)", async () => {
    const res = await worker.fetch(new Request(ORIGIN + "/a2a", { method: "GET" }), makeEnv(), ctx);
    assert.equal(res.status, 200);
    const j = await res.json();
    assert.ok(j.methods.includes("tasks/list") && j.methods.includes("ListTasks"));
    assert.ok(j.skills.includes("credit_pass"));
    assert.equal(j.skills.length, 20);
  });

  it("/badge.svg and MCP tools advertise 12 EVM chains + Solana (no stale 10-chain strings)", async () => {
    const badge = await (await worker.fetch(new Request(ORIGIN + "/badge.svg"), makeEnv(), ctx)).text();
    assert.ok(badge.includes("12 EVM + Solana"), "badge.svg must show 12 EVM + Solana");
    assert.ok(!badge.includes("10 EVM"), "badge.svg must not show 10 EVM");

    const toolsRes = await worker.fetch(new Request(ORIGIN + "/mcp", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: "t", method: "tools/list" }),
    }), makeEnv(), ctx);
    const tj = await toolsRes.json();
    for (const t of tj.result.tools) {
      assert.ok(!/10 (?:EVM|chains)/i.test(t.description), `MCP tool ${t.name} must not mention 10 EVM/chains`);
    }
  });
});
