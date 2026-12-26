import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const readText = (rel) => readFileSync(new URL("../" + rel, import.meta.url), "utf8");

function makeEnv() {
  return {
    ASSETS: {
      async fetch(req) {
        const p = new URL(req.url).pathname;
        const rel = p === "/" ? "public/index.html" : "public" + p;
        const body = readText(rel);
        const ct = rel.endsWith(".json") ? "application/json" : rel.endsWith(".html") ? "text/html" : "text/plain";
        return new Response(body, { status: 200, headers: { "content-type": ct } });
      },
    },
  };
}

describe("v2.40.0: Conversion polish, Prepaid Credit Pass promotion, SwapRail cross-links & ecosystem consistency", () => {
  it("public/index.html features Prepaid Credit Pass ($1.00 = 150 credits, X-TxGuard-Key), SwapRail cross-link, 12 EVM + Solana, 21 MCP tools, and intact Glama backlink", () => {
    const html = readText("public/index.html");
    assert.match(html, /POST \/v1\/credit-pass/);
    assert.match(html, /\$1\.00 USDC = 150 credits/);
    assert.match(html, /X-TxGuard-Key/);
    assert.match(html, /zero per-call signing latency/i);
    assert.match(html, /https:\/\/swaprail\.aiutino-sfida\.workers\.dev/);
    assert.match(html, /https:\/\/glama\.ai\/mcp\/connectors\/dev\.workers\.aiutino-sfida\.txguard\/txguard/);
    assert.match(html, /12 EVM chains/);
    assert.match(html, /21 MCP tools/);
  });

  it("POST /a2a agent/authenticatedExtendedCard reports 2.40.0, 21 MCP tools (never stale 14 tools), 13 paid endpoints, 12 EVM chains + Solana, and credit_pass skill", async () => {
    const res = await worker.fetch(
      new Request(ORIGIN + "/a2a", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 39, method: "agent/authenticatedExtendedCard", params: {} }),
      }),
      makeEnv()
    );
    assert.equal(res.status, 200);
    const rpc = await res.json();
    const card = rpc.result;
    assert.equal(card.version, "2.40.0");
    assert.ok(!card.description.includes("14 tools"), "stale 14 tools still present");
    assert.match(card.description, /21 tools/);
    assert.match(card.description, /13 paid x402 v2 endpoints/);
    assert.match(card.description, /12 EVM chains \+ Solana/);
    assert.match(card.description, /POST \/v1\/credit-pass/);
    assert.match(card.description, /\$1\.00 USDC = 150 credits/);
    assert.match(card.description, /X-TxGuard-Key/);
    const cp = card.skills.find((s) => s.id === "credit_pass");
    assert.ok(cp, "credit_pass skill missing from agent-card.json");
    assert.match(cp.description, /150 credits/);
    assert.match(cp.description, /X-TxGuard-Key/);
  });

  it("GET /apis.json features Prepaid Credit Pass, SwapRail SisterService cross-link, and 21 MCP tools (never stale 19 tools)", async () => {
    const res = await worker.fetch(new Request(ORIGIN + "/apis.json"), makeEnv());
    assert.equal(res.status, 200);
    const j = await res.json();
    const raw = JSON.stringify(j);
    assert.ok(!raw.includes("19 tools"), "stale 19 tools still present in /apis.json");
    assert.match(raw, /21 tools/);
    assert.match(raw, /credit-pass/);
    assert.match(raw, /150 credits|150-credit/);
    assert.match(raw, /X-TxGuard-Key/);
    assert.match(raw, /https:\/\/swaprail\.aiutino-sfida\.workers\.dev/);
    const props = j.apis[0].properties;
    assert.ok(props.some((p) => p.type === "CreditPass" && p.url.endsWith("/v1/credit-pass")));
    assert.ok(props.some((p) => p.type === "SisterService" && p.url === "https://swaprail.aiutino-sfida.workers.dev"));
  });

  it("metadata files (/docs, /llms.txt, /skill.md, README.md, server-card.json, server.json, package.json, pyproject.toml) are synced to 2.40.0", () => {
    assert.match(readText("public/docs.html"), /TxGuard 2\.40\.0/);
    assert.match(readText("public/docs.html"), /21 MCP tools/);
    assert.match(readText("public/llms.txt"), /v2\.40\.0/);
    assert.match(readText("public/skill.md"), /21 MCP tools/);
    assert.match(readText("public/skill.md"), /v2\.40\.0/);
    assert.match(readText("README.md"), /TxGuard 2\.40\.0/);
    assert.equal(JSON.parse(readText("public/.well-known/mcp/server-card.json")).serverInfo.version, "2.40.0");
    const sj = JSON.parse(readText("server.json"));
    assert.equal(sj.version, "2.40.0");
    assert.match(sj.description, /12 EVM \+ Solana/);
    assert.equal(JSON.parse(readText("package.json")).version, "2.40.0");
    assert.match(readText("pyproject.toml"), /version = "2\.40\.0"/);
  });
});
