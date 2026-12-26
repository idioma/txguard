import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { TxGuardClient, createAgentKitActions } from "../sdk/txguard.mjs";

function makeJsonFetch(handler) {
  return async (url, init = {}) => {
    const body = init.body ? JSON.parse(init.body) : null;
    const out = await handler(String(url), body, init);
    return new Response(JSON.stringify(out), { status: 200, headers: { "content-type": "application/json" } });
  };
}

test("v2.29.0: vercelAiTools exposes bound execute() for free and paid x402 tools", async () => {
  const seen = [];
  const fetchImpl = makeJsonFetch((url, body) => { seen.push({ url, body, paid: false }); return { verdict: "ALLOW" }; });
  const paidFetch = makeJsonFetch((url, body) => { seen.push({ url, body, paid: true }); return { verdict: "ALLOW", paid: true }; });
  const client = new TxGuardClient({ fetchImpl, paidFetch });

  const all = client.vercelAiTools();
  const freeOnly = client.vercelAiTools({ includePaid: false });
  assert.equal(Object.keys(all).length, 11);
  assert.equal(Object.keys(freeOnly).length, 4);
  assert.equal(typeof all.txguard_guard_report.execute, "function");

  await all.txguard_token_check.execute({ chain: "base", token: "0xabc" });
  await all.txguard_guard_report.execute({ chain: "base", from: "0x1", to: "0x2" });
  assert.equal(seen[0].paid, false);
  assert.ok(seen[0].url.endsWith("/v1/token-check"));
  assert.equal(seen[1].paid, true);
  assert.ok(seen[1].url.endsWith("/v1/guard-report"));
});

test("v2.29.0: createAgentKitActions returns AgentKit-compatible descriptors and routes invoke()", async () => {
  const seen = [];
  const paidFetch = makeJsonFetch((url, body) => { seen.push({ url, body }); return { verdict: "ALLOW", paid: true }; });
  const actions = createAgentKitActions({ paidFetch });
  assert.equal(actions.length, 11);
  const x402Action = actions.find((a) => a.name === "txguard_x402_report");
  assert.ok(x402Action && x402Action.schema && typeof x402Action.invoke === "function");
  const res = await x402Action.invoke({ url: "https://merchant.example/api" });
  assert.equal(res.verdict, "ALLOW");
  assert.ok(seen[0].url.endsWith("/v1/x402-report"));
});

test("v2.29.0: public/try.html uses @x402/fetch v2 ExactEvmScheme snippet", () => {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
  const html = fs.readFileSync(path.join(root, "public/try.html"), "utf8");
  assert.ok(html.includes("ExactEvmScheme"), "try.html should use ExactEvmScheme for @x402/fetch v2");
});
