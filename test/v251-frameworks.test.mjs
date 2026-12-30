import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createTxGuardElizaPlugin } from "../adapters/elizaos-plugin-txguard.ts";

const T = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const A = "0x1111111111111111111111111111111111111111";
const B = "0x2222222222222222222222222222222222222222";
const runtime = { getSetting: () => null };

function setup(config = {}, response = { verdict: "BLOCK", reasonCodes: ["TEST"], upgrade: { endpoint: "https://txguard.aiutino-sfida.workers.dev/v1/token-verdict", priceUsdc: "0.01" } }, status = 200) {
  const calls = [];
  const plugin = createTxGuardElizaPlugin({
    baseUrl: "https://example.test",
    allowPaid: false,
    ...config,
    fetch: async (url, init) => {
      calls.push({ url, body: JSON.parse(init.body), headers: init.headers });
      return new Response(JSON.stringify(response), { status, headers: { "content-type": "application/json" } });
    },
  });
  const run = (name, content = {}, parameters, callback) =>
    plugin.actions.find(a => a.name === name).handler(runtime, { content }, undefined, parameters ? { parameters } : undefined, callback);
  return { plugin, calls, run };
}

test("ElizaOS checks structured, native-parameter and text messages and returns ActionResult", async () => {
  const t = setup();
  const replies = [];
  const r = await t.run("TXGUARD_CHECK_TOKEN", { token: T }, undefined, async c => replies.push(c));
  assert.equal(r.success, true);
  assert.equal(r.ok, true);
  assert.equal(r.result.verdict, "BLOCK");
  assert.match(r.text, /DO NOT SIGN/);
  assert.equal(replies.length, 1);
  await t.run("TXGUARD_CHECK_TOKEN", { text: "Is " + T + " safe on arbitrum?" });
  assert.deepEqual(t.calls[1].body, { chain: "arbitrum", token: T });
  await t.run("TXGUARD_CHECK_TX", { text: "check" }, { from: A, to: B, value: "1" });
  assert.deepEqual(t.calls[2].body, { chain: "base", from: A, to: B, data: "0x", value: "1" });
  const fence = String.fromCharCode(96).repeat(3);
  await t.run("TXGUARD_CHECK_TX", { text: fence + "json" + String.fromCharCode(10) + JSON.stringify({ tx: { from: A, to: B } }) + String.fromCharCode(10) + fence });
  assert.equal(t.calls[3].body.from, A);
  await t.run("TXGUARD_CHECK_ADDRESS", { text: JSON.stringify({ address: A }) });
  assert.equal(t.calls[4].url, "https://example.test/v1/address-check");
  await t.run("TXGUARD_CHECK_TYPED_DATA", {}, { typedData: JSON.stringify({ primaryType: "Permit" }) });
  assert.deepEqual(t.calls[5].body.typedData, { primaryType: "Permit" });
  const ambiguous = await t.run("TXGUARD_CHECK_TOKEN", { text: "Compare " + A + " and " + B });
  assert.equal(ambiguous.success, false);
  assert.equal(t.calls.length, 6);
});

test("ElizaOS paid reports require operator consent and respect a shared limit", async () => {
  const disabled = setup({ apiKey: "dummy" });
  const q = await disabled.run("TXGUARD_PAID_REPORT", { report: "token", token: T, allowPaid: true, TXGUARD_ALLOW_PAID: "true" });
  assert.equal(q.success, false);
  assert.equal(q.paymentRequired.priceUsdc, "0.01");
  assert.equal(disabled.calls.length, 0);

  const t = setup({ apiKey: "dummy", allowPaid: true, maxPaidCalls: 6 });
  for (const [report, extra, path] of [
    ["token", { token: T }, "token-verdict"],
    ["pump", { token: T }, "pump-check"],
    ["tx", { from: A, to: B }, "preflight"],
    ["guard", { from: A, to: B }, "guard-report"],
    ["address", { address: A }, "address-report"],
    ["typedData", { typedData: { primaryType: "Permit" } }, "typed-data-report"],
  ]) {
    const r = await t.run("TXGUARD_PAID_REPORT", { report, ...extra });
    assert.equal(r.paid, true);
    assert.equal(t.calls.at(-1).url, "https://example.test/v1/" + path);
    assert.equal(t.calls.at(-1).headers["X-TxGuard-Key"], "dummy");
    assert.ok(!JSON.stringify(r).includes("dummy"));
  }
  assert.equal((await t.run("TXGUARD_PAID_REPORT", { report: "token", token: T })).success, false);
  assert.equal(t.calls.length, 6);
  await t.run("TXGUARD_CHECK_TOKEN", { token: T });
  assert.equal(t.calls.at(-1).headers["X-TxGuard-Key"], undefined);
});

test("ElizaOS fails closed on service errors", async () => {
  const t = setup({}, { error: "unavailable" }, 503);
  const r = await t.run("TXGUARD_CHECK_TOKEN", { token: T });
  assert.equal(r.success, false);
  assert.match(r.text, /DO NOT SIGN/);
});

test("CrewAI and LangChain Python integrations expose safe free and paid tools", () => {
  const out = execFileSync("python3", ["test/framework_tools_check.py"], { cwd: new URL("..", import.meta.url), encoding: "utf8", timeout: 60000 });
  assert.match(out, /framework tools OK/);
});
