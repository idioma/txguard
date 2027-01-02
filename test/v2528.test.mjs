import { test } from "node:test";
import assert from "node:assert/strict";

const usdc = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const wallet = "0x1111111111111111111111111111111111111111";
const recipient = "0x2222222222222222222222222222222222222222";
const implementation = "0x2ce6311ddae708829bc0784c967b7d77d19fd779";
const zos = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const beaconSlot = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const word = x => "0x" + String(x).replace(/^0x/, "").padStart(64, "0");
const transfer = { chain: "base", from: wallet, to: usdc, data: "0xa9059cbb" + word(recipient).slice(2) + word("1").slice(2) };
let seq = 0;

const limited = () => Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "Due to the high consumption or frequency of RPC requests, you have exceeded the rate limit." } });

async function run(hook, opts = {}) {
  const m = await import("../src/index.js?v2528=" + (++seq));
  const original = globalThis.fetch, log = console.log;
  const calls = [];
  const hosts = new Set(Object.values(m.CHAINS).flatMap(c => c.rpc || []));
  console.log = () => {};
  const value = q => {
    if (q.method === "eth_simulateV1") {
      const c = q.params[0].blockStateCalls[0].calls[0];
      const approve = c.data?.startsWith("0x095ea7b3");
      const logs = c.to?.toLowerCase() === usdc.toLowerCase() && !opts.revert && !opts.plain
        ? [{ address: usdc, topics: [approve ? "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925" : "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", word(wallet), word(recipient)], data: word(approve ? "f".repeat(64) : "1") }]
        : [];
      return [{ number: "0x100", calls: [{ status: opts.revert ? "0x0" : "0x1", gasUsed: "0x1", logs }] }];
    }
    if (q.method === "eth_getCode") return String(q.params[0]).toLowerCase() === usdc.toLowerCase() && !opts.eoa ? "0x6080" : "0x";
    if (q.method === "eth_getStorageAt") {
      if (opts.beacon && q.params[1] === beaconSlot) return word("0x3333333333333333333333333333333333333333");
      return !opts.plain && !opts.beacon && q.params[1] === zos ? word(implementation) : word("0");
    }
    if (q.method === "eth_call") {
      if (opts.beacon && q.params[0]?.data === "0x5c60da1b") return word(implementation);
      return word("6");
    }
    return "0x";
  };
  globalThis.fetch = async (input, init) => {
    const u = typeof input === "string" ? input : input.url || String(input);
    if (!hosts.has(u)) return new Response("{}", { status: 404 });
    const b = JSON.parse(init.body);
    const qs = Array.isArray(b) ? b : [b];
    for (const q of qs) calls.push({ u, ...q });
    const custom = hook ? await hook(qs[0], u, calls, Array.isArray(b) ? b : null) : undefined;
    if (custom !== undefined) return custom;
    const reply = qs.map(q => ({ jsonrpc: "2.0", id: q.id, result: value(q) }));
    return Response.json(Array.isArray(b) ? reply : reply[0]);
  };
  try {
    let status = 200, body;
    if (opts.full) body = await m.preflight(opts.body || transfer, true);
    else {
      const path = opts.path || "/v1/verdict";
      const res = await m.default.fetch(new Request("https://txguard.app" + path, {
        method: "POST", headers: { "content-type": "application/json", "x-own-test": "1" },
        body: JSON.stringify(opts.body || transfer),
      }), {}, { waitUntil() {} });
      status = res.status;
      body = await res.json();
    }
    return { status, body, calls };
  } finally {
    globalThis.fetch = original;
    console.log = log;
  }
}

const count = (r, method) => r.calls.filter(c => c.method === method).length;
function assertIncomplete(r, statuses = [200]) {
  assert.ok(statuses.includes(r.status), JSON.stringify(r));
  const b = r.body;
  assert.notEqual(b.verdict, "ALLOW", JSON.stringify(b));
  assert.notEqual(b.recommendedAction, "PROCEED", JSON.stringify(b));
  assert.equal(b.incomplete, true, JSON.stringify(b));
  assert.ok(b.reasonCodes?.includes("CHAIN_DATA_INCOMPLETE"), JSON.stringify(b));
}

test("normal USDC proxy and verified EOA verdicts remain unchanged", async () => {
  const r = await run();
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict, "ALLOW");
  assert.equal(r.body.proxy.isProxy, true);
  assert.equal(r.body.proxy.implementation, implementation);
  assert.equal(r.body.riskScore, 10);
  assert.ok(!r.body.incomplete);
  assert.equal(count(r, "eth_simulateV1"), 1);
  assert.equal(count(r, "eth_getCode"), 1);
  assert.equal(count(r, "eth_getStorageAt"), 4);
  const e = await run(undefined, { eoa: true, body: { chain: "base", from: wallet, to: usdc, data: "0x", value: "0x1" } });
  assert.equal(e.body.verdict, "ALLOW");
  assert.deepEqual(e.body.proxy, { isProxy: false });
  assert.ok(!e.body.incomplete);
});

test("transient burst of simulation rate limits recovers with a bounded retry", async () => {
  let n = 0;
  const r = await run(q => q.method === "eth_simulateV1" && ++n <= 6 ? limited() : undefined);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict, "ALLOW");
  assert.equal(r.body.proxy.isProxy, true);
  assert.equal(count(r, "eth_simulateV1"), 7);
});

test("persistent simulation HTTP 429 returns retryable 503 without a clean verdict", async () => {
  const r = await run((q, u) => {
    if (q.method !== "eth_simulateV1") return;
    if (u === "https://1rpc.io/base") return Response.json({ id: 1, error: { code: -32601, message: "Method not available on this plan: eth_simulateV1." } });
    return new Response("rate limited", { status: 429 });
  });
  assert.equal(r.status, 503, JSON.stringify(r.body));
  assert.equal(r.body.incomplete, true);
  assert.equal(r.body.charged, false);
  assert.notEqual(r.body.verdict, "ALLOW");
  assert.ok(count(r, "eth_simulateV1") <= 9, "simulation calls: " + count(r, "eth_simulateV1")); // seven simulation providers + at most two retries
});

test("simulation retry skips providers that do not support eth_simulateV1", async () => {
  let baseLimited = true;
  const seen = new Map();
  const r = await run((q, u) => {
    if (q.method !== "eth_simulateV1") return;
    const n = (seen.get(u) || 0) + 1;
    seen.set(u, n);
    if (u === "https://base.meowrpc.com" || u === "https://1rpc.io/base")
      return Response.json({ id: 1, error: { code: -32601, message: "Method not available on this plan: eth_simulateV1." } });
    if (n === 1) return new Response("rate limited", { status: 429 });
    baseLimited = false;
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(baseLimited, false);
  assert.equal(r.calls.filter(c => c.method === "eth_simulateV1" && c.u === "https://1rpc.io/base").length, 1);
});

test("unsupported simulation on every provider keeps static fallback", async () => {
  const r = await run(q => q.method === "eth_simulateV1"
    ? Response.json({ id: 1, error: { code: -32601, message: "method not found" } }) : undefined);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(count(r, "eth_simulateV1"), 7);
});

test("failed or invalid target code is unknown, not a non-contract", async () => {
  for (const mode of ["429", "null", "missing", "invalid"]) {
    const r = await run(q => {
      if (q.method !== "eth_getCode" || String(q.params[0]).toLowerCase() !== usdc.toLowerCase()) return;
      if (mode === "429") return new Response("rate limited", { status: 429 });
      if (mode === "null") return Response.json({ id: 1, result: null });
      if (mode === "missing") return Response.json({ id: 1 });
      return Response.json({ id: 1, result: "invalid" });
    });
    // Still reading proxy slots independently can recover the proxy itself;
    // the missing bytecode must nevertheless make the result incomplete.
    if (r.body.proxy?.isProxy === true) {
      assertIncomplete(r);
    } else {
      assertIncomplete(r);
      assert.equal(r.body.proxy.isProxy, null, mode + ": " + JSON.stringify(r.body));
    }
    assert.equal(r.body.verdict, "WARN", mode);
  }
  const all = await run(q => ["eth_getCode", "eth_getStorageAt"].includes(q.method)
    ? new Response("rate limited", { status: 429 }) : undefined);
  assertIncomplete(all);
  assert.equal(all.body.proxy.isProxy, null);
});

test("partial proxy slot failures mark free and full verdicts incomplete", async () => {
  for (const full of [false, true]) {
    for (const mode of ["429", "null", "invalid", "all"]) {
      const r = await run(q => {
        if (q.method !== "eth_getStorageAt") return;
        if (mode === "all") return new Response("rate limited", { status: 429 });
        if (q.params[1] !== zos) return;
        if (mode === "429") return limited();
        return Response.json({ id: 1, result: mode === "null" ? null : "invalid" });
      }, { full });
      assertIncomplete(r);
      assert.equal(r.body.verdict, "WARN");
      assert.equal(r.body.proxy.isProxy, null);
    }
  }
});

test("missing proxy data preserves an existing BLOCK verdict", async () => {
  const r = await run(q => ["eth_getCode", "eth_getStorageAt"].includes(q.method)
    ? new Response("rate limited", { status: 429 }) : undefined, { revert: true });
  assertIncomplete(r);
  assert.equal(r.body.verdict, "BLOCK");
  assert.ok(r.body.reasonCodes.includes("TX_REVERTS"));
});

test("detected proxy remains detected when another slot or beacon is unavailable", async () => {
  const other = await run(q => q.method === "eth_getStorageAt" && q.params[1] !== zos
    ? new Response("rate limited", { status: 429 }) : undefined);
  assert.equal(other.body.proxy.isProxy, true);
  assert.equal(other.body.proxy.implementation, implementation);
  assertIncomplete(other);

  const b = await run(q => q.method === "eth_call" && q.params[0]?.data === "0x5c60da1b"
    ? new Response("rate limited", { status: 429 }) : undefined, { beacon: true });
  assertIncomplete(b);
  assert.equal(b.body.proxy.isProxy, true);
  assert.equal(b.body.proxy.detectedVia, "eip1967Beacon");
});

test("address and token checks flag unavailable proxy storage", async () => {
  for (const path of ["/v1/address-check", "/v1/token-check"]) {
    const body = path === "/v1/address-check" ? { chain: "base", address: usdc } : { chain: "base", token: usdc };
    const hook = (q, u, calls, batch) => {
      const fail = x => x.method === "eth_getStorageAt";
      if (batch) return Response.json(batch.map(x => fail(x)
        ? { jsonrpc: "2.0", id: x.id, error: { code: -32000, message: "unavailable" } }
        : { jsonrpc: "2.0", id: x.id, result: word("6") }));
      if (fail(q)) return new Response("rate limited", { status: 429 });
    };
    const r = await run(hook, { path, body });
    assert.equal(r.status, 200, path + ": " + JSON.stringify(r.body));
    const proxy = r.body.proxy || r.body.proxyInfo || r.body.risk?.proxy;
    if (proxy) assert.equal(proxy.isProxy, null, path + ": " + JSON.stringify(r.body));
    assert.notEqual(r.body.verdict, "ALLOW", path + ": " + JSON.stringify(r.body));
    assert.ok(r.body.reasonCodes?.includes("PROXY_UNVERIFIED"), path + ": " + JSON.stringify(r.body));
  }
});
