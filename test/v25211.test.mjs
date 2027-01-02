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
  const m = await import("../src/index.js?v25211=" + (++seq));
  const original = globalThis.fetch, log = console.log;
  const calls = [];
  const http = [];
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
    http.push({ u, body: b, signal: init.signal });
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
    return { status, body, calls, http };
  } finally {
    globalThis.fetch = original;
    console.log = log;
  }
}


const blast = "https://base-mainnet.public.blastapi.io";
const primary = "https://base-rpc.publicnode.com";

test("Base verdict groups live reads into batches of at most three and keeps the same result", async () => {
  const r = await run();
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict, "ALLOW");
  assert.equal(r.body.proxy.implementation, implementation);
  assert.equal(r.body.riskScore, 10);
  assert.ok(!r.body.incomplete);
  assert.equal(r.http.length, 5);
  const batches = r.http.filter(x => Array.isArray(x.body));
  assert.equal(batches.length, 3);
  assert.ok(batches.every(x => x.body.length <= 3));
  assert.equal(r.calls.filter(c => c.method === "eth_getStorageAt").length, 4);
});

test("Base verdict falls back to individual reads when every provider rejects batches", async () => {
  const r = await run((q, u, calls, batch) => {
    if (batch) return Response.json({ id: null, error: { code: -32600, message: "batch unsupported" } });
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict, "ALLOW");
  assert.equal(r.body.proxy.implementation, implementation);
  assert.ok(!r.body.incomplete);
});

test("missing proxy data in every grouped and individual response remains incomplete", async () => {
  const r = await run((q, u, calls, batch) => {
    if (batch && q.method === "eth_getStorageAt")
      return Response.json(batch.map(x => ({ id: x.id, result: null })));
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.notEqual(r.body.verdict, "ALLOW");
  assert.equal(r.body.incomplete, true);
  assert.ok(r.body.reasonCodes.includes("CHAIN_DATA_INCOMPLETE"));
});

test("grouped read rate limits fail over without changing the proxy result", async () => {
  const r = await run((q, u, calls, batch) => {
    if (batch && u === primary) return new Response("rate limited", { status: 429 });
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.verdict, "ALLOW");
  assert.equal(r.body.proxy.implementation, implementation);
});

test("read-only BlastAPI provider is never used for transaction simulation", async () => {
  const r = await run(q => q.method === "eth_simulateV1" ? limited() : undefined);
  assert.equal(r.status, 503);
  assert.ok(!r.calls.some(c => c.method === "eth_simulateV1" && c.u === blast));
});


test("winning hedge cancels losing requests and later reads avoid the stalled provider", async () => {
  const m = await import("../src/index.js?v25211=cancel");
  const moduleHosts = new Set(m.CHAINS.base.rpc);
  const original = globalThis.fetch;
  const requests = [];
  let cancelled = 0;
  globalThis.__TXGUARD_NO_CACHE__ = true;
  try {
    globalThis.fetch = async (input, init) => {
      const u = String(input);
      assert.ok(moduleHosts.has(u));
      const b = JSON.parse(init.body);
      requests.push({ u, b });
      if (u === primary) {
        return new Promise((resolve, reject) => {
          init.signal.addEventListener("abort", () => { cancelled++; reject(init.signal.reason); }, { once: true });
        });
      }
      const reply = q => {
        let result = "0x";
        if (q.method === "eth_getCode") result = "0x6080";
        else if (q.method === "eth_getStorageAt") result = q.params[1] === zos ? word(implementation) : word("0");
        else if (q.method === "eth_call") result = word("6");
        else if (q.method === "eth_simulateV1") result = [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x1", logs: [] }] }];
        return { jsonrpc: "2.0", id: q.id, result };
      };
      return Response.json(Array.isArray(b) ? b.map(reply) : reply(b));
    };
    const keepAlive = setInterval(() => {}, 1000);
    let res, body;
    try {
      res = await m.default.fetch(new Request("https://txguard.app/v1/verdict", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(transfer)
      }), {}, { waitUntil() {} });
      body = await res.json();
    } finally { clearInterval(keepAlive); }
    assert.equal(res.status, 200, JSON.stringify(body));
    assert.equal(body.verdict, "ALLOW");
    assert.equal(body.proxy.implementation, implementation);
    assert.equal(requests.filter(x => x.u === primary).length, 2);
    assert.equal(cancelled, 2);
    assert.equal(res.headers.get("x-debug-timing"), null);
  } finally {
    globalThis.fetch = original;
    delete globalThis.__TXGUARD_NO_CACHE__;
  }
});
