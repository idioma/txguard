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
let signals = [];

const limited = () => Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "Due to the high consumption or frequency of RPC requests, you have exceeded the rate limit." } });

async function run(hook, opts = {}) {
  const m = await import("../src/index.js?v25212=" + (++seq));
  const original = globalThis.fetch, log = console.log;
  signals = [];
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
      return q.params[0]?.data === "0x95d89b41" ? "0x" + Buffer.from("TEST").toString("hex").padEnd(64, "0") : word("6");
    }
    return "0x";
  };
  globalThis.fetch = async (input, init) => {
    const u = typeof input === "string" ? input : input.url || String(input);
    if (!hosts.has(u)) return new Response("{}", { status: 404 });
    const b = JSON.parse(init.body);
    http.push({ u, body: b, signal: init.signal }); signals.push(init.signal);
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



const all = Object.keys((await import("../src/index.js?v25212=chains")).CHAINS);

for (const chain of all) {
  test(chain + " verdict groups reads and preserves metadata and proxy results", async () => {
    const r = await run(null, { full: true, body: { ...transfer, chain } });
    const m = await import("../src/index.js?v25212=chains");
    assert.equal(r.body.proxy.implementation, implementation, JSON.stringify(r.body));
    const batches = r.http.filter(x => Array.isArray(x.body));
    assert.equal(batches.filter(x => x.body[0].method === "eth_getStorageAt").length, 2);
    assert.ok(batches.every(x => x.body.length <= 2 && x.body.every((q, i) => q.id === i)));
    assert.ok(r.http.every(x => m.CHAINS[chain].rpc.includes(x.u)));
    if (!m.CHAINS[chain].noSimV1) {
      assert.equal(batches.length, 3);
      assert.equal(r.http.length, 5);
      assert.equal(r.body.verdict, "ALLOW");
      assert.equal(r.body.assetChanges[0].symbol, "TEST");
      assert.equal(r.body.assetChanges[0].change, "-0.000001");
    }
    assert.ok(!r.body.incomplete);
  });

  test(chain + " verdict falls back when batch requests are unsupported", async () => {
    const r = await run((q, u, calls, batch) => {
      if (batch) return Response.json({ id: null, error: { code: -32600, message: "batch unsupported" } });
    }, { full: true, body: { ...transfer, chain } });
    assert.equal(r.body.proxy.implementation, implementation, JSON.stringify(r.body));
    assert.ok(!r.body.incomplete);
    const m = await import("../src/index.js?v25212=chains");
    if (!m.CHAINS[chain].noSimV1) assert.equal(r.body.assetChanges[0].change, "-0.000001");
  });

  test(chain + " verdict cancels losing hedged requests", async () => {
    const m = await import("../src/index.js?v25212=chains");
    const primary = m.CHAINS[chain].rpc[0];
    const pending = [];
    globalThis.__TXGUARD_NO_CACHE__ = true;
    const keepAlive = setInterval(() => {}, 1000);
    let r;
    try {
      r = await run((q, u, calls, batch) => {
        if (u !== primary) return undefined;
        const signal = signals.at(-1);
        return new Promise((resolve, reject) => {
          pending.push(signal);
          signal.addEventListener("abort", () => reject(signal.reason), { once: true });
        });
      }, { body: { ...transfer, chain } });
    } finally {
      clearInterval(keepAlive);
      delete globalThis.__TXGUARD_NO_CACHE__;
    }
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.proxy.implementation, implementation);
    assert.equal(pending.length, m.CHAINS[chain].noSimV1 ? 1 : 2);
    assert.ok(pending.every(s => s.aborted));
    assert.equal(r.http.filter(x => x.u === primary).length, m.CHAINS[chain].noSimV1 ? 1 : 2);
  });
}
