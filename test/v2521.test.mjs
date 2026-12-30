import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeAbiParameters, decodeFunctionData, parseAbi } from "viem";
import { RES, CHAINS, ServiceUnavailable } from "../src/index.js";

const R = Object.values(RES).find(r => r.path === "/v1/wallet-audit");
const wallet = "0x1111111111111111111111111111111111111111";
const zero = "0x" + "0".repeat(64);
const mc = parseAbi(["function aggregate3((address target, bool allowFailure, bytes callData)[] calls) returns ((bool success, bytes returnData)[] returnData)"]);
const rpcHosts = new Set([...Object.values(CHAINS).flatMap(c => c.rpc || []), "https://base.gateway.tenderly.co"]);
const MC = "0xca11bde05977b3631167028862be2a173976ca11";

function value(method, params) {
  if (method === "eth_getCode") return "0x";
  if (method === "eth_getBalance") return "0x1";
  if (method === "eth_getTransactionCount") return "0x3";
  if (method === "eth_call") {
    if (params[0].to.toLowerCase() === MC) {
      const { args } = decodeFunctionData({ abi: mc, data: params[0].data });
      const out = args[0].map(c => ({ success: true, returnData: c.target.toLowerCase() === MC ? "0x" + "0".repeat(63) + "1" : zero }));
      return encodeAbiParameters(mc[0].outputs, [out]);
    }
    return zero;
  }
  throw new Error("unexpected " + method);
}

async function withMock(mode, fn) {
  const original = globalThis.fetch, log = console.log;
  const calls = [];
  console.log = () => {};
  globalThis.fetch = async (input, init) => {
    const u = typeof input === "string" ? input : input.url || String(input);
    if (rpcHosts.has(u)) {
      const b = JSON.parse(init.body);
      calls.push({ u, b });
      if (mode === "down") return new Response("unavailable", { status: 503 });
      if (Array.isArray(b)) {
        if (mode === "nobatch") return new Response("batch rejected", { status: 400 });
        if (mode === "ratelimit" && u !== "https://base.meowrpc.com") return new Response("rate limited", { status: 429 });
        return Response.json(b.map(q => ({ jsonrpc: "2.0", id: q.id, result: value(q.method, q.params) })));
      }
      return Response.json({ jsonrpc: "2.0", id: b.id, result: value(b.method, b.params) });
    }
    return new Response("{}", { status: 404 });
  };
  try { return await fn(calls); }
  finally { globalThis.fetch = original; console.log = log; }
}

test("wallet audit uses one batch per chain", async () => {
  await withMock("ok", async calls => {
    const r = await R.run({ address: wallet, chain: "base", chains: ["base", "ethereum"] });
    assert.equal(r.chainsAudited.length, 2);
    assert.equal(calls.length, 2);
    assert.equal(r.verdict, "ALLOW");
  });
});

test("wallet audit falls back to Multicall3 when JSON-RPC batches fail", async () => {
  await withMock("nobatch", async calls => {
    const r = await R.run({ address: wallet, chain: "base" });
    assert.equal(r.chains[0].txCount, 3);
    assert.equal(r.chains[0].nativeBalance.wei, "1");
    assert.ok(calls.length <= 8);
    assert.ok(calls.some(c => c.b.method === "eth_getTransactionCount"));
  });
});

test("unavailable wallet audit data fails closed within a bounded request budget", async () => {
  await withMock("down", async calls => {
    await assert.rejects(
      R.run({ address: wallet, chain: "base", chains: ["base", "ethereum", "arbitrum", "optimism"] }),
      e => e instanceof ServiceUnavailable,
    );
    assert.ok(calls.length <= 30, "requests: " + calls.length);
  });
});

test("Base wallet audit skips rate-limited Cloudflare-facing providers", async () => {
  await withMock("ratelimit", async calls => {
    const r = await R.run({ address: wallet, chain: "base" });
    assert.equal(r.chains[0].txCount, 3);
    assert.equal(calls.at(-1).u, "https://base.meowrpc.com");
    assert.ok(calls.length <= 3);
  });
});
