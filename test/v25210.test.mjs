import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker, { preflight, CHAINS } from "../src/index.js";

const real = globalThis.fetch;
afterEach(() => { globalThis.fetch = real; });
const wallet = "0x1111111111111111111111111111111111111111";
const token = "0x4444444444444444444444444444444444444444";
const spender = "0x2222222222222222222222222222222222222222";
const pad = (x) => "0x" + String(x).replace(/^0x/, "").padStart(64, "0");
const MAX = (2n ** 256n - 1n);
const APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
const ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
const json = (result) => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200, headers: { "content-type": "application/json" } });

async function run(o = {}) {
  const { mode = "contract", amount = 10n, kind = "erc20", full = true, path, block = false, to = spender } = o;
  const nft = kind === "nft-all";
  let log;
  if (kind === "nft-single") log = { address: token, topics: [APPROVAL, pad(wallet), pad(to), pad("1")], data: "0x" };
  else log = { address: token, topics: [nft ? ALL : APPROVAL, pad(wallet), pad(to)], data: pad(amount.toString(16)) };
  globalThis.fetch = async (_u, init) => {
    const b = JSON.parse(init?.body || "{}");
    const value = (q) => {
      if (q.method === "eth_simulateV1") {
        const logs = [log];
        if (block) logs.push({ address: token, topics: ["0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef", pad(wallet), pad("0x0"),], data: pad("1") });
        return [{ number: "0x102", calls: [{ status: "0x1", gasUsed: "0x1", logs }] }];
      }
      if (q.method === "eth_getCode") {
        const addr = String(q.params[0]).toLowerCase();
        if (addr === token) return "0x6080";
        if (addr === to) {
          if (mode === "fail") return undefined;
          if (mode === "null") return null;
          if (mode === "invalid") return "0xzz";
          if (mode === "odd") return "0x6";
          if (mode === "contract") return "0x6080";
          return "0x";
        }
      }
      if (q.method === "eth_getStorageAt") return pad("0");
      return "0x";
    };
    const qs = Array.isArray(b) ? b : [b];
    if (mode === "fail" && qs.some(q => q.method === "eth_getCode" && String(q.params[0]).toLowerCase() === to))
      return new Response("unavailable", { status: 503 });
    const reply = qs.map(q => ({ jsonrpc: "2.0", id: q.id, result: value(q) }));
    if (!Array.isArray(b)) return new Response(JSON.stringify(reply[0]), { headers: { "content-type": "application/json" } });
    return Response.json(reply);
  };
  const data = nft ? "0xa22cb465" + pad(to).slice(2) + pad(amount ? "1" : "0").slice(2)
    : "0x095ea7b3" + pad(to).slice(2) + pad(amount.toString(16)).slice(2);
  let body = { chain: "ethereum", from: wallet, to: token, data, value: "0" };
  if (kind === "typed") body = {
    chain: "ethereum", signer: wallet,
    typedData: {
      primaryType: "Permit",
      domain: { name: "Token", chainId: 1, verifyingContract: token },
      message: { owner: wallet, spender: to, value: amount.toString(), deadline: Math.floor(Date.now() / 1000) + (block ? -100 : 3600) },
    },
  };
  if (!path && full) return preflight(body, true);
  const url = path || (kind === "typed" ? "/v1/typed-data-check" : "/v1/verdict");
  if (url === "/v1/guard") body = { chain: "ethereum", tx: { from: wallet, to: token, data, value: "0" } };
  const res = await worker.fetch(new Request("https://txguard.app" + url, {
    method: "POST", headers: { "content-type": "application/json", "x-own-test": "1" }, body: JSON.stringify(body),
  }), {}, { waitUntil() {} });
  const result = await res.json();
  assert.equal(res.status, 200, JSON.stringify(result));
  return result;
}

function incomplete(r) {
  assert.equal(r.incomplete, true, JSON.stringify(r));
  assert.ok(r.missingData?.includes("approval_spender"), JSON.stringify(r));
  assert.ok(r.reasonCodes.includes("APPROVAL_SPENDER_UNVERIFIED"), JSON.stringify(r));
  assert.notEqual(r.verdict, "ALLOW", JSON.stringify(r));
  assert.notEqual(r.recommendedAction, "PROCEED", JSON.stringify(r));
}

test("bounded and single-NFT approvals warn when spender code is missing or invalid", async () => {
  for (const mode of ["fail", "null", "invalid", "odd"]) {
    for (const kind of ["erc20", "nft-single"]) {
      const r = await run({ mode, kind });
      incomplete(r);
      assert.equal(r.verdict, "WARN", JSON.stringify(r));
      assert.equal(r.approvals[0].spenderIsContract, null);
    }
  }
  for (const path of ["/v1/verdict", "/v1/guard"]) {
    const r = await run({ mode: "null", path });
    incomplete(r);
    assert.equal(r.verdict, "WARN", JSON.stringify(r));
  }
});

test("typed-data permits warn when spender code cannot be read", async () => {
  for (const mode of ["fail", "null", "invalid"]) {
    for (const amount of [10n, MAX]) {
      const r = await run({ mode, kind: "typed", full: false, amount });
      incomplete(r);
      assert.equal(r.verdict, "WARN", JSON.stringify(r));
      assert.equal(r.summary.spenderIsContract, null);
    }
  }
  const blocked = await run({ mode: "null", kind: "typed", full: false, block: true });
  incomplete(blocked);
  assert.equal(blocked.verdict, "BLOCK");
  const good = await run({ kind: "typed", full: false });
  assert.equal(good.verdict, "ALLOW", JSON.stringify(good));
  assert.ok(!good.incomplete);
});

test("verified bounded approvals and revocations remain available", async () => {
  const contract = await run();
  assert.equal(contract.verdict, "ALLOW", JSON.stringify(contract));
  assert.ok(!contract.incomplete);
  const eoa = await run({ mode: "eoa" });
  assert.equal(eoa.verdict, "WARN", JSON.stringify(eoa));
  assert.ok(!eoa.incomplete);
  for (const kind of ["erc20", "nft-all", "typed"]) {
    const r = await run({ mode: "null", amount: 0n, kind, full: kind !== "typed" });
    assert.ok(!r.incomplete, JSON.stringify(r));
    assert.equal(r.verdict, "ALLOW", JSON.stringify(r));
  }
  const known = await run({ mode: "null", to: "0x000000000022d473030f116ddee9f6b43ac78ba3" });
  assert.ok(!known.reasonCodes.includes("APPROVAL_SPENDER_UNVERIFIED"), JSON.stringify(known));
});

test("missing bounded spender data preserves an existing BLOCK", async () => {
  const r = await run({ mode: "null", block: true });
  incomplete(r);
  assert.equal(r.verdict, "BLOCK", JSON.stringify(r));
  const unlimited = await run({ mode: "invalid", amount: MAX });
  incomplete(unlimited);
  assert.equal(unlimited.verdict, "BLOCK", JSON.stringify(unlimited));
});
