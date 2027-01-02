import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { preflight, CHAINS } from "../src/index.js";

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

async function run({ mode, to = spender, bounded = false, nft = false }) {
  let lookups = 0, simulated = false;
  const amount = bounded ? 10n : MAX;
  globalThis.fetch = async (_u, init) => {
    const b = JSON.parse(init?.body || "{}");
    if (Array.isArray(b)) return new Response(JSON.stringify(b.map((q) => ({ jsonrpc: "2.0", id: q.id, result: "0x" }))));
    if (b.method === "eth_simulateV1") {
      simulated = true;
      const log = nft
        ? { address: token, topics: [ALL, pad(wallet), pad(to)], data: pad("1") }
        : { address: token, topics: [APPROVAL, pad(wallet), pad(to)], data: pad(amount.toString(16)) };
      return json([{ number: "0x102", calls: [{ status: "0x1", gasUsed: "0x1", logs: [log] }] }]);
    }
    if (b.method === "eth_getCode") {
      const addr = String(b.params[0]).toLowerCase();
      if (addr === token) return json("0x6080");
      if (addr === to) {
        lookups++;
        if (mode === "fail") return new Response("unavailable", { status: 503 });
        if (mode === "null") return json(null);
        if (mode === "recover" && lookups <= CHAINS.ethereum.rpc.length) return new Response("unavailable", { status: 503 });
        if (mode === "contract") return json("0x6080");
        return json("0x");
      }
    }
    if (b.method === "eth_getStorageAt") return json(pad("0"));
    return json("0x");
  };
  const data = nft
    ? "0xa22cb465" + pad(to).slice(2) + pad("1").slice(2)
    : "0x095ea7b3" + pad(to).slice(2) + pad(amount.toString(16)).slice(2);
  const r = await preflight({ chain: "ethereum", from: wallet, to: token, data, value: "0" }, true);
  assert.ok(simulated);
  return r;
}

test("unlimited approval blocks when spender code cannot be read", async () => {
  for (const mode of ["fail", "null"]) {
    const r = await run({ mode });
    assert.equal(r.verdict, "BLOCK");
    assert.ok(r.reasonCodes.includes("APPROVAL_SPENDER_UNVERIFIED"));
    assert.ok(!r.reasonCodes.includes("UNLIMITED_APPROVAL_TO_EOA"));
  }
  const nft = await run({ mode: "fail", nft: true });
  assert.equal(nft.verdict, "BLOCK");
  assert.ok(nft.reasonCodes.includes("APPROVAL_SPENDER_UNVERIFIED"));
});

test("spender lookup retry recovers a transient RPC failure", async () => {
  const r = await run({ mode: "recover" });
  assert.equal(r.verdict, "BLOCK");
  assert.ok(r.reasonCodes.includes("UNLIMITED_APPROVAL_TO_EOA"));
});

test("verified contract approvals remain unchanged", async () => {
  const contract = await run({ mode: "contract" });
  assert.equal(contract.verdict, "WARN");
  assert.ok(contract.reasonCodes.includes("UNLIMITED_APPROVAL"));
  const bounded = await run({ mode: "contract", bounded: true });
  assert.equal(bounded.verdict, "ALLOW");
  assert.equal(bounded.approvals[0].spenderIsContract, true);
  assert.ok(!bounded.incomplete);
  assert.ok(!bounded.reasonCodes.includes("APPROVAL_SPENDER_UNVERIFIED"));
});
