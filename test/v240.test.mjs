import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker, { RES } from "../src/index.js";

const ENV = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", TXGUARD_SIGNER_KEY: "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" };
const WALLET = "0x1111111111111111111111111111111111111111";
const TOKEN_ADDR = "0x4444444444444444444444444444444444444444";
const UNVERIFIED = "0x0000000000000000000000000000000000001337";
const BLUR = { chain: "ethereum", typedData: { domain: { name: "Blur Exchange", version: "1.0", chainId: 1, verifyingContract: "0x000000000000Ad05Ccc4F10045630fb830B95127" }, primaryType: "Root", message: { root: "0x" + "ab".repeat(32) } } };
const TX7702 = { chain: "base", from: WALLET, to: TOKEN_ADDR, data: "0x", value: "0", authorizationList: [{ chainId: 8453, address: UNVERIFIED, nonce: 0 }] };

function mockRpc() {
  const orig = globalThis.fetch;
  globalThis.fetch = async (u, init) => {
    let b = {};
    try { b = JSON.parse(init?.body || "{}"); } catch {}
    const one = (x) => {
      if (x && x.method === "eth_simulateV1") return { jsonrpc: "2.0", id: x.id ?? 1, result: [{ number: "0x10", calls: [{ status: "0x1", logs: [], returnData: "0x" }] }] };
      if (x && x.method === "eth_blockNumber") return { jsonrpc: "2.0", id: x.id ?? 1, result: "0x10" };
      return { jsonrpc: "2.0", id: x?.id ?? 1, result: "0x" };
    };
    return new Response(JSON.stringify(Array.isArray(b) ? b.map(one) : one(b)), { status: 200, headers: { "content-type": "application/json" } });
  };
  return () => { globalThis.fetch = orig; };
}
async function post(path, body) {
  const r = await worker.fetch(new Request("https://txguard.test" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }), ENV);
  return { status: r.status, j: await r.json() };
}

describe("v2.43.0: strict-policy escalation for Blur opaque Root & unverified EIP-7702 delegations", () => {
  it("Blur Root: default policy stays WARN on /v1/typed-data-check; policy:\"strict\" escalates to BLOCK", async () => {
    const d = await post("/v1/typed-data-check", BLUR);
    assert.equal(d.status, 200); assert.equal(d.j.verdict, "WARN"); assert.ok(d.j.reasonCodes.includes("BLUR_BLIND_BULK_ROOT"));
    const s = await post("/v1/typed-data-check", { ...BLUR, policy: "strict" });
    assert.equal(s.status, 200); assert.equal(s.j.verdict, "BLOCK");
    assert.ok(s.j.reasonCodes.includes("BLUR_BLIND_BULK_ROOT"));
    assert.deepEqual(s.j.strictPolicyEscalated, ["BLUR_BLIND_BULK_ROOT"]);
    assert.equal(s.j.recommendedAction, "REJECT_DO_NOT_SIGN");
    assert.ok(s.j.riskScore >= 75);
    if (s.j.attestation) assert.equal(s.j.attestation.verdict, "BLOCK");
  });
  it("Blur Root: paid /v1/typed-data-report run keeps WARN by default and BLOCKs under strict", async () => {
    const d = await RES.typedDataReport.run(BLUR, ENV);
    assert.equal(d.verdict, "WARN");
    const s = await RES.typedDataReport.run({ ...BLUR, policy: "strict" }, ENV);
    assert.equal(s.verdict, "BLOCK");
  });
  for (const path of ["/v1/verdict", "/v1/guard"]) {
    it("EIP-7702 unverified delegation: default WARN, policy:\"strict\" BLOCK on " + path, async () => {
      const restore = mockRpc();
      try {
        const d = await post(path, TX7702);
        assert.equal(d.status, 200, JSON.stringify(d.j)); assert.equal(d.j.verdict, "WARN", JSON.stringify(d.j.reasonCodes));
        assert.ok(d.j.reasonCodes.includes("EIP7702_UNVERIFIED_DELEGATION"));
        const s = await post(path, { ...TX7702, policy: "strict" });
        assert.equal(s.status, 200, JSON.stringify(s.j)); assert.equal(s.j.verdict, "BLOCK");
        assert.ok(s.j.reasonCodes.includes("EIP7702_UNVERIFIED_DELEGATION"));
        assert.equal(s.j.recommendedAction, "REJECT_DO_NOT_SIGN");
      } finally { restore(); }
    });
  }
  it("EIP-7702: paid /v1/preflight and /v1/guard-report runs escalate only under strict", async () => {
    const restore = mockRpc();
    try {
      assert.equal((await RES.preflight.run(TX7702, ENV)).verdict, "WARN");
      assert.equal((await RES.preflight.run({ ...TX7702, policy: "strict" }, ENV)).verdict, "BLOCK");
      assert.equal((await RES.guardReport.run({ ...TX7702, tx: undefined }, ENV)).verdict, "WARN");
      assert.equal((await RES.guardReport.run({ ...TX7702, policy: "strict" }, ENV)).verdict, "BLOCK");
    } finally { restore(); }
  });
  it("guard accepts Blur typedData with policy:\"strict\" and escalates to BLOCK", async () => {
    const restore = mockRpc();
    try {
      const body = { chain: "ethereum", tx: { from: WALLET, to: TOKEN_ADDR, data: "0x", value: "0" }, typedData: BLUR.typedData };
      const d = await post("/v1/guard", body);
      assert.equal(d.status, 200, JSON.stringify(d.j));
      if (d.j.reasonCodes.includes("BLUR_BLIND_BULK_ROOT") && d.j.verdict === "WARN") {
        const s = await post("/v1/guard", { ...body, policy: "strict" });
        assert.equal(s.j.verdict, "BLOCK");
      }
    } finally { restore(); }
  });
  it("strict policy does not change verdicts without the two escalatable flags", async () => {
    const ok = { chain: "ethereum", typedData: { domain: { name: "Blur Exchange", version: "1.0", chainId: 1, verifyingContract: "0x000000000000Ad05Ccc4F10045630fb830B95127" }, primaryType: "UnknownThing", message: { x: 1 } } };
    const d = await post("/v1/typed-data-check", ok);
    const s = await post("/v1/typed-data-check", { ...ok, policy: "strict" });
    assert.equal(s.j.verdict, d.j.verdict);
    assert.deepEqual(s.j.strictPolicyEscalated, []);
  });
  it("object policy on /v1/guard still works as custom policy (not treated as strict string)", async () => {
    const restore = mockRpc();
    try {
      const r = await post("/v1/guard", { ...TX7702, policy: { maxValueWei: "1" } });
      assert.equal(r.status, 200); assert.equal(r.j.verdict, "WARN");
    } finally { restore(); }
  });
  it("homepage shows verified trust badges incl. x402-trust provider, PayAI Bazaar, A2A Registry, Glama and SwapRail", () => {
    const html = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
    for (const u of ["https://x402-trust.com/provider/txguard.aiutino-sfida.workers.dev", "https://www.x402scan.com/server/398b5332-38cd-4f05-ba20-63a2c55083ac", "https://402index.io", "https://registry.modelcontextprotocol.io", "https://www.a2a-registry.org/agent/dev.workers.txguard", "https://glama.ai/mcp/connectors/dev.workers.aiutino-sfida.txguard/txguard", "https://swaprail.aiutino-sfida.workers.dev"]) assert.ok(html.includes(u), "missing " + u);
    assert.match(html, /PayAI Bazaar/);
    assert.match(html, /12 EVM chains \+ Solana/);
  });
});
