import test from "node:test";
import assert from "node:assert/strict";
import { encodeFunctionData, parseAbi } from "viem";
import worker from "../src/index.js";

const ENV = { PAY_TO: "0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25", SIGNER_KEY: "0x" + "11".repeat(32) };
const SENDER = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
const ATTACKER = "0x1111111111111111111111111111111111111111";
const BURN = "0x000000000000000000000000000000000000dead";
const ENTRYPOINT_V06 = "0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789";
const ENTRYPOINT_V07 = "0x0000000071727De22E5E9d8BAf0edAc6f37dA032";
const UNISWAP_ROUTER = "0x2626664c2603336E57B271c5C0b26F421741e481";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

const ABI = parseAbi([
  "function approve(address spender, uint256 amount)",
  "function setApprovalForAll(address operator, bool approved)",
  "function transferFrom(address from, address to, uint256 amount)",
  "function execute(address dest, uint256 value, bytes func)",
  "function executeBatch(address[] dest, uint256[] value, bytes[] func)",
  "function handleOps((address sender,uint256 nonce,bytes initCode,bytes callData,uint256 callGasLimit,uint256 verificationGasLimit,uint256 preVerificationGas,uint256 maxFeePerGas,uint256 maxPriorityFeePerGas,bytes paymasterAndData,bytes signature)[] ops, address beneficiary)",
  "function handleOps((address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData,bytes signature)[] ops, address beneficiary)",
]);

async function call(path, body, mockFetch) {
  const orig = globalThis.fetch;
  globalThis.__TXGUARD_NO_CACHE__ = true;
  if (mockFetch) globalThis.fetch = mockFetch;
  try {
    const req = new Request("https://txguard.aiutino-sfida.workers.dev" + path, {
      method: body ? "POST" : "GET",
      headers: body ? { "content-type": "application/json" } : {},
      body: body ? JSON.stringify(body) : undefined,
    });
    const res = await worker.fetch(req, ENV, { waitUntil() {} });
    return { status: res.status, json: await res.json() };
  } finally {
    globalThis.fetch = orig;
    delete globalThis.__TXGUARD_NO_CACHE__;
  }
}

const okSimFetch = async (url, init) => {
  const body = init?.body ? JSON.parse(init.body) : {};
  if (Array.isArray(body)) {
    return new Response(JSON.stringify(body.map((b) => ({ jsonrpc: "2.0", id: b.id, result: "0x" }))), { status: 200 });
  }
  if (body.method === "eth_simulateV1") {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: [{ number: "0x100", calls: [{ status: "0x1", gasUsed: "0x5208", logs: [], returnData: "0x" }] }] }), { status: 200 });
  }
  if (body.method === "eth_getCode") {
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" }), { status: 200 });
  }
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
};

test("v2.38.0: /v1/info advertises 12 EVM chains + Solana including scroll (534352) and zksync (324)", async () => {
  const r = await call("/v1/info");
  assert.equal(r.status, 200);
  assert.equal(r.json.version, "2.52.11");
  assert.ok(r.json.chains.includes("scroll"), "scroll in chains");
  assert.ok(r.json.chains.includes("zksync"), "zksync in chains");
  assert.equal(r.json.chains.length, 13);
});

test("v2.38.0: Scroll (eip155:534352) and zkSync (324) USDC /v1/token-check return 200 ALLOW without 500 when aggregator 404s", async () => {
  const mock = async (url, init) => {
    const u = String(url);
    if (u.includes("kyberswap.com")) return new Response("", { status: 404 });
    const body = init?.body ? JSON.parse(init.body) : {};
    if (Array.isArray(body)) return new Response(JSON.stringify(body.map((b) => ({ jsonrpc: "2.0", id: b.id, result: "0x" }))), { status: 200 });
    if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080604052" }), { status: 200 });
    if (body.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32601, message: "the method eth_simulateV1 does not exist" } }), { status: 200 });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
  };
  const rScroll = await call("/v1/token-check", { chain: "eip155:534352", token: "0x06eFdBFf2a14a7c8E15944D1F4A48F9F95F663A4" }, mock);
  assert.equal(rScroll.status, 200);
  assert.equal(rScroll.json.chain, "scroll");
  assert.equal(rScroll.json.chainId, 534352);
  assert.equal(rScroll.json.verdict, "ALLOW");
  assert.ok(rScroll.json.reasonCodes.includes("KNOWN_BLUECHIP_VERIFIED"));

  const rZk = await call("/v1/token-check", { chainId: 324, token: "0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4" }, mock);
  assert.equal(rZk.status, 200);
  assert.equal(rZk.json.chain, "zksync");
  assert.equal(rZk.json.chainId, 324);
  assert.equal(rZk.json.verdict, "ALLOW");
  assert.ok(rZk.json.reasonCodes.includes("KNOWN_BLUECHIP_VERIFIED"));
});

test("v2.38.0: Avalanche USDC /v1/token-check succeeds (200 ALLOW) via quote fallback when eth_simulateV1 is unsupported and never calls 1rpc.io", async () => {
  const seenUrls = [];
  const mock = async (url, init) => {
    const u = String(url);
    seenUrls.push(u);
    if (u.includes("kyberswap.com") && u.includes("/routes")) {
      const isBuy = u.includes("tokenIn=0xEeee");
      return new Response(JSON.stringify({
        code: 0,
        data: { routeSummary: { amountOut: isBuy ? "2500000" : "9950000000000000" }, routerAddress: "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5" },
      }), { status: 200 });
    }
    if (u.includes("kyberswap.com") && u.includes("/route/build")) {
      return new Response(JSON.stringify({
        code: 0,
        data: { routerAddress: "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5", data: "0x1234", transactionValue: "10000000000000000" },
      }), { status: 200 });
    }
    const body = init?.body ? JSON.parse(init.body) : {};
    if (Array.isArray(body)) return new Response(JSON.stringify(body.map((b) => ({ jsonrpc: "2.0", id: b.id, result: "0x" }))), { status: 200 });
    if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080604052" }), { status: 200 });
    if (body.method === "eth_simulateV1") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32601, message: "the method eth_simulateV1 does not exist" } }), { status: 200 });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
  };
  const r = await call("/v1/token-check", { chain: "avalanche", token: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E" }, mock);
  assert.equal(r.status, 200);
  assert.equal(r.json.verdict, "ALLOW");
  assert.ok(r.json.reasonCodes.includes("ROUND_TRIP_OK"));
  assert.ok(!seenUrls.some((u) => u.includes("1rpc.io")), "must not call 1rpc.io on avalanche");
});

test("v2.38.0: Linea /v1/token-check degrades cleanly (no 500) when routing service is unavailable", async () => {
  const mock = async (url, init) => {
    const u = String(url);
    if (u.includes("kyberswap.com")) return new Response("rate limited", { status: 503 });
    const body = init?.body ? JSON.parse(init.body) : {};
    if (Array.isArray(body)) return new Response(JSON.stringify(body.map((b) => ({ jsonrpc: "2.0", id: b.id, result: "0x" }))), { status: 200 });
    if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080604052" }), { status: 200 });
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
  };
  const rUsdc = await call("/v1/token-check", { chain: "linea", token: "0x176211869cA2b568f2A7D4EE941E073a821EE1ff" }, mock);
  assert.equal(rUsdc.status, 200);
  assert.equal(rUsdc.json.verdict, "ALLOW");

  const rUnk = await call("/v1/token-check", { chain: "linea", token: "0x2222222222222222222222222222222222222222" }, mock);
  assert.equal(rUnk.status, 200);
  assert.equal(rUnk.json.verdict, "WARN");
  assert.ok(rUnk.json.reasonCodes.includes("ROUTING_UNAVAILABLE"));
});

test("v2.38.0: ERC-4337 EntryPoint v0.6 handleOps empty ops + third-party beneficiary -> WARN, burn beneficiary -> BLOCK", async () => {
  const dataThirdParty = encodeFunctionData({ abi: [ABI[5]], functionName: "handleOps", args: [[], ATTACKER] });
  const r1 = await call("/v1/verdict", { chain: "base", from: SENDER, to: ENTRYPOINT_V06, data: dataThirdParty, value: "0" }, okSimFetch);
  assert.equal(r1.status, 200);
  assert.equal(r1.json.verdict, "WARN");
  assert.ok(r1.json.reasonCodes.includes("ERC4337_HANDLEOPS_THIRD_PARTY_BENEFICIARY"));
  assert.ok(r1.json.reasonCodes.includes("ERC4337_HANDLEOPS_EMPTY_OPS"));

  const dataBurn = encodeFunctionData({ abi: [ABI[5]], functionName: "handleOps", args: [[], BURN] });
  const r2 = await call("/v1/verdict", { chain: "base", from: SENDER, to: ENTRYPOINT_V06, data: dataBurn, value: "0" }, okSimFetch);
  assert.equal(r2.status, 200);
  assert.equal(r2.json.verdict, "BLOCK");
  assert.ok(r2.json.reasonCodes.includes("ERC4337_HANDLEOPS_BURN_BENEFICIARY"));
});

test("v2.38.0: ERC-4337 EntryPoint v0.6 & v0.7 handleOps deep inner callData catches hidden approve(EOA, MAX), setApprovalForAll(EOA), and transferFrom", async () => {
  const maxApprove = encodeFunctionData({ abi: [ABI[0]], functionName: "approve", args: [ATTACKER, (1n << 256n) - 1n] });
  const execApprove = encodeFunctionData({ abi: [ABI[3]], functionName: "execute", args: [BASE_USDC, 0n, maxApprove] });
  const v06Op = {
    sender: SENDER, nonce: 0n, initCode: "0x", callData: execApprove,
    callGasLimit: 100000n, verificationGasLimit: 100000n, preVerificationGas: 21000n,
    maxFeePerGas: 1000000000n, maxPriorityFeePerGas: 100000000n, paymasterAndData: "0x", signature: "0x",
  };
  const dataApprove = encodeFunctionData({ abi: [ABI[5]], functionName: "handleOps", args: [[v06Op], SENDER] });
  const rApprove = await call("/v1/verdict", { chain: "base", from: SENDER, to: ENTRYPOINT_V06, data: dataApprove, value: "0" }, okSimFetch);
  assert.equal(rApprove.status, 200);
  assert.equal(rApprove.json.verdict, "BLOCK");
  assert.ok(rApprove.json.reasonCodes.includes("NESTED_UNLIMITED_APPROVAL"));

  const nftDrain = encodeFunctionData({ abi: [ABI[1]], functionName: "setApprovalForAll", args: [ATTACKER, true] });
  const batchNft = encodeFunctionData({ abi: [ABI[4]], functionName: "executeBatch", args: [[BASE_USDC], [0n], [nftDrain]] });
  const v07OpNft = {
    sender: SENDER, nonce: 1n, initCode: "0x", callData: batchNft,
    accountGasLimits: "0x" + "00".repeat(32), preVerificationGas: 21000n,
    gasFees: "0x" + "00".repeat(32), paymasterAndData: "0x", signature: "0x",
  };
  const dataNft = encodeFunctionData({ abi: [ABI[6]], functionName: "handleOps", args: [[v07OpNft], SENDER] });
  const rNft = await call("/v1/verdict", { chain: "base", from: SENDER, to: ENTRYPOINT_V07, data: dataNft, value: "0" }, okSimFetch);
  assert.equal(rNft.status, 200);
  assert.equal(rNft.json.verdict, "BLOCK");
  assert.ok(rNft.json.reasonCodes.includes("NESTED_NFT_SET_APPROVAL_FOR_ALL"));

  const tfDrain = encodeFunctionData({ abi: [ABI[2]], functionName: "transferFrom", args: [SENDER, ATTACKER, 1000000n] });
  const execTf = encodeFunctionData({ abi: [ABI[3]], functionName: "execute", args: [BASE_USDC, 0n, tfDrain] });
  const v07OpTf = { ...v07OpNft, callData: execTf };
  const dataTf = encodeFunctionData({ abi: [ABI[6]], functionName: "handleOps", args: [[v07OpTf], SENDER] });
  const rTf = await call("/v1/verdict", { chain: "base", from: SENDER, to: ENTRYPOINT_V07, data: dataTf, value: "0" }, okSimFetch);
  assert.equal(rTf.status, 200);
  assert.equal(rTf.json.verdict, "BLOCK");
  assert.ok(rTf.json.reasonCodes.includes("NESTED_TRANSFER_FROM_THIRD_PARTY"));
});

test("v2.38.0: Benign ERC-4337 EntryPoint v0.7 handleOps (self beneficiary + bounded approve to Uniswap Router) returns ALLOW", async () => {
  const safeApprove = encodeFunctionData({ abi: [ABI[0]], functionName: "approve", args: [UNISWAP_ROUTER, 100000000n] });
  const execSafe = encodeFunctionData({ abi: [ABI[3]], functionName: "execute", args: [BASE_USDC, 0n, safeApprove] });
  const v07Safe = {
    sender: SENDER, nonce: 2n, initCode: "0x", callData: execSafe,
    accountGasLimits: "0x" + "00".repeat(32), preVerificationGas: 21000n,
    gasFees: "0x" + "00".repeat(32), paymasterAndData: "0x", signature: "0x",
  };
  const dataSafe = encodeFunctionData({ abi: [ABI[6]], functionName: "handleOps", args: [[v07Safe], SENDER] });
  const rSafe = await call("/v1/verdict", { chain: "base", from: SENDER, to: ENTRYPOINT_V07, data: dataSafe, value: "0" }, okSimFetch);
  assert.equal(rSafe.status, 200);
  assert.equal(rSafe.json.verdict, "ALLOW");
});
