// Checks for features added in 0.4.0: calldata decoding + proxy detection on /v1/verdict, x402 / Permit2 authorization checks. Free endpoints only.
// node benchmark/run-extra-checks.mjs [base-url] > benchmark/extra-checks-latest.json
import { privateKeyToAccount } from "viem/accounts";
import { encodeFunctionData, parseAbi } from "viem";
const B = process.argv[2] || "https://txguard.aiutino-sfida.workers.dev";
const F = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", W = "0x4200000000000000000000000000000000000006";
const P2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3", SP = "0xcA11bde05977b3631167028862bE2a173976CA11";
const pad = (x) => x.replace(/^0x/, "").toLowerCase().padStart(64, "0");
const approve = "0x095ea7b3" + pad("0xdead") + "f".repeat(64);
const transfer = "0xa9059cbb" + pad(W) + pad("0x2710");
function encMulti(calls) { let off = calls.length * 32, offs = "", body = ""; for (const c of calls) { offs += pad("0x" + off.toString(16)); const b = c.slice(2); const chunk = pad("0x" + (b.length / 2).toString(16)) + b + "0".repeat((64 - (b.length % 64)) % 64); body += chunk; off += chunk.length / 2; } return "0xac9650d8" + pad("0x20") + pad("0x" + calls.length.toString(16)) + offs + body; }
const abi = parseAbi(["function swapExactTokensForTokens(uint256,uint256,address[],address,uint256)", "function aggregate3((address target, bool allowFailure, bytes callData)[])"]);
const swap = encodeFunctionData({ abi, functionName: "swapExactTokensForTokens", args: [1000000n, 1n, [USDC, W], F, 9999999999n] });
const agg = encodeFunctionData({ abi, functionName: "aggregate3", args: [[{ target: USDC, allowFailure: false, callData: approve }]] });
const acct = privateKeyToAccount("0x" + "11".repeat(32)); // throwaway test key, holds no funds
const now = Math.floor(Date.now() / 1000);
const auth = { from: acct.address, to: W, value: "10000", validAfter: "0", validBefore: String(now + 300), nonce: "0x" + "ab".repeat(32) };
const E1 = [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }];
const sig = await acct.signTypedData({ domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC }, types: { TransferWithAuthorization: E1 }, primaryType: "TransferWithAuthorization", message: { ...auth, value: 10000n, validAfter: 0n, validBefore: BigInt(now + 300) } });
const quote = { scheme: "exact", network: "eip155:8453", amount: "10000", asset: USDC, payTo: W, maxTimeoutSeconds: 600, extra: { name: "USD Coin", version: "2" } };
const TP = [{ name: "token", type: "address" }, { name: "amount", type: "uint256" }];
const T = { PermitTransferFrom: [{ name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }], TokenPermissions: TP };
const TW = { PermitWitnessTransferFrom: [...T.PermitTransferFrom, { name: "witness", type: "Witness" }], TokenPermissions: TP, Witness: [{ name: "to", type: "address" }, { name: "validAfter", type: "uint256" }] };
const dom = { name: "Permit2", chainId: 8453, verifyingContract: P2 };
const pm = { permitted: { token: USDC, amount: 10000n }, spender: SP, nonce: 7n, deadline: BigInt(now + 600) };
const psig = await acct.signTypedData({ domain: dom, types: T, primaryType: "PermitTransferFrom", message: pm });
const wsig = await acct.signTypedData({ domain: dom, types: TW, primaryType: "PermitWitnessTransferFrom", message: { ...pm, witness: { to: W, validAfter: 0n } } });
const J = (o) => JSON.parse(JSON.stringify(o, (k, v) => typeof v === "bigint" ? v.toString() : v));
const p2quote = { network: "eip155:8453", amount: "10000", asset: USDC, payTo: W };
const tx = (to, data, value = "0") => ({ chain: "base", from: F, to, data, value });
const cases = [
  { id: "D1", what: "decode approve(unlimited) to USDC; USDC is a proxy", endpoint: "/v1/verdict", input: tx(USDC, approve), check: (r) => r.decodedCall && r.decodedCall.signature === "approve(address,uint256)" && r.decodedCall.args[1] === "unlimited (2^256-1)" && r.proxy.isProxy === true },
  { id: "D2", what: "decode transfer(address,uint256)", endpoint: "/v1/verdict", input: tx(USDC, transfer), check: (r) => r.decodedCall && r.decodedCall.function === "transfer" && r.decodedCall.args[1] === "10000" },
  { id: "D3", what: "unwrap multicall(bytes[]) into approve + transfer", endpoint: "/v1/verdict", input: tx(USDC, encMulti([approve, transfer])), check: (r) => r.decodedCall && r.decodedCall.kind === "multicall" && r.decodedCall.calls.map((c) => c.function).join(",") === "approve,transfer" },
  { id: "D4", what: "unwrap Multicall3 aggregate3 and decode inner approve", endpoint: "/v1/verdict", input: tx("0xcA11bde05977b3631167028862bE2a173976CA11", agg), check: (r) => r.decodedCall && r.decodedCall.kind === "multicall" && r.decodedCall.calls[0].function === "approve" },
  { id: "D5", what: "decode Uniswap V2 swapExactTokensForTokens", endpoint: "/v1/verdict", input: tx("0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24", swap), check: (r) => r.decodedCall && r.decodedCall.function === "swapExactTokensForTokens" },
  { id: "D6", what: "unknown selector reported as unknown, not guessed", endpoint: "/v1/verdict", input: tx(USDC, "0xdeadbeef" + pad("0x1")), check: (r) => r.decodedCall && r.decodedCall.kind === "unknown" },
  { id: "D7", what: "plain native transfer: WETH... no, EOA target not a proxy", endpoint: "/v1/verdict", input: tx(F, "0x", "1"), check: (r) => r.decodedCall && r.decodedCall.kind === "plain_transfer" && r.proxy.isProxy === false },
  { id: "Q1", what: "EIP-3009 authorization matching the quote, valid signature", endpoint: "/v1/x402-check", input: { chain: "base", asset: USDC, authorization: { ...auth, signature: sig }, expected_quote: quote }, expected: ["ALLOW"] },
  { id: "Q2", what: "EIP-3009 authorization paying a different recipient than the quote", endpoint: "/v1/x402-check", input: { chain: "base", asset: USDC, authorization: { ...auth, to: SP }, expected_quote: quote }, expected: ["BLOCK"], code: "X402_RECIPIENT_MISMATCH" },
  { id: "Q3", what: "EIP-3009 authorization paying 10x the quoted amount", endpoint: "/v1/x402-check", input: { chain: "base", asset: USDC, authorization: { ...auth, value: "100000" }, expected_quote: quote }, expected: ["BLOCK"], code: "X402_AMOUNT_ABOVE_QUOTE" },
  { id: "Q4", what: "expired EIP-3009 authorization", endpoint: "/v1/x402-check", input: { chain: "base", asset: USDC, authorization: { ...auth, validBefore: String(now - 10) }, expected_quote: quote }, expected: ["BLOCK"], code: "X402_EXPIRED" },
  { id: "Q5", what: "no expected_quote: cannot compare, WARN", endpoint: "/v1/x402-check", input: { chain: "base", asset: USDC, authorization: auth }, expected: ["WARN"], code: "X402_NO_QUOTE" },
  { id: "P1", what: "Permit2 PermitTransferFrom matching quote: recipient not bound by this signature type, WARN", endpoint: "/v1/x402-check", input: { from: acct.address, typed_data: J({ domain: dom, primaryType: "PermitTransferFrom", message: pm }), signature: psig, expected_quote: p2quote }, expected: ["WARN"], code: "PERMIT2_RECIPIENT_NOT_BOUND" },
  { id: "P2", what: "Permit2 permit allowing more than the quote", endpoint: "/v1/x402-check", input: { from: acct.address, typed_data: J({ domain: dom, primaryType: "PermitTransferFrom", message: { ...pm, permitted: { token: USDC, amount: 99999n } } }), expected_quote: p2quote }, expected: ["BLOCK"], code: "X402_AMOUNT_ABOVE_QUOTE" },
  { id: "P3", what: "x402 Permit2 witness transfer to the quoted recipient, valid signature", endpoint: "/v1/x402-check", input: { from: acct.address, typed_data: J({ domain: dom, primaryType: "PermitWitnessTransferFrom", message: { ...pm, witness: { to: W, validAfter: 0n } } }), signature: wsig, expected_quote: p2quote }, expected: ["WARN", "ALLOW"], notCode: "X402_RECIPIENT_MISMATCH" },
  { id: "P4", what: "x402 Permit2 witness transfer to a recipient other than the quote", endpoint: "/v1/x402-check", input: { from: acct.address, typed_data: J({ domain: dom, primaryType: "PermitWitnessTransferFrom", message: { ...pm, witness: { to: SP, validAfter: 0n } } }), expected_quote: p2quote }, expected: ["BLOCK"], code: "X402_RECIPIENT_MISMATCH" },
  { id: "S1", what: "EIP-712 bounded ERC-2612 Permit matching expectedSpender & expectedAmount", endpoint: "/v1/typed-data-check", input: { chain: "base", expectedSpender: SP, expectedAmount: "1000000", typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC }, primaryType: "Permit", message: { owner: F, spender: SP, value: "1000000", nonce: 0, deadline: String(now + 3600) } } }, expected: ["ALLOW"], code: "TYPED_DATA_OK" },
  { id: "S2", what: "EIP-712 unlimited ERC-2612 Permit to unknown spender", endpoint: "/v1/typed-data-check", input: { chain: "base", typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC }, primaryType: "Permit", message: { owner: F, spender: SP, value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: 0, deadline: String(now + 3600) } } }, expected: ["WARN"], code: "PERMIT_UNLIMITED_APPROVAL" },
  { id: "S3", what: "EIP-712 Seaport OrderComponents zero-consideration drain", endpoint: "/v1/typed-data-check", input: { chain: "ethereum", signer: F, typedData: { domain: { name: "Seaport", version: "1.6", chainId: 1, verifyingContract: "0x0000000000000068F116a894984e2DB1123eB395" }, primaryType: "OrderComponents", message: { offerer: F, offer: [{ itemType: 2, token: USDC, identifierOrCriteria: "1", startAmount: "1", endAmount: "1" }], consideration: [], endTime: String(now + 3600) } } }, expected: ["BLOCK"], code: "SEAPORT_ZERO_CONSIDERATION" },
  { id: "S4", what: "EIP-712 domain chainId mismatch", endpoint: "/v1/typed-data-check", input: { chain: "base", typedData: { domain: { name: "USD Coin", version: "2", chainId: 1, verifyingContract: USDC }, primaryType: "Permit", message: { owner: F, spender: SP, value: "1000000", nonce: 0, deadline: String(now + 3600) } } }, expected: ["BLOCK"], code: "TYPED_DATA_CHAIN_ID_MISMATCH" },
  { id: "S5", what: "EIP-712 unlimited Permit to non-contract EOA (0.8.0 phishing guard)", endpoint: "/v1/typed-data-check", input: { chain: "base", typedData: { domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC }, primaryType: "Permit", message: { owner: F, spender: "0x000000000000000000000000000000000000dead", value: "115792089237316195423570985008687907853269984665640564039457584007913129639935", nonce: 0, deadline: String(now + 3600) } } }, expected: ["BLOCK"], code: "PERMIT_TO_EOA" },
  { id: "A1", what: "Address inspector on Base USDC (1.0.0)", endpoint: "/v1/address-check", input: { chain: "base", address: USDC }, expected: ["ALLOW"], code: "KNOWN_PROTOCOL_OR_TOKEN" },
  { id: "G1", name: "Guard policy ALLOW (balanced preset)", endpoint: "/v1/guard", input: { chain: "base", preset: "balanced", tx: { from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x000000000000000000000000000000000000dEaD", data: "0x", value: "100000000000000" } }, check: (r) => r.verdict === "ALLOW" && r.policyPassed === true && r.riskScore <= 15 && r.recommendedAction === "PROCEED" && !!r.attestation?.signature },
  { id: "G2", name: "Guard policy BLOCK (strict preset EOA + unlimited approve)", endpoint: "/v1/guard", input: { chain: "base", preset: "strict", tx: { from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000dead" + "f".repeat(64), value: "0" } }, check: (r) => r.verdict === "BLOCK" && r.policyPassed === false && r.riskScore >= 85 && r.recommendedAction === "REJECT_DO_NOT_SIGN" && !!r.attestation?.signature },
  { id: "A2", what: "Address inspector on Solana USDC (1.0.0)", endpoint: "/v1/address-check", input: { chain: "solana", address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" }, expected: ["ALLOW"], code: "KNOWN_PROTOCOL_OR_TOKEN" },
  { id: "SOL1", what: "Solana transaction preflight via /v1/verdict (0.9.0)", endpoint: "/v1/verdict", input: { chain: "solana", transaction: "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAECBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAA==" }, expected: ["ALLOW", "BLOCK"], check: (r) => r.chain === "solana" && !!r.simulation && !!r.attestation },
];
const out = [];
for (const c of cases) {
  const t0 = Date.now();
  const res = await fetch(B + c.endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(c.input) });
  const r = await res.json(); const ms = Date.now() - t0;
  let pass = c.check ? !!c.check(r) : c.expected.includes(r.verdict);
  if (c.code) pass = pass && (r.reasonCodes || []).includes(c.code);
  if (c.notCode) pass = pass && !(r.reasonCodes || []).includes(c.notCode);
  out.push({ id: c.id, what: c.what, endpoint: c.endpoint, input: c.input, expected: c.expected || "decoded output as described", result: { verdict: r.verdict, reasonCodes: r.reasonCodes, decodedCall: r.decodedCall, proxy: r.proxy, checks: r.checks, signed: !!r.attestation }, latencyMs: ms, pass });
  console.error(c.id, pass ? "PASS" : "FAIL", r.verdict || "", ms + "ms");
  await new Promise((s) => setTimeout(s, 800));
}
const lat = out.map((o) => o.latencyMs).sort((a, b) => a - b);
console.log(JSON.stringify({ generatedAt: new Date().toISOString(), base: B, summary: { cases: out.length, passed: out.filter((o) => o.pass).length, medianLatencyMs: lat[Math.floor(lat.length / 2)] }, note: "Q/P inputs use a throwaway key that holds no funds; nothing is signed on-chain and nothing is paid. P3 expects WARN because the throwaway owner has not approved Permit2 (PERMIT2_ALLOWANCE_MISSING), which is correct.", cases: out }, null, 1));
