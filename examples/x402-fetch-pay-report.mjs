#!/usr/bin/env node
// Ready-to-run x402 client for TxGuard paid reports.
//
// Dry run (default, no wallet, no USDC spent): prints the live HTTP 402 payment requirements.
//   node examples/x402-fetch-pay-report.mjs
//   node examples/x402-fetch-pay-report.mjs --endpoint /v1/token-verdict
//
// Paid run (x402 v2 via @x402/fetch, Base USDC):
//   npm install @x402/fetch @x402/evm viem
//   EVM_PRIVATE_KEY=0x... node examples/x402-fetch-pay-report.mjs --pay --endpoint /v1/preflight
// The key is read from the environment only and is never printed.
import { pathToFileURL } from "node:url";

const BASE = process.env.TXGUARD_URL || "https://txguard.aiutino-sfida.workers.dev";

export const SAMPLE_BODIES = {
  "/v1/preflight": { chain: "base", from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b30000000000000000000000000000000000000000000000000000000000000001", value: "0" },
  "/v1/token-verdict": { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
  "/v1/starter-pass": { label: "my-agent" }, // $0.10 USDC = 12 credits (works with legacy x402-fetch v1 default maxValue)
  "/v1/credit-pass": { label: "my-agent" }, // $1.00 USDC = 150 credits (legacy x402-fetch v1: pass BigInt(1_000_000) as 3rd arg maxValue)
  "/v1/pump-check": { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
  "/v1/guard-report": { chain: "base", from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b30000000000000000000000000000000000000000000000000000000000000001", value: "0" },
};

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

export function decodePaymentRequired(res) {
  const h = res.headers.get("payment-required");
  if (!h) return null;
  return JSON.parse(Buffer.from(h, "base64").toString("utf8"));
}

export async function dryRun(endpoint) {
  const body = SAMPLE_BODIES[endpoint] || {};
  const res = await fetch(BASE + endpoint, { method: "POST", headers: { "content-type": "application/json", "user-agent": "txguard-example-dry-run" }, body: JSON.stringify(body) });
  const pr = decodePaymentRequired(res);
  if (res.status !== 402 || !pr) throw new Error("Expected HTTP 402 with PAYMENT-REQUIRED, got " + res.status);
  const a = pr.accepts[0];
  return { endpoint: BASE + endpoint, status: res.status, x402Version: pr.x402Version, network: a.network, amount: a.amount, priceUsdc: Number(a.amount) / 1e6, payTo: a.payTo, bazaarDiscoverable: !!pr.extensions?.bazaar?.info?.discoverable };
}

export async function paidRun(endpoint, privateKey) {
  const [{ wrapFetchWithPayment, x402Client }, { registerExactEvmScheme }, { privateKeyToAccount }] = await Promise.all([
    import("@x402/fetch"), import("@x402/evm/exact/client"), import("viem/accounts"),
  ]);
  const client = new x402Client();
  registerExactEvmScheme(client, { signer: privateKeyToAccount(privateKey) });
  const fetchWithPayment = wrapFetchWithPayment(fetch, client);
  const res = await fetchWithPayment(BASE + endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(SAMPLE_BODIES[endpoint] || {}) });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 500) }; }
  const receipt = res.headers.get("payment-response");
  return { status: res.status, settlement: receipt ? JSON.parse(Buffer.from(receipt, "base64").toString("utf8")) : null, report: json };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const endpoint = arg("--endpoint", "/v1/preflight");
  if (process.argv.includes("--pay")) {
    const key = process.env.EVM_PRIVATE_KEY;
    if (!key) { console.error("Set EVM_PRIVATE_KEY (Base wallet holding USDC) to pay, or omit --pay for a free dry run."); process.exit(2); }
    const out = await paidRun(endpoint, key);
    console.log(JSON.stringify({ status: out.status, settlement: out.settlement, verdict: out.report?.verdict ?? null, kind: out.report?.kind ?? null, error: out.report?.error ?? null }, null, 2));
    process.exit(out.status === 200 ? 0 : 1);
  } else {
    console.log(JSON.stringify(await dryRun(endpoint), null, 2));
  }
}
