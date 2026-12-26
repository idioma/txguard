// TxGuard Prepaid Credit Pass Quickstart (v2.35.0)
// Pay $1.00 USDC ONCE via x402 on Base -> receive 150 credits (90-day TTL, 33% bulk discount).
// Use X-TxGuard-Key on ANY paid endpoint with ZERO per-call x402 signing latency.
//
// Usage:
//   EVM_PRIVATE_KEY=0x... node examples/credit-pass-quickstart.mjs
//   (or pass an existing key: TXGUARD_API_KEY=txg_... node examples/credit-pass-quickstart.mjs)
import { wrapFetchWithPayment, ExactEvmScheme } from "@x402/fetch";
import { privateKeyToAccount } from "viem/accounts";
import { TxGuardClient, guardViemClient } from "../sdk/txguard.mjs";

let apiKey = process.env.TXGUARD_API_KEY;

if (!apiKey) {
  if (!process.env.EVM_PRIVATE_KEY) {
    console.error("Set TXGUARD_API_KEY=txg_... or EVM_PRIVATE_KEY=0x... (Base wallet with >= 1.00 USDC)");
    process.exit(1);
  }
  const account = privateKeyToAccount(process.env.EVM_PRIVATE_KEY);
  const paidFetch = wrapFetchWithPayment(fetch, new ExactEvmScheme(account));
  const buyer = new TxGuardClient({ paidFetch });
  const pass = await buyer.buyCreditPass({ label: "quickstart-bot" });
  apiKey = pass.apiKey;
  console.log("Issued Credit Pass:", pass.apiKey, "credits:", pass.credits, "expiresAt:", pass.expiresAt);
}

// Now use apiKey with ZERO per-call x402 signing latency:
const client = new TxGuardClient({ apiKey });
const bal = await client.creditBalance();
console.log("Current balance:", bal.credits, "credits (expires:", bal.expiresAt, ")");

// Run a $0.05 (5-credit) multi-chain EVM wallet hygiene & exposure audit:
const audit = await client.walletAudit({
  address: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  chains: ["base", "ethereum"],
});
console.log("Wallet audit verdict:", audit.verdict, "riskScore:", audit.riskScore, "exposureUsd:", audit.summary?.totalExposureUsd);
console.log("Revoke actions:", audit.remediationActions?.length || 0, "credits remaining:", audit.billing?.creditsRemaining);

// Or wrap any viem WalletClient with 1 line using apiKey (no per-call x402 signing):
// const safeWallet = guardViemClient(walletClient, { apiKey, preset: "strict" });
