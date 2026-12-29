// TxGuard Prepaid Credit Pass quickstart.
// Default: dry run, no wallet and no payment.
//   node examples/credit-pass-quickstart.mjs
// Buy the $0.10 Starter Pass (12 credits; 17% off):
//   EVM_PRIVATE_KEY=0x... node examples/credit-pass-quickstart.mjs --pay
// Buy the $1.00 Credit Pass (150 credits; 33% off):
//   EVM_PRIVATE_KEY=0x... node examples/credit-pass-quickstart.mjs --pay --bulk
// Use an existing key:
//   TXGUARD_API_KEY=txg_... node examples/credit-pass-quickstart.mjs --pay
// Add --token 0x... to request a paid token report (default: Base USDC).
import { openSync, writeFileSync, closeSync, existsSync, unlinkSync, statSync } from "node:fs";
import { TxGuardClient } from "../sdk/txguard.mjs";

const pay = process.argv.includes("--pay");
const bulk = process.argv.includes("--bulk");
const baseUrl = process.env.TXGUARD_URL || undefined;
const tokenIndex = process.argv.indexOf("--token");
const token = tokenIndex >= 0 ? process.argv[tokenIndex + 1] : "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
let apiKey = process.env.TXGUARD_API_KEY;
const keyFile = process.env.TXGUARD_CREDIT_OUTPUT || "./.txguard-credit.json";

if (!pay) {
  const base = (baseUrl || "https://txguard.aiutino-sfida.workers.dev").replace(/\/+$/, "");
  const endpoint = bulk ? "/v1/credit-pass" : "/v1/starter-pass";
  const r = await fetch(base + endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const h = r.headers.get("payment-required");
  if (r.status !== 402 || !h) throw new Error("Expected HTTP 402, received " + r.status);
  const a = JSON.parse(Buffer.from(h, "base64").toString("utf8")).accepts[0];
  console.log(JSON.stringify({ dryRun: true, endpoint: base + endpoint, priceUsdc: Number(a.amount) / 1e6, network: a.network, payTo: a.payTo, next: "Rerun with --pay to purchase a pass and request one report." }, null, 2));
  process.exit(0);
}

let client;
if (apiKey) {
  client = new TxGuardClient({ baseUrl, apiKey });
} else {
  if (!process.env.EVM_PRIVATE_KEY) {
    console.error("Set TXGUARD_API_KEY or EVM_PRIVATE_KEY (Base wallet holding USDC).");
    process.exit(1);
  }
  if (existsSync(keyFile)) {
    console.error("Credit file already exists: " + keyFile + ". Use the saved key or choose another TXGUARD_CREDIT_OUTPUT.");
    process.exit(1);
  }
  const { privateKeyToAccount } = await import("viem/accounts");
  const account = privateKeyToAccount(process.env.EVM_PRIVATE_KEY);
  // Reserve the output file before paying so a local write problem cannot lose a purchased key.
  const fd = openSync(keyFile, "wx", 0o600);
  try {
    const buyer = new TxGuardClient({ baseUrl, signer: account, paymentLimits: { maxPerCallUsdc: bulk ? "1.00" : "0.10", maxTotalUsdc: bulk ? "1.00" : "0.10" } });
    const pass = bulk ? await buyer.buyCreditPass({ label: "quickstart-bot" }) : await buyer.buyStarterPass({ label: "quickstart-bot" });
    if (!pass.apiKey) {
      writeFileSync(fd, JSON.stringify({ error: "No key issued", settlement: pass.settlement || pass.billing?.settlement || null }, null, 2));
      throw new Error("No Credit Pass key was returned. See " + keyFile);
    }
    apiKey = pass.apiKey;
    writeFileSync(fd, JSON.stringify({ apiKey, mcpUrl: buyer.baseUrl + "/mcp", expiresAt: pass.expiresAt }, null, 2));
    closeSync(fd);
    console.log("Credit Pass saved to " + keyFile + ". Credits:", pass.credits, "expires:", pass.expiresAt);
  } catch (e) {
    try { closeSync(fd); } catch {}
    if (e.code === "PAYMENT_REJECTED" || e.code === "INVALID_PAYMENT_CONFIG" || e.data?.charged === false) {
      unlinkSync(keyFile);
    } else if (existsSync(keyFile) && statSync(keyFile).size === 0) {
      writeFileSync(keyFile, JSON.stringify({ error: String(e.message || e), note: "Check the wallet before retrying a purchase." }, null, 2), { mode: 0o600 });
    }
    throw e;
  }
  client = new TxGuardClient({ baseUrl, apiKey });
}

const report = await client.tokenVerdict({ chain: "base", token });
console.log(JSON.stringify({ verdict: report.verdict, riskScore: report.riskScore, reasonCodes: report.reasonCodes, billing: report.billing }, null, 2));
const balance = await client.creditBalance();
console.log("Remaining credits:", balance.credits, "expires:", balance.expiresAt);
