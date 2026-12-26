/**
 * Autonomous Base DeFi Safe-Swap Bot (TypeScript / Node.js 22.6+ / 24+)
 *
 * Stack:
 *   - TxGuard (https://txguard.aiutino-sfida.workers.dev): pre-sign firewall, honeypot/pump check,
 *     address screening, Credit Pass (X-TxGuard-Key), and EIP-191 signed attestations.
 *   - SwapRail (https://swaprail.aiutino-sfida.workers.dev): non-custodial KyberSwap aggregator
 *     with built-in TxGuard precheck, /v1/pro-quote, and /v1/safe-build.
 *   - viem + @x402/fetch: EIP-191 receipt verification, x402 v2 micropayments, and Base signing.
 *
 * Usage:
 *   npm run dry-run   # Live checks against both Workers, 0 USDC spent, proves BLOCK refusal
 *   npm start         # Live execution (requires PRIVATE_KEY and optional TXGUARD_API_KEY)
 */

import { createWalletClient, http, verifyMessage, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { base } from "viem/chains";

const TXGUARD_URL = (process.env.TXGUARD_URL || "https://txguard.aiutino-sfida.workers.dev").replace(/\/$/, "");
const SWAPRAIL_URL = (process.env.SWAPRAIL_URL || "https://swaprail.aiutino-sfida.workers.dev").replace(/\/$/, "");
const TXGUARD_API_KEY = process.env.TXGUARD_API_KEY || "";
const TXGUARD_SIGNER = "0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25" as const;

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const;
const NATIVE_ETH = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE" as const;
const KYBERSWAP_ROUTER = "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5" as const;
const DEMO_SENDER = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045" as const;
const ATTACKER_EOA = "0x1111111111111111111111111111111111111111" as const;

const DRY_RUN = process.argv.includes("--dry-run");

interface Attestation {
  message: string;
  signature: Hex;
  signer: Hex;
  verdict: string;
  blockNumber?: number;
}

interface GuardResponse {
  verdict: "ALLOW" | "WARN" | "BLOCK";
  riskScore?: number;
  riskLevel?: string;
  reasonCodes?: string[];
  attestation?: Attestation;
  [k: string]: unknown;
}

/** Verify TxGuard EIP-191 attestation cryptographically before trusting any verdict. */
async function assertValidAttestation(resp: GuardResponse, label: string): Promise<void> {
  const att = resp.attestation;
  if (!att?.message || !att?.signature || !att?.signer) {
    throw new Error(`[${label}] Missing EIP-191 attestation in TxGuard response`);
  }
  if (att.signer.toLowerCase() !== TXGUARD_SIGNER.toLowerCase()) {
    throw new Error(`[${label}] Unexpected attestation signer: ${att.signer}`);
  }
  const ok = await verifyMessage({
    address: TXGUARD_SIGNER,
    message: att.message,
    signature: att.signature,
  });
  if (!ok) {
    throw new Error(`[${label}] Invalid EIP-191 signature!`);
  }
}

/** Build a fetch function that supports TxGuard Credit Pass (X-TxGuard-Key) and optional @x402/fetch auto-pay. */
async function createPaymentAwareFetch(privateKey?: Hex): Promise<typeof fetch> {
  let baseFetch: typeof fetch = fetch;

  if (privateKey && !DRY_RUN) {
    try {
      const { wrapFetchWithPayment, x402Client } = await import("@x402/fetch");
      const { registerExactEvmScheme } = await import("@x402/evm/exact/client");
      const signer = privateKeyToAccount(privateKey);
      const client = new x402Client();
      registerExactEvmScheme(client, { signer });
      baseFetch = wrapFetchWithPayment(fetch, client);
    } catch (err) {
      console.warn("[warn] Could not initialize @x402/fetch auto-pay, falling back to plain fetch:", err);
    }
  }

  return async (input: RequestInfo | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    if (TXGUARD_API_KEY && String(input).startsWith(TXGUARD_URL)) {
      headers.set("X-TxGuard-Key", TXGUARD_API_KEY);
    }
    return baseFetch(input, { ...init, headers });
  };
}

async function postJson<T>(fetcher: typeof fetch, url: string, body: unknown): Promise<{ status: number; data: T; paymentRequired?: string | null }> {
  const res = await fetcher(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as T;
  return { status: res.status, data, paymentRequired: res.headers.get("payment-required") };
}

function encodeApprove(spender: string, amountHex: string): Hex {
  const s = spender.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const a = amountHex.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  return `0x095ea7b3${s}${a}` as Hex;
}

/** Policy gate: refuse to sign if verdict is BLOCK (or WARN in strict mode). */
function enforceSigningPolicy(resp: GuardResponse, label: string, blockOnWarn = false): void {
  if (resp.verdict === "BLOCK" || (blockOnWarn && resp.verdict === "WARN")) {
    const codes = (resp.reasonCodes || []).join(", ") || "POLICY_VIOLATION";
    throw new Error(`REFUSED_TO_SIGN [${label}]: TxGuard returned ${resp.verdict} (score=${resp.riskScore}, codes=${codes})`);
  }
}

async function main() {
  const privateKey = (process.env.PRIVATE_KEY || "") as Hex | "";
  const sender = privateKey ? privateKeyToAccount(privateKey).address : DEMO_SENDER;
  const fetcher = await createPaymentAwareFetch(privateKey || undefined);

  console.log("=== Autonomous Base Safe-Swap Bot (TypeScript) ===");
  console.log(`Mode:   ${DRY_RUN ? "DRY-RUN (live APIs, 0 USDC spent, no broadcast)" : "LIVE"}`);
  console.log(`Sender: ${sender}`);
  console.log(`Auth:   ${TXGUARD_API_KEY ? "TxGuard Credit Pass (X-TxGuard-Key)" : privateKey && !DRY_RUN ? "x402 v2 auto-pay" : "Free verdicts + x402 probe"}`);

  // 1. Token safety screening (pump-check if paid/Credit Pass, free token-check + 402 probe in dry-run)
  console.log("\n[1/5] Screening Base USDC token safety...");
  const tokenCheck = await postJson<GuardResponse>(fetcher, `${TXGUARD_URL}/v1/token-check`, {
    chain: "base",
    token: BASE_USDC,
  });
  if (tokenCheck.status !== 200) throw new Error(`token-check failed: HTTP ${tokenCheck.status}`);
  await assertValidAttestation(tokenCheck.data, "token-check");
  enforceSigningPolicy(tokenCheck.data, "token-check");
  console.log(`  PASS token-check -> verdict=${tokenCheck.data.verdict} score=${tokenCheck.data.riskScore} EIP-191=VALID`);

  // Probe paid /v1/pump-check (executes if Credit Pass / x402 active, or verifies x402 v2 402 challenge in dry-run)
  const pumpCheck = await postJson<GuardResponse>(fetcher, `${TXGUARD_URL}/v1/pump-check`, {
    chain: "base",
    token: BASE_USDC,
  });
  if (pumpCheck.status === 200) {
    console.log(`  PASS /v1/pump-check (paid/credit-pass) -> verdict=${pumpCheck.data.verdict}`);
  } else if (DRY_RUN && pumpCheck.status === 402 && pumpCheck.paymentRequired) {
    const decoded = JSON.parse(Buffer.from(pumpCheck.paymentRequired, "base64").toString("utf8"));
    console.log(`  PASS /v1/pump-check x402 v${decoded.x402Version} challenge verified (price=${decoded.accepts?.[0]?.amount} atomic USDC)`);
  } else {
    throw new Error(`Unexpected /v1/pump-check status: ${pumpCheck.status}`);
  }

  // 2. Router address risk screening
  console.log("\n[2/5] Screening KyberSwap Router address risk on Base...");
  const addrCheck = await postJson<GuardResponse>(fetcher, `${TXGUARD_URL}/v1/address-check`, {
    chain: "base",
    address: KYBERSWAP_ROUTER,
  });
  if (addrCheck.status !== 200) throw new Error(`address-check failed: HTTP ${addrCheck.status}`);
  await assertValidAttestation(addrCheck.data, "address-check");
  enforceSigningPolicy(addrCheck.data, "address-check");
  console.log(`  PASS address-check -> verdict=${addrCheck.data.verdict} score=${addrCheck.data.riskScore} codes=[${(addrCheck.data.reasonCodes || []).join(",")}] EIP-191=VALID`);

  // 3. Safe swap quote via SwapRail (precheck=true) + probe /v1/pro-quote & /v1/safe-build & TxGuard /v1/safe-swap
  console.log("\n[3/5] Fetching live Base swap quote (10 USDC -> ETH) via SwapRail with precheck=true...");
  const quoteUrl = `${SWAPRAIL_URL}/v1/quote?chain=base&tokenIn=${BASE_USDC}&tokenOut=${NATIVE_ETH}&amountIn=10000000&precheck=true`;
  const quoteRes = await fetcher(quoteUrl);
  if (!quoteRes.ok) throw new Error(`SwapRail /v1/quote failed: HTTP ${quoteRes.status}`);
  const quote = (await quoteRes.json()) as any;
  const amountOut = quote.amountOut || quote.routeSummary?.amountOut;
  const usdOut = quote.amountOutUsd || quote.routeSummary?.amountOutUsd;
  if (!amountOut) throw new Error("SwapRail quote missing amountOut");
  console.log(`  PASS SwapRail /v1/quote -> amountOut=${amountOut} wei (~$${Number(usdOut || 0).toFixed(2)}), precheck=${quote.precheck?.result?.verdict || "OK"}`);

  if (DRY_RUN) {
    const [proProbe, safeBuildProbe, safeSwapProbe] = await Promise.all([
      postJson(fetcher, `${SWAPRAIL_URL}/v1/pro-quote`, { chain: "base", tokenIn: BASE_USDC, tokenOut: NATIVE_ETH, amountIn: "10000000" }),
      postJson(fetcher, `${SWAPRAIL_URL}/v1/safe-build`, { chain: "base", tokenIn: BASE_USDC, tokenOut: NATIVE_ETH, amountIn: "10000000", sender }),
      postJson(fetcher, `${TXGUARD_URL}/v1/safe-swap`, { chain: "base", tokenIn: BASE_USDC, tokenOut: NATIVE_ETH, amountIn: "10000000", sender }),
    ]);
    for (const [name, r] of [["SwapRail /v1/pro-quote", proProbe], ["SwapRail /v1/safe-build", safeBuildProbe], ["TxGuard /v1/safe-swap", safeSwapProbe]] as const) {
      if (r.status !== 402 || !r.paymentRequired) throw new Error(`${name} expected 402 x402 challenge in dry-run, got ${r.status}`);
      console.log(`  PASS ${name} x402 v2 challenge verified (${r.paymentRequired.length} B)`);
    }
  }

  // 4. Pre-sign firewall check on bounded 10 USDC approval to KyberSwap Router
  console.log("\n[4/5] Running TxGuard pre-sign firewall on safe bounded approval (10 USDC -> KyberSwap)...");
  const safeTx = {
    chain: "base",
    from: sender,
    to: BASE_USDC,
    data: encodeApprove(KYBERSWAP_ROUTER, (10n * 10n ** 6n).toString(16)),
    value: "0",
  };
  const safeVerdict = await postJson<GuardResponse>(fetcher, `${TXGUARD_URL}/v1/verdict`, safeTx);
  if (safeVerdict.status !== 200) throw new Error(`safe verdict failed: HTTP ${safeVerdict.status}`);
  await assertValidAttestation(safeVerdict.data, "safe-tx");
  enforceSigningPolicy(safeVerdict.data, "safe-tx");
  console.log(`  PASS safe-tx -> verdict=${safeVerdict.data.verdict} score=${safeVerdict.data.riskScore} EIP-191=VALID (approved for signing)`);

  // 5. Prove autonomous refusal on BLOCK (malicious unlimited approve to EOA)
  console.log("\n[5/5] Verifying autonomous refusal-to-sign on malicious unlimited approve to EOA...");
  const maliciousTx = {
    chain: "base",
    from: sender,
    to: BASE_USDC,
    data: encodeApprove(ATTACKER_EOA, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
    value: "0",
  };
  const malVerdict = await postJson<GuardResponse>(fetcher, `${TXGUARD_URL}/v1/verdict`, maliciousTx);
  if (malVerdict.status !== 200) throw new Error(`malicious verdict failed: HTTP ${malVerdict.status}`);
  await assertValidAttestation(malVerdict.data, "malicious-tx");

  let refused = false;
  try {
    enforceSigningPolicy(malVerdict.data, "malicious-tx");
  } catch (err) {
    refused = true;
    console.log(`  PASS BLOCK enforced -> ${(err as Error).message}`);
  }
  if (!refused) {
    throw new Error(`Expected malicious tx to be BLOCKED, got ${malVerdict.data.verdict}`);
  }

  if (!DRY_RUN && privateKey) {
    // Example live signing handoff (only reached after all TxGuard checks PASS + EIP-191 verified)
    const account = privateKeyToAccount(privateKey);
    const wallet = createWalletClient({
      account,
      chain: base,
      transport: http(process.env.BASE_RPC_URL || "https://mainnet.base.org"),
    });
    console.log("\nReady to sign verified tx with wallet:", wallet.account.address);
    // Call SwapRail /v1/safe-build or TxGuard /v1/safe-swap and sendTransaction(tx) here.
  }

  console.log("\nALL 5/5 CHECKS PASSED (0 USDC spent in dry-run).");
}

main().catch((err) => {
  console.error("\nFAILED:", err);
  process.exit(1);
});
