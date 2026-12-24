// Drop-in Coinbase AgentKit / viem pre-sign policy guard using TxGuard (/v1/guard), with optional
// paid x402 auto-escalation to the forensic POST /v1/guard-report ($0.01 USDC on Base) for autonomous agents.
// Usage: node examples/agentkit-policy-guard.mjs   (standalone dry-run, no private key needed, free endpoints only)
const TXGUARD_URL = process.env.TXGUARD_URL || "https://txguard.aiutino-sfida.workers.dev";

const DEFAULT_POLICY = {
  maxValueWei: "50000000000000000", // 0.05 ETH cap
  maxAllowanceWei: "1000000000",    // 1,000 USDC (6 dec) cap
  blockUnlimitedApproval: true,
  blockEoaApproval: true,
  allowedChains: ["base", "arbitrum"],
};

function guardBody(walletClient, tx, { chain = "base", token, policy } = {}) {
  return {
    chain,
    tx: {
      from: tx.from || walletClient?.account?.address,
      to: tx.to,
      data: tx.data || "0x",
      value: String(tx.value ?? 0n),
    },
    ...(token ? { token } : {}),
    policy: { ...DEFAULT_POLICY, ...policy },
  };
}

// Calls a paid TxGuard endpoint with an x402-enabled fetch (@x402/fetch wrapFetchWithPayment / x402-fetch).
// Never throws: returns { status, body, paid } so a payment failure cannot crash the agent (fail-open escalation).
export async function paidTxGuardReport(path, body, paidFetch) {
  if (typeof paidFetch !== "function") return { status: 0, body: null, paid: false, error: "paidFetch (@x402/fetch or x402-fetch) not configured" };
  try {
    const res = await paidFetch(TXGUARD_URL + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const json = await res.json().catch(() => null);
    return { status: res.status, body: json, paid: res.ok && !!json?.billing?.paid };
  } catch (e) {
    return { status: 0, body: null, paid: false, error: String(e?.message || e) };
  }
}

// Free /v1/guard first. If paidFetch is given and the free verdict is WARN (or opts.highValue is true, or the
// caller flags the tx as high value), auto-escalate to the paid /v1/guard-report, whose usdTelemetry.highValueAlert
// (>= $500 estimated value at risk) can also turn a WARN into a stop. BLOCK always throws before paying anything.
export async function guardedSendTransaction(walletClient, tx, opts = {}) {
  const { paidFetch, escalateOnWarn = true, highValue = false, blockOnHighValueAlert = true } = opts;
  const body = guardBody(walletClient, tx, opts);
  const res = await fetch(TXGUARD_URL + "/v1/guard", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const receipt = await res.json();
  if (!res.ok || receipt.verdict === "BLOCK" || !receipt.policyPassed) {
    throw new Error("TxGuard BLOCKED tx: " + (receipt.reasonCodes || []).join(", "));
  }
  let paidReport = null, escalation = null;
  if (paidFetch && ((escalateOnWarn && receipt.verdict === "WARN") || highValue)) {
    escalation = await paidTxGuardReport("/v1/guard-report", body, paidFetch);
    if (escalation.status === 200 && escalation.body) {
      paidReport = escalation.body;
      if (paidReport.verdict === "BLOCK" || paidReport.policyPassed === false) {
        throw new Error("TxGuard paid report BLOCKED tx: " + (paidReport.reasonCodes || []).join(", "));
      }
      if (blockOnHighValueAlert && paidReport.usdTelemetry?.highValueAlert) {
        throw new Error("TxGuard highValueAlert: estimated value at risk $" + paidReport.usdTelemetry.estimatedValueAtRiskUsd + " (paid forensic report); review before signing");
      }
    }
  }
  return { receipt, ...(escalation ? { escalation: { status: escalation.status, paid: escalation.paid, ...(escalation.error ? { error: escalation.error } : {}) } } : {}), ...(paidReport ? { paidReport, usdTelemetry: paidReport.usdTelemetry ?? null } : {}), txHash: await walletClient.sendTransaction(tx) };
}

// Ready-to-use tools for Coinbase AgentKit custom action providers / any tool-calling agent.
// paidFetch: wrapFetchWithPayment(fetch, x402Client) from @x402/fetch (or x402-fetch). Without it the tools
// return the HTTP 402 challenge so the agent can decide whether to pay.
export function createAgentKitTxGuardTools({ paidFetch, baseUrl = TXGUARD_URL } = {}) {
  const post = async (path, body) => {
    const f = paidFetch || fetch;
    try {
      const res = await f(baseUrl + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      const json = await res.json().catch(() => null);
      if (res.status === 402) return { paymentRequired: true, status: 402, priceUsdc: json?.price || "0.01 USDC on Base", challenge: json, paymentRequiredHeader: res.headers.get("payment-required"), hint: paidFetch ? "payment was not completed" : "configure paidFetch (@x402/fetch) to pay via x402" };
      return { status: res.status, ...(json || {}) };
    } catch (e) {
      return { status: 0, error: String(e?.message || e) };
    }
  };
  return [
    {
      name: "txguard_guard_report",
      description: "Paid TxGuard forensic Wallet Policy Guard report ($0.01 USDC on Base via x402): full EVM/Solana simulation, asset & approval deltas, policy audit trail, live USD value-at-risk telemetry (usdTelemetry.estimatedValueAtRiskUsd, highValueAlert) and an EIP-191 signed receipt. Input: { chain, tx: { from, to, data, value }, preset?, policy? }.",
      parameters: { type: "object", properties: { chain: { type: "string" }, tx: { type: "object" }, preset: { type: "string", enum: ["strict", "balanced", "defi-trader"] }, policy: { type: "object" } }, required: ["tx"] },
      invoke: async (args) => post("/v1/guard-report", { chain: "base", ...(args || {}) }),
    },
    {
      name: "txguard_x402_report",
      description: "Paid TxGuard x402 merchant forensic report ($0.01 USDC on Base): audit a third-party x402 endpoint BEFORE paying it. Checks live payTo on-chain, official USDC asset, Bazaar discovery compliance and a live HTTPS 402 probe. Input: { url } of the merchant endpoint, or { paymentRequired } challenge object.",
      parameters: { type: "object", properties: { url: { type: "string" }, paymentRequired: { type: "object" } } },
      invoke: async (args) => post("/v1/x402-report", args || {}),
    },
  ];
}

export async function escalateGuardReport(freeReceipt, originalBody, paymentHeader) {
  const up = freeReceipt?.upgrade;
  if (!up?.endpoint) throw new Error("No x402 upgrade hint on receipt");
  const res = await fetch(up.endpoint.startsWith("http") ? up.endpoint : TXGUARD_URL + up.endpoint, {
    method: "POST",
    headers: { "content-type": "application/json", ...(paymentHeader ? { [up.header || "X-PAYMENT"]: paymentHeader } : {}) },
    body: JSON.stringify(originalBody),
  });
  return { status: res.status, body: await res.json() };
}

// Standalone dry-run demo (no private key needed, free endpoints only, never pays)
if (import.meta.url === "file://" + process.argv[1]) {
  const r = await fetch(TXGUARD_URL + "/v1/guard", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chain: "base",
      tx: {
        from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
        to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000dead" + "f".repeat(64),
        value: "0",
      },
      policy: { maxValueWei: "50000000000000000", blockUnlimitedApproval: true, allowedChains: ["base"] },
    }),
  });
  const receipt = await r.json();
  console.log(JSON.stringify(receipt, null, 2));
  const tools = createAgentKitTxGuardTools({});
  console.log("AgentKit paid tools:", tools.map((t) => t.name).join(", "));
  console.log("Free upgrade includes:", JSON.stringify(receipt.upgrade?.includes || []));
}
