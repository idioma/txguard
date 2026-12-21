// Drop-in Coinbase AgentKit / viem pre-sign policy guard using TxGuard (/v1/guard)
// Usage: node examples/agentkit-policy-guard.mjs
const TXGUARD_URL = process.env.TXGUARD_URL || "https://txguard.aiutino-sfida.workers.dev";

export async function guardedSendTransaction(walletClient, tx, { chain = "base", token, policy } = {}) {
  const res = await fetch(TXGUARD_URL + "/v1/guard", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      chain,
      tx: {
        from: tx.from || walletClient.account?.address,
        to: tx.to,
        data: tx.data || "0x",
        value: String(tx.value ?? 0n),
      },
      ...(token ? { token } : {}),
      policy: {
        maxValueWei: "50000000000000000", // 0.05 ETH cap
        maxAllowanceWei: "1000000000",    // 1,000 USDC (6 dec) cap
        blockUnlimitedApproval: true,
        blockEoaApproval: true,
        allowedChains: ["base", "arbitrum"],
        ...policy,
      },
    }),
  });
  const receipt = await res.json();
  if (!res.ok || receipt.verdict === "BLOCK" || !receipt.policyPassed) {
    throw new Error("TxGuard BLOCKED tx: " + (receipt.reasonCodes || []).join(", "));
  }
  return { receipt, txHash: await walletClient.sendTransaction(tx) };
}

// Standalone dry-run demo (no private key needed)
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
  console.log(JSON.stringify(await r.json(), null, 2));
}

export async function escalateGuardReport(freeReceipt, originalBody, paymentHeader) {
  const up = freeReceipt?.upgrade;
  if (!up?.endpoint) throw new Error("No x402 upgrade hint on receipt");
  const res = await fetch(TXGUARD_URL + up.endpoint, {
    method: "POST",
    headers: { "content-type": "application/json", ...(paymentHeader ? { [up.header || "X-PAYMENT"]: paymentHeader } : {}) },
    body: JSON.stringify(originalBody),
  });
  return { status: res.status, body: await res.json() };
}
