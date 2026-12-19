// Example: paying 0.01 USDC (/v1/token-verdict) or 0.03 USDC (/v1/batch-token-verdict) via x402.
// Works with any x402-enabled fetch wrapper (e.g. @x402/fetch or x402-fetch).
const BASE = "https://txguard.aiutino-sfida.workers.dev";

export async function fetchBatchTokenReport(fetchWithPayment, items) {
  const res = await fetchWithPayment(BASE + "/v1/batch-token-verdict", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ items }), // 1..5 { chain, token } objects -> 0.03 USDC on Base
  });
  if (!res.ok) throw new Error("TxGuard HTTP " + res.status);
  return res.json();
}
