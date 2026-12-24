// Drop-in ElizaOS Action Plugin: pre-sign TxGuard policy & token firewall
// Calls POST /v1/guard and POST /v1/token-check before executing swaps or transfers.
const TXGUARD_URL = process.env.TXGUARD_URL || "https://txguard.aiutino-sfida.workers.dev";

export const txguardPreSignAction = {
  name: "TXGUARD_PRE_SIGN_CHECK",
  similes: ["CHECK_TX_SAFETY", "VERIFY_SWAP_POLICY", "GUARD_WALLET_TX"],
  description: "Simulate an unsigned EVM/Solana tx, inspect token safety, and enforce wallet policy rules via TxGuard before signing.",
  validate: async (_runtime, message) => Boolean(message?.content?.tx || message?.content?.token),
  handler: async (_runtime, message, _state, _options, callback) => {
    const { chain = "base", tx, token, policy } = message.content || {};
    const endpoint = tx ? "/v1/guard" : "/v1/token-check";
    const body = tx
      ? { chain, tx, ...(token ? { token } : {}), policy: { maxValueWei: "50000000000000000", blockUnlimitedApproval: true, ...policy } }
      : { chain, token };

    const res = await fetch(TXGUARD_URL + endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const report = await res.json();
    const safe = res.ok && report.verdict !== "BLOCK" && report.policyPassed !== false;

    if (callback) {
      await callback({
        text: `TxGuard ${report.verdict}: ${(report.reasonCodes || []).join(", ") || "OK"} (signer: ${report.attestation?.signer || "n/a"})`,
        data: report,
      });
    }
    return safe;
  },
};

// ---- Paid x402 forensic reports (0.01 / 0.03 USDC on Base) ----
// Pass an x402-enabled fetch as options.paidFetch, e.g.:
//   import { wrapFetchWithPayment } from "@x402/fetch";
//   const paidFetch = wrapFetchWithPayment(fetch, client);
// Without paidFetch the action returns the HTTP 402 challenge (paymentRequired) instead of paying.
const PAID_REPORTS = {
  tx: "/v1/preflight",
  guard: "/v1/guard-report",
  token: "/v1/token-verdict",
  address: "/v1/address-report",
  typedData: "/v1/typed-data-report",
  batchToken: "/v1/batch-token-verdict",
  batchGuard: "/v1/batch-guard-report",
};

export async function fetchPaidForensicReport(kind, body, paidFetch) {
  const path = PAID_REPORTS[kind];
  if (!path) throw new Error("Unknown TxGuard paid report kind: " + kind + " (use " + Object.keys(PAID_REPORTS).join(", ") + ")");
  const f = paidFetch || fetch;
  const res = await f(TXGUARD_URL + path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 402) return { paid: false, status: 402, paymentRequired: data, endpoint: path };
  if (!res.ok) throw new Error("TxGuard HTTP " + res.status);
  return { paid: true, status: res.status, report: data, endpoint: path };
}

export const txguardPaidForensicReportAction = {
  name: "TXGUARD_PAID_FORENSIC_REPORT",
  similes: ["GET_FORENSIC_REPORT", "PAID_TXGUARD_REPORT", "ESCALATE_TXGUARD_REPORT"],
  description: "Buy a full signed TxGuard forensic report via x402 (0.01 USDC, or 0.03 USDC for batch reports, on Base): asset changes, approvals, sell-back honeypot test, decoded calls. Set content.report to tx|guard|token|address|typedData|batchToken|batchGuard.",
  validate: async (_runtime, message) => Boolean(message?.content && (message.content.tx || message.content.token || message.content.address || message.content.typedData || message.content.items || message.content.txs)),
  handler: async (_runtime, message, _state, options, callback) => {
    const c = message.content || {};
    const kind = c.report || (c.items ? "batchToken" : c.txs ? "batchGuard" : c.typedData ? "typedData" : c.tx ? "guard" : c.token ? "token" : "address");
    const { report: _r, ...body } = c;
    const out = await fetchPaidForensicReport(kind, body, options?.paidFetch);
    const verdict = out.report?.verdict || out.report?.worstVerdict;
    if (callback) {
      await callback({
        text: out.paid
          ? "TxGuard paid report (" + out.endpoint + "): " + (verdict || "OK") + " (signer: " + (out.report?.attestation?.signer || "n/a") + ")"
          : "TxGuard paid report (" + out.endpoint + ") requires x402 payment; configure options.paidFetch (@x402/fetch).",
        data: out,
      });
    }
    return out.paid && verdict !== "BLOCK";
  },
};
