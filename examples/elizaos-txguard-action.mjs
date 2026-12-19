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
