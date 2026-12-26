/**
 * Zero-dependency TxGuard client for autonomous AI agents.
 * Live API: https://txguard.aiutino-sfida.workers.dev
 * Signer (EIP-191): 0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25
 *
 * Free keyless endpoints:
 *   POST /v1/verdict          - EVM/Solana pre-sign tx verdict
 *   POST /v1/token-check      - ERC-20 / Solana token honeypot & safety verdict
 *   POST /v1/address-check    - EVM/Solana address & contract risk check
 *   POST /v1/typed-data-check - EIP-712 Permit/Permit2/Seaport/SafeTx firewall
 *   POST /v1/x402-check       - x402 payment authorization verifier
 *   POST /v1/guard            - Combined agent wallet policy guard
 *
 * Paid forensic endpoints (USDC on Base via x402 v2 or X-TxGuard-Key Credit Pass):
 *   POST /v1/preflight           ($0.01 USDC) - Full signed tx forensic report
 *   POST /v1/token-verdict       ($0.01 USDC) - Full buy+sell-back token report
 *   POST /v1/batch-token-verdict ($0.03 USDC) - 1-5 tokens in parallel
 *   POST /v1/address-report      ($0.01 USDC) - Full address/contract forensics
 *   POST /v1/typed-data-report   ($0.01 USDC) - Full EIP-712 forensic report
 *   POST /v1/guard-report        ($0.01 USDC) - Full policy guard + remediation
 *   POST /v1/x402-report         ($0.01 USDC) - Live x402 merchant audit
 *   POST /v1/wallet-audit        ($0.05 USDC) - Wallet exposure & EIP-7702 audit
 *   POST /v1/credit-pass         ($1.00 USDC) - 150-credit bearer key (X-TxGuard-Key)
 */

export const DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev";
export const TXGUARD_SIGNER = "0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25";

export class TxGuardClient {
  /**
   * @param {{ baseUrl?: string, apiKey?: string, paymentSignature?: string, timeoutMs?: number }} [opts]
   */
  constructor(opts = {}) {
    this.baseUrl = (opts.baseUrl || DEFAULT_BASE_URL).replace(/\/$/, "");
    this.apiKey = opts.apiKey || process.env.TXGUARD_API_KEY || "";
    this.timeoutMs = opts.timeoutMs || 25000;
  }

  /**
   * @param {string} path
   * @param {Record<string, unknown>} [body]
   * @param {{ paymentSignature?: string, method?: string }} [opts]
   */
  async request(path, body, opts = {}) {
    const headers = {
      "Content-Type": "application/json",
      "Accept": "application/json",
      "User-Agent": "txguard-agent-skills/1.0.0"
    };
    if (this.apiKey) headers["X-TxGuard-Key"] = this.apiKey;
    if (opts.paymentSignature) headers["PAYMENT-SIGNATURE"] = opts.paymentSignature;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(this.baseUrl + path, {
        method: opts.method || (body === undefined ? "GET" : "POST"),
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal
      });
      const text = await res.text();
      let json = null;
      try { json = JSON.parse(text); } catch { /* non-JSON */ }
      return {
        status: res.status,
        ok: res.ok,
        headers: Object.fromEntries(res.headers.entries()),
        data: json ?? text
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // --- Free keyless endpoints ---
  verdict(params) { return this.request("/v1/verdict", params); }
  tokenCheck(params) { return this.request("/v1/token-check", params); }
  addressCheck(params) { return this.request("/v1/address-check", params); }
  typedDataCheck(params) { return this.request("/v1/typed-data-check", params); }
  x402Check(params) { return this.request("/v1/x402-check", params); }
  guard(params) { return this.request("/v1/guard", params); }

  // --- Paid x402 / Credit Pass endpoints ---
  preflight(params, paymentSignature) { return this.request("/v1/preflight", params, { paymentSignature }); }
  tokenVerdict(params, paymentSignature) { return this.request("/v1/token-verdict", params, { paymentSignature }); }
  addressReport(params, paymentSignature) { return this.request("/v1/address-report", params, { paymentSignature }); }
  typedDataReport(params, paymentSignature) { return this.request("/v1/typed-data-report", params, { paymentSignature }); }
  guardReport(params, paymentSignature) { return this.request("/v1/guard-report", params, { paymentSignature }); }
  x402Report(params, paymentSignature) { return this.request("/v1/x402-report", params, { paymentSignature }); }
  walletAudit(params, paymentSignature) { return this.request("/v1/wallet-audit", params, { paymentSignature }); }
  creditPass(paymentSignature) { return this.request("/v1/credit-pass", {}, { paymentSignature }); }

  // --- Discovery & verification ---
  info() { return this.request("/v1/info"); }
  verify(signedPayload) { return this.request("/verify", signedPayload); }
}

export default TxGuardClient;
