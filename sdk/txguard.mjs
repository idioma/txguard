// Zero-dependency TxGuard client SDK (ES module, Node 18+ / browsers / Workers)
// Docs: https://txguard.aiutino-sfida.workers.dev/llms.txt | Source: https://github.com/idioma/txguard
export const DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev";

export class TxGuardBlockedError extends Error {
  constructor(result) {
    super("TxGuard " + (result?.verdict || "BLOCK") + ": " + (result?.reasonCodes || []).join(", "));
    this.name = "TxGuardBlockedError";
    this.verdict = result?.verdict || "BLOCK";
    this.reasonCodes = result?.reasonCodes || [];
    this.result = result;
  }
}

export class TxGuardClient {
  constructor({ baseUrl = DEFAULT_BASE_URL, fetchImpl = globalThis.fetch, paidFetch = null } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetch = fetchImpl;
    this.paidFetch = paidFetch;
  }

  async _postPaid(path, body, { paidFetch, payment, headers = {} } = {}) {
    const f = paidFetch || this.paidFetch || this.fetch;
    const hdrs = { "content-type": "application/json", ...headers };
    if (payment) hdrs["PAYMENT-SIGNATURE"] = typeof payment === "function" ? await payment(path, body) : payment;
    const res = await f(this.baseUrl + path, { method: "POST", headers: hdrs, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({ error: "HTTP " + res.status }));
    if (!res.ok) {
      const err = new Error(data.error || "TxGuard HTTP " + res.status);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async _get(path, headers = {}) {
    const res = await this.fetch(this.baseUrl + path, { method: "GET", headers });
    const data = await res.json().catch(() => ({ error: "HTTP " + res.status }));
    if (!res.ok) {
      const err = new Error(data.error || "TxGuard HTTP " + res.status);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async _post(path, body, headers = {}) {
    const res = await this.fetch(this.baseUrl + path, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({ error: "HTTP " + res.status }));
    if (!res.ok) {
      const err = new Error(data.error || "TxGuard HTTP " + res.status);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  getHealth() {
    return this._get("/health");
  }

  getInfo() {
    return this._get("/v1/info");
  }

  getPricing() {
    return this._get("/v1/pricing");
  }

  checkToken({ chain = "base", token, amountNative }) {
    return this._post("/v1/token-check", { chain, token, ...(amountNative ? { amountNative } : {}) });
  }

  checkTx({ chain = "base", from, to, data = "0x", value = "0", transaction, authorizationList }) {
    return this._post("/v1/verdict", { chain, ...(from ? { from } : {}), ...(to ? { to } : {}), ...(transaction ? { transaction } : { data, value }), ...(authorizationList ? { authorizationList } : {}) });
  }

  checkTypedData({ chain, typedData, signer, expectedSpender, expectedAmount }) {
    return this._post("/v1/typed-data-check", { chain, typedData, signer, expectedSpender, expectedAmount });
  }

  checkX402(payload) {
    return this._post("/v1/x402-check", payload);
  }

  checkAddress({ chain = "base", address }) {
    return this._post("/v1/address-check", { chain, address });
  }

  guardWallet({ chain = "base", tx, from, to, data = "0x", value = "0", token, preset, policy }) {
    const txObj = tx || { from, to, data, value };
    return this._post("/v1/guard", {
      chain,
      tx: txObj,
      ...(token ? { token } : {}),
      ...(preset ? { preset } : {}),
      ...(policy !== undefined ? { policy } : {}),
    });
  }

  batchGuardWallet({ txs, preset, policy }) {
    return this._post("/v1/batch-guard", {
      txs,
      ...(preset ? { preset } : {}),
      ...(policy !== undefined ? { policy } : {}),
    });
  }


  preflightReport(input, opts) { return this._postPaid("/v1/preflight", input, opts); }
  tokenVerdict(input, opts) { return this._postPaid("/v1/token-verdict", input, opts); }
  batchTokenVerdict(input, opts) { return this._postPaid("/v1/batch-token-verdict", input, opts); }
  addressReport(input, opts) { return this._postPaid("/v1/address-report", input, opts); }
  typedDataReport(input, opts) { return this._postPaid("/v1/typed-data-report", input, opts); }
  guardReport(input, opts) { return this._postPaid("/v1/guard-report", input, opts); }
  batchGuardReport(input, opts) { return this._postPaid("/v1/batch-guard-report", input, opts); }
  x402Report(input, opts) { return this._postPaid("/v1/x402-report", input, opts); }

  async guardOrThrow(checkPromise, { blockOnWarn = false } = {}) {
    const result = await checkPromise;
    if (result.verdict === "BLOCK" || (blockOnWarn && result.verdict === "WARN")) {
      throw new TxGuardBlockedError(result);
    }
    return result;
  }
  async guardAndEscalate(input, { kind = "tx", escalateThreshold = 101, paidFetch, payment, blockOnWarn = false } = {}) {
    const free = kind === "token" ? await this.checkToken(input) : kind === "address" ? await this.checkAddress(input) : kind === "typed-data" ? await this.checkTypedData(input) : kind === "guard" ? await this._post("/v1/guard", input) : kind === "batch-guard" ? await this._post("/v1/batch-guard", input) : await this.checkTx(input);
    const score = Number(free?.riskScore ?? free?.score ?? 0);
    const needs = free?.verdict !== "ALLOW" || score >= escalateThreshold;
    const effPaidFetch = paidFetch || this.paidFetch;
    if (!needs || (!effPaidFetch && !payment)) return { escalated: false, free, result: free, verdict: free?.verdict, verdictHash: free?.verdictHash };
    const ep = free?.upgrade?.endpoint;
    if (!ep) return { escalated: false, free, result: free, verdict: free?.verdict, verdictHash: free?.verdictHash };
    const f = effPaidFetch || this.fetch;
    const headers = { "content-type": "application/json" };
    if (payment) headers["PAYMENT-SIGNATURE"] = typeof payment === "function" ? await payment(free.upgrade, input) : payment;
    const r = await f(ep, { method: "POST", headers, body: JSON.stringify(input) });
    if (!r.ok) throw new Error("TxGuard paid escalation HTTP " + r.status);
    const paid = await r.json();
    if (blockOnWarn && paid?.verdict === "WARN") throw new TxGuardBlockedError(paid);
    return { escalated: true, free, paid, result: paid, verdict: paid?.verdict, verdictHash: paid?.verdictHash };
  }
  async escalate(freeResult, body, paidFetch) {
    const ep = freeResult?.upgrade?.endpoint;
    if (!ep) throw new Error("No upgrade.endpoint present on TxGuard response");
    const f = paidFetch || this.paidFetch || this.fetch;
    const r = await f(ep, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error("TxGuard paid escalation HTTP " + r.status);
    return r.json();
  }
}

export function createTxGuard(opts) { return new TxGuardClient(opts); }

export default TxGuardClient;
