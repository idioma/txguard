// Zero-dependency TxGuard client SDK (ES module, Node 18+ / browsers / Workers)
// Includes guardViemClient (1-line viem WalletClient firewall), guardX402Fetch (x402 merchant firewall),
// and OpenAI/Anthropic/xAI function-calling tool adapters.
// Docs: https://txguard.aiutino-sfida.workers.dev/llms.txt | Source: https://github.com/idioma/txguard
export const DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev";

export const CHAIN_ID_MAP = Object.freeze({
  1: "ethereum",
  10: "optimism",
  56: "bsc",
  100: "gnosis",
  130: "unichain",
  137: "polygon",
  8453: "base",
  42161: "arbitrum",
  43114: "avalanche",
  324: "zksync",
  59144: "linea",
  534352: "scroll",
});

export class TxGuardBlockedError extends Error {
  constructor(result) {
    super("TxGuard " + (result?.verdict || "BLOCK") + ": " + (result?.reasonCodes || []).join(", "));
    this.name = "TxGuardBlockedError";
    this.verdict = result?.verdict || "BLOCK";
    this.reasonCodes = result?.reasonCodes || [];
    this.remediation = result?.remediation || null;
    this.result = result;
  }
}

export class TxGuardClient {
  constructor({ baseUrl = DEFAULT_BASE_URL, fetchImpl = globalThis.fetch, paidFetch = null, apiKey = null } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetch = fetchImpl;
    this.paidFetch = paidFetch;
    this.apiKey = apiKey;
  }

  async _postPaid(path, body, { paidFetch, payment, apiKey, headers = {} } = {}) {
    const f = paidFetch || this.paidFetch || this.fetch;
    const hdrs = { "content-type": "application/json", ...headers };
    const key = apiKey ?? this.apiKey;
    if (payment) hdrs["PAYMENT-SIGNATURE"] = typeof payment === "function" ? await payment(path, body) : payment;
    else if (key && path !== "/v1/credit-pass") hdrs["X-TxGuard-Key"] = key;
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

  getX402Quickstart() {
    return this._get("/v1/x402-quickstart");
  }

  walletAudit({ address, chain = "base", chains, tokens, spenders, nftCollections }, opts = {}) {
    return this._postPaid("/v1/wallet-audit", { address, chain, ...(chains ? { chains } : {}), ...(tokens ? { tokens } : {}), ...(spenders ? { spenders } : {}), ...(nftCollections ? { nftCollections } : {}) }, opts);
  }

  buyCreditPass({ label, existingKey } = {}, opts = {}) {
    return this._postPaid("/v1/credit-pass", { ...(label ? { label } : {}), ...(existingKey ? { existingKey } : {}) }, opts);
  }

  creditBalance(apiKey = this.apiKey) {
    if (!apiKey) throw new Error("TxGuard creditBalance requires apiKey (txg_...)");
    return this._get("/v1/credit-balance", { "X-TxGuard-Key": apiKey });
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
  pumpCheck(input, opts) { return this._postPaid("/v1/pump-check", input, opts); }
  addressScreen(input, opts) { return this._postPaid("/v1/address-screen", input, opts); }
  safeSwap(input, opts) { return this._postPaid("/v1/safe-swap", input, opts); }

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

  /**
   * Returns OpenAI / xAI / Anthropic-compatible function-calling tool definitions.
   * Dispatch tool calls with client.handleToolCall(name, args, opts).
   */
  openaiTools({ includePaid = true } = {}) {
    const free = [
      {
        type: "function",
        function: {
          name: "txguard_guard",
          description: "Free signed pre-sign Agent Wallet Policy Guard (12 EVM chains + Solana). Simulates unsigned tx, checks approvals & policy, returns ALLOW/WARN/BLOCK.",
          parameters: {
            type: "object",
            properties: {
              chain: { type: "string", description: "Chain name (base, ethereum, arbitrum, optimism, polygon, bsc, avalanche, gnosis, linea, unichain, scroll, zksync, solana)." },
              from: { type: "string", description: "Sender wallet address." },
              to: { type: "string", description: "Target contract or recipient address." },
              data: { type: "string", description: "Hex calldata (default 0x)." },
              value: { type: "string", description: "Native value in wei (decimal or hex)." },
              preset: { type: "string", enum: ["strict", "balanced", "defi-trader"] },
              policy: { type: "object" },
            },
            required: ["from", "to"],
          },
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_token_check",
          description: "Free signed token honeypot & sell-tax check (12 EVM chains + Solana). Simulates buy/sell round-trip.",
          parameters: {
            type: "object",
            properties: {
              chain: { type: "string" },
              token: { type: "string", description: "Token contract/mint address." },
            },
            required: ["token"],
          },
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_typed_data_check",
          description: "Free signed EIP-712 typed-data firewall (Permit, Permit2, Seaport, EIP-3009).",
          parameters: {
            type: "object",
            properties: {
              chain: { type: "string" },
              typedData: { type: "object" },
              signer: { type: "string" },
            },
            required: ["typedData"],
          },
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_x402_check",
          description: "Free signed x402 payment challenge & merchant firewall (audits payTo, USDC asset, EIP-3009 authorization).",
          parameters: {
            type: "object",
            properties: {
              paymentRequired: { type: "object" },
              paymentRequiredHeader: { type: "string" },
              authorization: { type: "object" },
            },
          },
        },
      },
    ];
    if (!includePaid) return free;
    const paid = [
      {
        type: "function",
        function: {
          name: "txguard_guard_report",
          description: "$0.01 USDC (x402, Base). Full forensic Wallet Policy Guard report with USD value-at-risk telemetry, actionable revoke calldata remediation, and EIP-191 signed receipt.",
          parameters: free[0].function.parameters,
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_token_verdict",
          description: "$0.01 USDC (x402, Base). Full forensic token report: buy/sell simulation + GoPlus contract security audit (hidden owner, mintable, proxy, taxes), EIP-191 signed.",
          parameters: free[1].function.parameters,
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_preflight",
          description: "$0.01 USDC (x402, Base). Full pre-sign tx simulation report with asset changes, approvals, USD telemetry, and EIP-191 signed receipt.",
          parameters: {
            type: "object",
            properties: {
              chain: { type: "string" },
              from: { type: "string" },
              to: { type: "string" },
              data: { type: "string" },
              value: { type: "string" },
            },
            required: ["from", "to"],
          },
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_typed_data_report",
          description: "$0.01 USDC (x402, Base). Full forensic EIP-712 report with spender bytecode/proxy inspection and EIP-191 signed receipt.",
          parameters: free[2].function.parameters,
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_address_report",
          description: "$0.01 USDC (x402, Base). Full forensic address/contract report: bytecode, proxy implementation, ERC-20 metadata, owner/paused state, EIP-191 signed.",
          parameters: {
            type: "object",
            properties: {
              chain: { type: "string" },
              address: { type: "string" },
            },
            required: ["address"],
          },
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_x402_report",
          description: "$0.01 USDC (x402, Base). Full forensic x402 merchant report with live on-chain payTo inspection, Bazaar compliance, and EIP-191 signed receipt.",
          parameters: {
            type: "object",
            properties: {
              url: { type: "string" },
              paymentRequired: { type: "object" },
              paymentRequiredHeader: { type: "string" },
              authorization: { type: "object" },
            },
          },
        },
      },
      {
        type: "function",
        function: {
          name: "txguard_wallet_audit",
          description: "0.05 USDC (x402) or 5 credits (X-TxGuard-Key). Multi-chain EVM wallet hygiene & exposure audit: EIP-7702 delegation, native & ERC-20 USD balances, active/unlimited token & NFT approvals, GoPlus address risk signals, and ready-to-sign revoke calldata.",
          parameters: {
            type: "object",
            properties: {
              address: { type: "string", description: "EVM wallet address (0x...)" },
              chain: { type: "string", description: "Primary EVM chain (default: base)" },
              chains: { type: "array", items: { type: "string" }, description: "Up to 4 EVM chains" },
              tokens: { type: "array", items: { type: "string" } },
              spenders: { type: "array", items: { type: "string" } },
              nftCollections: { type: "array", items: { type: "string" } },
            },
            required: ["address"],
          },
        },
      },
    ];
    return [...free, ...paid];
  }

  /**
   * Dispatches an OpenAI / xAI / Anthropic tool call by name.
   */
  handleToolCall(name, rawArgs, opts) {
    const args = typeof rawArgs === "string" ? JSON.parse(rawArgs) : (rawArgs || {});
    switch (name) {
      case "txguard_guard": return this.guardWallet(args);
      case "txguard_token_check": return this.checkToken(args);
      case "txguard_typed_data_check": return this.checkTypedData(args);
      case "txguard_x402_check": return this.checkX402(args);
      case "txguard_guard_report": return this.guardReport(args.tx ? args : { chain: args.chain || "base", tx: { from: args.from, to: args.to, data: args.data || "0x", value: args.value || "0" }, ...(args.preset ? { preset: args.preset } : {}), ...(args.policy !== undefined ? { policy: args.policy } : {}) }, opts);
      case "txguard_token_verdict": return this.tokenVerdict(args, opts);
      case "txguard_preflight": return this.preflightReport(args, opts);
      case "txguard_typed_data_report": return this.typedDataReport(args, opts);
      case "txguard_address_report": return this.addressReport(args, opts);
      case "txguard_x402_report": return this.x402Report(args, opts);
      case "txguard_wallet_audit": return this.walletAudit(args, opts);
      default: throw new Error("Unknown TxGuard tool: " + name);
    }
  }

  /**
   * Returns a Vercel AI SDK (ai) compatible tools map ({ [name]: { description, parameters, execute } }).
   * Zero dependencies; spread directly into generateText({ tools: { ...txguard.vercelAiTools() } }).
   */
  vercelAiTools({ includePaid = true, paidFetch, payment } = {}) {
    const opts = { ...(paidFetch ? { paidFetch } : {}), ...(payment ? { payment } : {}) };
    const out = {};
    for (const t of this.openaiTools({ includePaid })) {
      const name = t.function.name;
      out[name] = {
        description: t.function.description,
        parameters: t.function.parameters,
        execute: (args) => this.handleToolCall(name, args, opts),
      };
    }
    return out;
  }
}

function resolveViemChain(args, walletClient, fallback = "base") {
  const id = Number(args?.chain?.id ?? args?.domain?.chainId ?? walletClient?.chain?.id);
  if (Number.isFinite(id) && CHAIN_ID_MAP[id]) return CHAIN_ID_MAP[id];
  return fallback;
}

function resolveViemAccount(args, walletClient) {
  const a = args?.account ?? walletClient?.account;
  return typeof a === "string" ? a : a?.address;
}

function normalizeWei(v) {
  if (v === undefined || v === null) return "0";
  return typeof v === "bigint" ? v.toString(10) : String(v);
}

/**
 * 1-line pre-sign firewall wrapper for any viem WalletClient (Coinbase AgentKit, ElizaOS, GOAT, custom agents).
 * Intercepts sendTransaction, signTransaction, and signTypedData before signing.
 * When paidFetch (e.g. @x402/fetch wrapFetchWithPayment) is supplied, paid defaults to "always" ($0.01 USDC/call
 * on Base for full forensic receipt + USD telemetry + remediation calldata).
 */
export function guardViemClient(walletClient, options = {}) {
  const client = options.client instanceof TxGuardClient
    ? options.client
    : new TxGuardClient({
        baseUrl: options.baseUrl || DEFAULT_BASE_URL,
        fetchImpl: options.fetchImpl || globalThis.fetch,
        paidFetch: options.paidFetch || null,
        apiKey: options.apiKey || null,
      });
  const paidMode = options.paid || (client.paidFetch || client.apiKey || options.apiKey || options.payment ? "always" : "never");
  const blockOnWarn = Boolean(options.blockOnWarn);
  const escalateThreshold = options.escalateThreshold ?? 40;
  const preset = options.preset;
  const policy = options.policy;
  const onReceipt = typeof options.onReceipt === "function" ? options.onReceipt : null;
  const paidOpts = { ...(options.paidFetch ? { paidFetch: options.paidFetch } : {}), ...(options.apiKey ? { apiKey: options.apiKey } : {}), ...(options.payment ? { payment: options.payment } : {}) };

  async function enforceVerdict(result, ctx) {
    if (onReceipt) await onReceipt(result, ctx);
    if (result?.verdict === "BLOCK" || (blockOnWarn && result?.verdict === "WARN")) {
      throw new TxGuardBlockedError(result);
    }
    return result;
  }

  async function checkTxArgs(method, args) {
    const chain = resolveViemChain(args, walletClient, options.chain || "base");
    const from = resolveViemAccount(args, walletClient) || args?.from;
    const payload = {
      chain,
      tx: {
        ...(from ? { from } : {}),
        to: args?.to,
        data: args?.data || "0x",
        value: normalizeWei(args?.value),
      },
      ...(preset ? { preset } : {}),
      ...(policy !== undefined ? { policy } : {}),
    };
    let result;
    if (paidMode === "always") {
      result = await client.guardReport(payload, paidOpts);
    } else if (paidMode === "escalate") {
      const esc = await client.guardAndEscalate(payload, { kind: "guard", escalateThreshold, ...paidOpts, blockOnWarn: false });
      result = esc.result;
    } else {
      result = await client.guardWallet(payload);
    }
    return enforceVerdict(result, { method, args, chain });
  }

  async function checkTypedDataArgs(args) {
    const chain = resolveViemChain(args, walletClient, options.chain || "base");
    const signer = resolveViemAccount(args, walletClient);
    const payload = {
      chain,
      typedData: {
        domain: args?.domain || {},
        types: args?.types || {},
        primaryType: args?.primaryType,
        message: args?.message || {},
      },
      ...(signer ? { signer } : {}),
    };
    let result;
    if (paidMode === "always") {
      result = await client.typedDataReport(payload, paidOpts);
    } else if (paidMode === "escalate") {
      const esc = await client.guardAndEscalate(payload, { kind: "typed-data", escalateThreshold, ...paidOpts, blockOnWarn: false });
      result = esc.result;
    } else {
      result = await client.checkTypedData(payload);
    }
    return enforceVerdict(result, { method: "signTypedData", args, chain });
  }

  return new Proxy(walletClient, {
    get(target, prop, receiver) {
      if (prop === "sendTransaction" || prop === "signTransaction") {
        const orig = target[prop];
        if (typeof orig !== "function") return orig;
        return async (args, ...rest) => {
          await checkTxArgs(String(prop), args || {});
          return orig.call(target, args, ...rest);
        };
      }
      if (prop === "signTypedData") {
        const orig = target[prop];
        if (typeof orig !== "function") return orig;
        return async (args, ...rest) => {
          await checkTypedDataArgs(args || {});
          return orig.call(target, args, ...rest);
        };
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
}

/**
 * 1-line x402 payment firewall wrapper around @x402/fetch (or any paying fetch).
 * Before allowing innerPaidFetch to sign an EIP-3009 USDC transfer for a third-party HTTP 402 merchant,
 * probes the 402 challenge and audits payTo / asset / terms via TxGuard (/v1/x402-check or paid /v1/x402-report).
 * Blocks spoofed/malicious x402 merchants before the agent signs any payment.
 */
export function guardX402Fetch(innerPaidFetch, options = {}) {
  const probeFetch = options.probeFetch || globalThis.fetch;
  const client = options.client instanceof TxGuardClient
    ? options.client
    : new TxGuardClient({
        baseUrl: options.baseUrl || DEFAULT_BASE_URL,
        fetchImpl: probeFetch,
        paidFetch: options.txguardPaidFetch || null,
      });
  const paid = options.paid ?? Boolean(client.paidFetch || options.payment);
  const blockOnWarn = Boolean(options.blockOnWarn);
  const onReceipt = typeof options.onReceipt === "function" ? options.onReceipt : null;
  const paidOpts = { ...(options.txguardPaidFetch ? { paidFetch: options.txguardPaidFetch } : {}), ...(options.payment ? { payment: options.payment } : {}) };

  return async function guardedX402Fetch(input, init) {
    const url = typeof input === "string" ? input : (input instanceof URL ? input.toString() : input?.url || "");
    if (url.startsWith(client.baseUrl)) {
      return innerPaidFetch(input, init);
    }
    const probeRes = await probeFetch(input, init);
    if (probeRes.status !== 402) return probeRes;

    const header = probeRes.headers?.get?.("payment-required") || probeRes.headers?.get?.("x-payment-required") || null;
    let bodyJson = null;
    if (!header) {
      try { bodyJson = await probeRes.clone().json(); } catch { bodyJson = null; }
    }
    const auditPayload = header
      ? { paymentRequiredHeader: header }
      : (bodyJson?.accepts ? { paymentRequired: bodyJson } : { url });

    const audit = paid
      ? await client.x402Report(auditPayload, paidOpts)
      : await client.checkX402(auditPayload);

    if (onReceipt) await onReceipt(audit, { url, status: 402 });
    if (audit?.verdict === "BLOCK" || (blockOnWarn && audit?.verdict === "WARN")) {
      throw new TxGuardBlockedError(audit);
    }
    return innerPaidFetch(input, init);
  };
}

/**
 * Returns Coinbase AgentKit-compatible action descriptors ({ name, description, schema, invoke })
 * for drop-in registration into @coinbase/agentkit agents.
 */
export function createAgentKitActions(clientOrOptions = {}, { includePaid = true, paidFetch, payment } = {}) {
  const client = clientOrOptions instanceof TxGuardClient ? clientOrOptions : new TxGuardClient(clientOrOptions);
  const opts = { ...(paidFetch ? { paidFetch } : {}), ...(payment ? { payment } : {}) };
  return client.openaiTools({ includePaid }).map((t) => ({
    name: t.function.name,
    description: t.function.description,
    schema: t.function.parameters,
    invoke: (args) => client.handleToolCall(t.function.name, args, opts),
  }));
}

export function createTxGuard(opts) { return new TxGuardClient(opts); }

export default TxGuardClient;
