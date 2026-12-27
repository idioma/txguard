/**
 * GOAT SDK (@goat-sdk/core) Plugin & WalletClient Firewall for TxGuard.
 *
 * Compatible with every GOAT framework adapter:
 *   - @goat-sdk/adapter-vercel-ai
 *   - @goat-sdk/adapter-langchain
 *   - @goat-sdk/adapter-eliza
 *   - @goat-sdk/adapter-model-context-protocol
 *
 * - Free tier by default (keyless, EIP-191 signed verdicts via /v1/verdict, /v1/token-check,
 *   /v1/typed-data-check, /v1/address-check, /v1/guard).
 * - Paid forensic tier automatically enabled when `paidFetch` (e.g. @x402/fetch backed by a
 *   Base USDC wallet) or `apiKey` (TxGuard Credit Pass `txg_...`) is configured.
 * - Zero required runtime dependencies.
 *
 * Live API: https://txguard.aiutino-sfida.workers.dev
 * Docs:     https://txguard.aiutino-sfida.workers.dev/docs
 */

export const DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev";

export const SUPPORTED_EVM_CHAIN_IDS = Object.freeze({
  1: "ethereum",
  10: "optimism",
  56: "bsc",
  100: "gnosis",
  130: "unichain",
  137: "polygon",
  324: "zksync",
  8453: "base",
  42161: "arbitrum",
  43114: "avalanche",
  59144: "linea",
  534352: "scroll",
});

export const SUPPORTED_CHAINS = Object.freeze([
  "base",
  "ethereum",
  "arbitrum",
  "optimism",
  "polygon",
  "bsc",
  "avalanche",
  "zksync",
  "linea",
  "scroll",
  "gnosis",
  "unichain",
  "solana",
]);

export class TxGuardBlockedError extends Error {
  constructor(result) {
    const verdict = result?.verdict || "BLOCK";
    const codes = Array.isArray(result?.reasonCodes) ? result.reasonCodes : [];
    super(`TxGuard ${verdict}: ${codes.join(", ") || "transaction rejected"}`);
    this.name = "TxGuardBlockedError";
    this.verdict = verdict;
    this.reasonCodes = codes;
    this.remediation = result?.remediation || null;
    this.result = result;
  }
}

/**
 * Resolve a GOAT Chain object ({ type: "evm", id: 8453 } or { type: "solana" })
 * or chain slug/id into a TxGuard chain name. Returns null if unsupported.
 */
export function resolveGoatChain(chain) {
  if (!chain) return null;
  if (typeof chain === "number") return SUPPORTED_EVM_CHAIN_IDS[chain] || null;
  if (typeof chain === "string") {
    const lower = chain.trim().toLowerCase();
    if (SUPPORTED_CHAINS.includes(lower)) return lower;
    const asNum = Number(lower);
    if (Number.isInteger(asNum) && SUPPORTED_EVM_CHAIN_IDS[asNum]) return SUPPORTED_EVM_CHAIN_IDS[asNum];
    return null;
  }
  if (typeof chain === "object") {
    if (chain.type === "solana") return "solana";
    if (chain.type === "evm" && chain.id !== undefined) {
      return SUPPORTED_EVM_CHAIN_IDS[Number(chain.id)] || null;
    }
    if (chain.id !== undefined) {
      return SUPPORTED_EVM_CHAIN_IDS[Number(chain.id)] || null;
    }
  }
  return null;
}

function createSchema(jsonSchema, validateFn) {
  return {
    ...jsonSchema,
    parse(input) {
      const res = validateFn(input);
      if (!res.success) throw new Error(res.error);
      return res.data;
    },
    safeParse(input) {
      return validateFn(input);
    },
  };
}

function buildParameters(z) {
  if (z && typeof z.object === "function") {
    return {
      preflight: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (defaults to active wallet chain or base)"),
        from: z.string().optional().describe("Sender address (defaults to active GOAT wallet address)"),
        to: z.string().describe("Target contract or recipient address"),
        data: z.string().optional().describe("Hex calldata (default 0x)"),
        value: z.string().optional().describe("Native value in wei (default 0)"),
        transaction: z.string().optional().describe("Base64 serialized Solana transaction (for chain=solana)"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic report when configured"),
      }),
      token: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        token: z.string().describe("ERC-20 contract address or Solana mint"),
        amountNative: z.string().optional().describe("Optional native test buy amount in wei"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic token report when configured"),
      }),
      typedData: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        typedData: z.record(z.unknown()).describe("Full EIP-712 typedData JSON object"),
        signer: z.string().optional().describe("Signer address"),
        expectedSpender: z.string().optional().describe("Expected spender address"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic report when configured"),
      }),
      address: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        address: z.string().describe("EVM or Solana address/contract to screen"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic report when configured"),
      }),
      walletGuard: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        from: z.string().optional().describe("Sender address"),
        to: z.string().describe("Target contract or recipient address"),
        data: z.string().optional().describe("Hex calldata (default 0x)"),
        value: z.string().optional().describe("Native value in wei (default 0)"),
        token: z.string().optional().describe("Optional ERC-20 token address"),
        preset: z.enum(["default", "strict", "defi", "nft"]).optional().describe("Policy preset"),
        policy: z.union([z.string(), z.record(z.unknown())]).optional().describe("Policy override (e.g. 'strict')"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic guard report when configured"),
      }),
      guardSend: z.object({
        to: z.string().describe("Target contract or recipient address"),
        data: z.string().optional().describe("Hex calldata (default 0x)"),
        value: z.string().optional().describe("Native value in wei (default 0)"),
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (defaults to walletClient chain)"),
        blockOnWarn: z.boolean().optional().describe("Also block WARN verdicts"),
      }),
    };
  }

  return {
    preflight: createSchema(
      {
        type: "object",
        properties: {
          chain: { type: "string", enum: [...SUPPORTED_CHAINS] },
          from: { type: "string" },
          to: { type: "string" },
          data: { type: "string" },
          value: { type: "string" },
          transaction: { type: "string" },
          detailed: { type: "boolean" },
        },
        required: ["to"],
      },
      (v) => {
        if (!v || typeof v !== "object") return { success: false, error: "Expected object" };
        if (!v.to && !v.transaction) return { success: false, error: "Missing required field: to (or transaction)" };
        return { success: true, data: v };
      },
    ),
    token: createSchema(
      {
        type: "object",
        properties: {
          chain: { type: "string", enum: [...SUPPORTED_CHAINS] },
          token: { type: "string" },
          amountNative: { type: "string" },
          detailed: { type: "boolean" },
        },
        required: ["token"],
      },
      (v) => {
        if (!v || typeof v !== "object" || typeof v.token !== "string" || !v.token.trim()) {
          return { success: false, error: "Missing required field: token" };
        }
        return { success: true, data: v };
      },
    ),
    typedData: createSchema(
      {
        type: "object",
        properties: {
          chain: { type: "string", enum: [...SUPPORTED_CHAINS] },
          typedData: { type: "object" },
          signer: { type: "string" },
          expectedSpender: { type: "string" },
          detailed: { type: "boolean" },
        },
        required: ["typedData"],
      },
      (v) => {
        if (!v || typeof v !== "object" || !v.typedData || typeof v.typedData !== "object") {
          return { success: false, error: "Missing required object field: typedData" };
        }
        return { success: true, data: v };
      },
    ),
    address: createSchema(
      {
        type: "object",
        properties: {
          chain: { type: "string", enum: [...SUPPORTED_CHAINS] },
          address: { type: "string" },
          detailed: { type: "boolean" },
        },
        required: ["address"],
      },
      (v) => {
        if (!v || typeof v !== "object" || typeof v.address !== "string" || !v.address.trim()) {
          return { success: false, error: "Missing required field: address" };
        }
        return { success: true, data: v };
      },
    ),
    walletGuard: createSchema(
      {
        type: "object",
        properties: {
          chain: { type: "string", enum: [...SUPPORTED_CHAINS] },
          from: { type: "string" },
          to: { type: "string" },
          data: { type: "string" },
          value: { type: "string" },
          token: { type: "string" },
          preset: { type: "string" },
          policy: {},
          detailed: { type: "boolean" },
        },
        required: ["to"],
      },
      (v) => {
        if (!v || typeof v !== "object" || typeof v.to !== "string" || !v.to.trim()) {
          return { success: false, error: "Missing required field: to" };
        }
        return { success: true, data: v };
      },
    ),
    guardSend: createSchema(
      {
        type: "object",
        properties: {
          to: { type: "string" },
          data: { type: "string" },
          value: { type: "string" },
          chain: { type: "string", enum: [...SUPPORTED_CHAINS] },
          blockOnWarn: { type: "boolean" },
        },
        required: ["to"],
      },
      (v) => {
        if (!v || typeof v !== "object" || typeof v.to !== "string" || !v.to.trim()) {
          return { success: false, error: "Missing required field: to" };
        }
        return { success: true, data: v };
      },
    ),
  };
}

/**
 * GOAT SDK PluginBase-compatible plugin for TxGuard.
 *
 * Implements:
 *   - name: "txguard"
 *   - toolProviders: object[]
 *   - supportsChain(chain): boolean
 *   - getTools(walletClient): ToolBase[]
 */
export class TxGuardPlugin {
  constructor(options = {}) {
    this.name = "txguard";
    this.toolProviders = [];
    this.baseUrl = (options.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
    this.paidFetch = options.paidFetch || null;
    this.apiKey = options.apiKey || null;
    this.defaultChain = options.defaultChain || "base";
    this.blockOnWarn = Boolean(options.blockOnWarn);
    this.policy = options.policy;
    this.usePaidByDefault = options.usePaidByDefault ?? Boolean(this.paidFetch || this.apiKey);
    this.zod = options.zod || null;
    this._params = buildParameters(this.zod);
  }

  /**
   * GOAT PluginBase.supportsChain(chain) — returns true for all 12 EVM chains + Solana.
   */
  supportsChain(chain) {
    return resolveGoatChain(chain) !== null;
  }

  _hasPaidTransport() {
    return Boolean(this.paidFetch || this.apiKey);
  }

  _shouldUsePaid(detailed) {
    if (detailed === false) return false;
    if (detailed === true) return this._hasPaidTransport();
    return this.usePaidByDefault && this._hasPaidTransport();
  }

  async _callApi(freePath, paidPath, body, detailed) {
    const paid = this._shouldUsePaid(detailed);
    const path = paid ? paidPath : freePath;
    const fn = paid && this.paidFetch ? this.paidFetch : this.fetchImpl;
    const headers = { "content-type": "application/json" };
    if (paid && this.apiKey) headers["X-TxGuard-Key"] = this.apiKey;

    const res = await fn(this.baseUrl + path, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
    if (!res.ok) {
      const err = new Error(data.error || `TxGuard HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return { tier: paid ? "paid" : "free", endpoint: path, ...data };
  }

  _inferChain(walletClient, explicitChain) {
    if (explicitChain) return resolveGoatChain(explicitChain) || explicitChain;
    if (walletClient && typeof walletClient.getChain === "function") {
      const resolved = resolveGoatChain(walletClient.getChain());
      if (resolved) return resolved;
    }
    return this.defaultChain;
  }

  _inferFrom(walletClient, explicitFrom) {
    if (explicitFrom) return explicitFrom;
    if (walletClient && typeof walletClient.getAddress === "function") {
      return walletClient.getAddress();
    }
    return undefined;
  }

  async preflightTransaction(walletClient, args) {
    const parsed = this._params.preflight.parse(args);
    const chain = this._inferChain(walletClient, parsed.chain);
    const from = this._inferFrom(walletClient, parsed.from);
    const payload = parsed.transaction
      ? { chain, transaction: parsed.transaction }
      : {
          chain,
          ...(from ? { from } : {}),
          to: parsed.to,
          data: parsed.data || "0x",
          value: parsed.value !== undefined ? String(parsed.value) : "0",
        };
    return this._callApi("/v1/verdict", "/v1/preflight", payload, parsed.detailed);
  }

  async checkToken(walletClient, args) {
    const parsed = this._params.token.parse(args);
    const chain = this._inferChain(walletClient, parsed.chain);
    const payload = {
      chain,
      token: parsed.token,
      ...(parsed.amountNative ? { amountNative: String(parsed.amountNative) } : {}),
    };
    return this._callApi("/v1/token-check", "/v1/token-verdict", payload, parsed.detailed);
  }

  async checkTypedData(walletClient, args) {
    const parsed = this._params.typedData.parse(args);
    const chain = this._inferChain(walletClient, parsed.chain);
    const signer = parsed.signer || this._inferFrom(walletClient);
    const payload = {
      chain,
      typedData: parsed.typedData,
      ...(signer ? { signer } : {}),
      ...(parsed.expectedSpender ? { expectedSpender: parsed.expectedSpender } : {}),
    };
    return this._callApi("/v1/typed-data-check", "/v1/typed-data-report", payload, parsed.detailed);
  }

  async checkAddress(walletClient, args) {
    const parsed = this._params.address.parse(args);
    const chain = this._inferChain(walletClient, parsed.chain);
    return this._callApi("/v1/address-check", "/v1/address-report", { chain, address: parsed.address }, parsed.detailed);
  }

  async walletGuard(walletClient, args) {
    const parsed = this._params.walletGuard.parse(args);
    const chain = this._inferChain(walletClient, parsed.chain);
    const from = this._inferFrom(walletClient, parsed.from);
    const policy = parsed.policy !== undefined ? parsed.policy : this.policy;
    const payload = {
      chain,
      tx: {
        ...(from ? { from } : {}),
        to: parsed.to,
        data: parsed.data || "0x",
        value: parsed.value !== undefined ? String(parsed.value) : "0",
      },
      ...(parsed.token ? { token: parsed.token } : {}),
      ...(parsed.preset ? { preset: parsed.preset } : {}),
      ...(policy !== undefined ? { policy } : {}),
    };
    return this._callApi("/v1/guard", "/v1/guard-report", payload, parsed.detailed);
  }

  async guardSendTransaction(walletClient, args) {
    const parsed = this._params.guardSend.parse(args);
    if (!walletClient || typeof walletClient.sendTransaction !== "function") {
      throw new Error("txguard_guard_send_transaction requires a GOAT EVMWalletClient with sendTransaction()");
    }
    const blockOnWarn = parsed.blockOnWarn ?? this.blockOnWarn;
    const preflight = await this.preflightTransaction(walletClient, {
      chain: parsed.chain,
      to: parsed.to,
      data: parsed.data || "0x",
      value: parsed.value !== undefined ? String(parsed.value) : "0",
    });

    if (preflight.verdict === "BLOCK" || (blockOnWarn && preflight.verdict === "WARN")) {
      return {
        sent: false,
        blocked: true,
        verdict: preflight.verdict,
        reasonCodes: preflight.reasonCodes || [],
        remediation: preflight.remediation || null,
        preflight,
      };
    }

    const receipt = await walletClient.sendTransaction({
      to: parsed.to,
      data: parsed.data || "0x",
      ...(parsed.value !== undefined ? { value: BigInt(parsed.value) } : {}),
    });
    return {
      sent: true,
      blocked: false,
      hash: typeof receipt === "string" ? receipt : receipt?.hash,
      receipt,
      verdict: preflight.verdict,
      preflight,
    };
  }

  /**
   * GOAT PluginBase.getTools(walletClient) — returns ToolBase[] ready for getOnChainTools().
   */
  getTools(walletClient) {
    return [
      {
        name: "txguard_preflight_transaction",
        description:
          "Simulate an unsigned EVM or Solana transaction on live chain state with TxGuard BEFORE signing. Returns ALLOW, WARN, or BLOCK with reasonCodes and EIP-191 attestation. Free tier by default; uses x402 USDC forensic report when paidFetch/apiKey is configured.",
        parameters: this._params.preflight,
        execute: (params) => this.preflightTransaction(walletClient, params),
      },
      {
        name: "txguard_check_token",
        description:
          "Check an ERC-20 or Solana token for honeypots, hidden buy/sell taxes, and dangerous admin authorities with TxGuard before swapping.",
        parameters: this._params.token,
        execute: (params) => this.checkToken(walletClient, params),
      },
      {
        name: "txguard_check_typed_data",
        description:
          "Screen an EIP-712 typed-data signature (Permit, Permit2, Seaport, SafeTx, EIP-7702) with TxGuard before signing.",
        parameters: this._params.typedData,
        execute: (params) => this.checkTypedData(walletClient, params),
      },
      {
        name: "txguard_check_address",
        description:
          "Screen an EVM or Solana address or contract for risk signals and malicious bytecode patterns with TxGuard.",
        parameters: this._params.address,
        execute: (params) => this.checkAddress(walletClient, params),
      },
      {
        name: "txguard_wallet_guard",
        description:
          "Run TxGuard's one-shot agent wallet policy guard combining tx simulation, optional token check, and strict policy rules.",
        parameters: this._params.walletGuard,
        execute: (params) => this.walletGuard(walletClient, params),
      },
      {
        name: "txguard_guard_send_transaction",
        description:
          "Pre-sign gated sendTransaction for GOAT EVMWalletClient: runs TxGuard preflight FIRST, blocks BLOCK verdicts (and WARN when blockOnWarn is true), and broadcasts only on ALLOW.",
        parameters: this._params.guardSend,
        execute: (params) => this.guardSendTransaction(walletClient, params),
      },
    ];
  }
}

/**
 * GOAT SDK plugin factory — pass directly into `getOnChainTools({ wallet, plugins: [txguard()] })`.
 */
export function txguard(options = {}) {
  return new TxGuardPlugin(options);
}

/**
 * Wrap any GOAT EVMWalletClient so EVERY `sendTransaction()` call from ANY GOAT plugin
 * (Uniswap, 1inch, ERC-20, Aerodrome, etc.) is automatically screened by TxGuard before signing.
 * Throws TxGuardBlockedError on BLOCK (or WARN when `blockOnWarn: true`).
 */
export function guardGoatWalletClient(walletClient, options = {}) {
  const plugin = new TxGuardPlugin(options);
  const blockOnWarn = Boolean(options.blockOnWarn);
  const onVerdict = typeof options.onVerdict === "function" ? options.onVerdict : null;

  return new Proxy(walletClient, {
    get(target, prop, receiver) {
      if (prop === "sendTransaction") {
        return async function guardedSendTransaction(tx) {
          const preflight = await plugin.preflightTransaction(target, {
            to: tx.to,
            data: tx.data || "0x",
            value: tx.value !== undefined ? String(tx.value) : "0",
          });
          if (onVerdict) onVerdict(preflight, tx);
          if (preflight.verdict === "BLOCK" || (blockOnWarn && preflight.verdict === "WARN")) {
            throw new TxGuardBlockedError(preflight);
          }
          return target.sendTransaction(tx);
        };
      }
      const val = Reflect.get(target, prop, receiver);
      return typeof val === "function" ? val.bind(target) : val;
    },
  });
}
