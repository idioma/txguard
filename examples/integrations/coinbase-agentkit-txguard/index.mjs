/**
 * Coinbase AgentKit ActionProvider & WalletProvider Firewall for TxGuard.
 *
 * - Free tier by default (keyless, EIP-191 signed verdicts via /v1/verdict, /v1/token-check,
 *   /v1/typed-data-check, /v1/address-check, /v1/guard).
 * - Paid forensic tier automatically enabled when `paidFetch` (e.g. @x402/fetch backed by a
 *   Base USDC wallet) or `apiKey` (TxGuard Credit Pass `txg_...`) is configured.
 * - Works directly in `AgentKit.from({ walletProvider, actionProviders: [txGuardActionProvider()] })`
 *   with zero required runtime dependencies.
 *
 * Live API: https://txguard.aiutino-sfida.workers.dev
 * Docs:     https://txguard.aiutino-sfida.workers.dev/docs
 */

export const DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev";

export const SUPPORTED_CHAIN_IDS = Object.freeze({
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

export const AGENTKIT_NETWORK_MAP = Object.freeze({
  "base-mainnet": "base",
  base: "base",
  "ethereum-mainnet": "ethereum",
  ethereum: "ethereum",
  "arbitrum-mainnet": "arbitrum",
  arbitrum: "arbitrum",
  "optimism-mainnet": "optimism",
  optimism: "optimism",
  "polygon-mainnet": "polygon",
  polygon: "polygon",
  "bsc-mainnet": "bsc",
  bsc: "bsc",
  "avalanche-mainnet": "avalanche",
  avalanche: "avalanche",
  "zksync-mainnet": "zksync",
  zksync: "zksync",
  "linea-mainnet": "linea",
  linea: "linea",
  "scroll-mainnet": "scroll",
  scroll: "scroll",
  "gnosis-mainnet": "gnosis",
  gnosis: "gnosis",
  "unichain-mainnet": "unichain",
  unichain: "unichain",
  "solana-mainnet": "solana",
  solana: "solana",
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
 * Resolve an AgentKit Network object, chainId, or chain slug into a TxGuard chain name.
 * Returns null if unsupported.
 */
export function resolveTxGuardChain(networkOrChain) {
  if (!networkOrChain) return null;
  if (typeof networkOrChain === "number") {
    return SUPPORTED_CHAIN_IDS[networkOrChain] || null;
  }
  if (typeof networkOrChain === "string") {
    const lower = networkOrChain.trim().toLowerCase();
    if (AGENTKIT_NETWORK_MAP[lower]) return AGENTKIT_NETWORK_MAP[lower];
    const asNum = Number(lower);
    if (Number.isInteger(asNum) && SUPPORTED_CHAIN_IDS[asNum]) return SUPPORTED_CHAIN_IDS[asNum];
    return null;
  }
  if (typeof networkOrChain === "object") {
    if (networkOrChain.chainId !== undefined) {
      const byId = resolveTxGuardChain(networkOrChain.chainId);
      if (byId) return byId;
    }
    if (networkOrChain.networkId) {
      const byNet = resolveTxGuardChain(networkOrChain.networkId);
      if (byNet) return byNet;
    }
    if (networkOrChain.protocolFamily === "svm" || networkOrChain.protocolFamily === "solana") {
      return "solana";
    }
  }
  return null;
}

/**
 * Lightweight schema wrapper compatible with both JSON Schema consumers and
 * Zod-like .parse() / .safeParse() validators used by AgentKit extensions.
 */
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

function buildSchemas(z) {
  if (z && typeof z.object === "function") {
    return {
      preflightTx: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (defaults to active wallet network or base)"),
        from: z.string().optional().describe("Sender wallet address (defaults to active wallet address)"),
        to: z.string().describe("Target contract or recipient address"),
        data: z.string().optional().describe("Hex calldata (default 0x)"),
        value: z.string().optional().describe("Native value in wei as decimal or hex string (default 0)"),
        transaction: z.string().optional().describe("Base64 serialized Solana transaction (for chain=solana)"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic report when paidFetch/apiKey is configured"),
      }),
      checkToken: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        token: z.string().describe("ERC-20 contract address or Solana mint address"),
        amountNative: z.string().optional().describe("Optional native test buy amount in wei"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic token report when configured"),
      }),
      checkTypedData: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        typedData: z.record(z.unknown()).describe("Full EIP-712 typedData JSON object (domain, types, primaryType, message)"),
        signer: z.string().optional().describe("Signer wallet address"),
        expectedSpender: z.string().optional().describe("Expected spender address to verify against"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic EIP-712 report when configured"),
      }),
      checkAddress: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        address: z.string().describe("EVM or Solana address/contract to screen"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic address report when configured"),
      }),
      walletGuard: z.object({
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (default base)"),
        from: z.string().optional().describe("Sender wallet address"),
        to: z.string().describe("Target contract or recipient address"),
        data: z.string().optional().describe("Hex calldata (default 0x)"),
        value: z.string().optional().describe("Native value in wei (default 0)"),
        token: z.string().optional().describe("Optional ERC-20 token involved in the tx"),
        preset: z.enum(["default", "strict", "defi", "nft"]).optional().describe("Policy preset"),
        policy: z.union([z.string(), z.record(z.unknown())]).optional().describe("Policy override (e.g. 'strict')"),
        detailed: z.boolean().optional().describe("Request paid x402 forensic guard report when configured"),
      }),
      safeSendTransaction: z.object({
        to: z.string().describe("Target contract or recipient address"),
        data: z.string().optional().describe("Hex calldata (default 0x)"),
        value: z.string().optional().describe("Native value in wei (default 0)"),
        chain: z.enum(SUPPORTED_CHAINS).optional().describe("Target chain (inferred from walletProvider when omitted)"),
        blockOnWarn: z.boolean().optional().describe("Also block WARN verdicts (defaults to provider setting)"),
      }),
    };
  }

  return {
    preflightTx: createSchema(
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
        if (!v.to && !v.transaction) return { success: false, error: "Missing required field: to (or transaction for Solana)" };
        return { success: true, data: v };
      },
    ),
    checkToken: createSchema(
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
    checkTypedData: createSchema(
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
    checkAddress: createSchema(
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
    safeSendTransaction: createSchema(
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
 * Coinbase AgentKit ActionProvider for TxGuard.
 *
 * Implements the AgentKit ActionProvider interface:
 *   - name: string
 *   - actionProviders: ActionProvider[]
 *   - supportsNetwork(network): boolean
 *   - getActions(walletProvider): Action[]
 */
export class TxGuardActionProvider {
  constructor(config = {}) {
    this.name = "txguard";
    this.actionProviders = [];
    this.baseUrl = (config.baseUrl || DEFAULT_BASE_URL).replace(/\/+$/, "");
    this.fetchImpl = config.fetchImpl || globalThis.fetch;
    this.paidFetch = config.paidFetch || null;
    this.apiKey = config.apiKey || null;
    this.defaultChain = config.defaultChain || "base";
    this.blockOnWarn = Boolean(config.blockOnWarn);
    this.policy = config.policy;
    this.usePaidByDefault = config.usePaidByDefault ?? Boolean(this.paidFetch || this.apiKey);
    this.zod = config.zod || null;
    this._schemas = buildSchemas(this.zod);
  }

  /**
   * Returns true for all 12 EVM chains + Solana supported by TxGuard.
   */
  supportsNetwork(network) {
    return resolveTxGuardChain(network) !== null;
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

  _inferChain(walletProvider, explicitChain) {
    if (explicitChain) return resolveTxGuardChain(explicitChain) || explicitChain;
    if (walletProvider && typeof walletProvider.getNetwork === "function") {
      const resolved = resolveTxGuardChain(walletProvider.getNetwork());
      if (resolved) return resolved;
    }
    return this.defaultChain;
  }

  _inferFrom(walletProvider, explicitFrom) {
    if (explicitFrom) return explicitFrom;
    if (walletProvider && typeof walletProvider.getAddress === "function") {
      return walletProvider.getAddress();
    }
    return undefined;
  }

  async preflightTx(walletProvider, args) {
    const parsed = this._schemas.preflightTx.parse(args);
    const chain = this._inferChain(walletProvider, parsed.chain);
    const from = this._inferFrom(walletProvider, parsed.from);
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

  async checkToken(walletProvider, args) {
    const parsed = this._schemas.checkToken.parse(args);
    const chain = this._inferChain(walletProvider, parsed.chain);
    const payload = {
      chain,
      token: parsed.token,
      ...(parsed.amountNative ? { amountNative: String(parsed.amountNative) } : {}),
    };
    return this._callApi("/v1/token-check", "/v1/token-verdict", payload, parsed.detailed);
  }

  async checkTypedData(walletProvider, args) {
    const parsed = this._schemas.checkTypedData.parse(args);
    const chain = this._inferChain(walletProvider, parsed.chain);
    const signer = parsed.signer || this._inferFrom(walletProvider);
    const payload = {
      chain,
      typedData: parsed.typedData,
      ...(signer ? { signer } : {}),
      ...(parsed.expectedSpender ? { expectedSpender: parsed.expectedSpender } : {}),
    };
    return this._callApi("/v1/typed-data-check", "/v1/typed-data-report", payload, parsed.detailed);
  }

  async checkAddress(walletProvider, args) {
    const parsed = this._schemas.checkAddress.parse(args);
    const chain = this._inferChain(walletProvider, parsed.chain);
    return this._callApi("/v1/address-check", "/v1/address-report", { chain, address: parsed.address }, parsed.detailed);
  }

  async walletGuard(walletProvider, args) {
    const parsed = this._schemas.walletGuard.parse(args);
    const chain = this._inferChain(walletProvider, parsed.chain);
    const from = this._inferFrom(walletProvider, parsed.from);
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

  /**
   * Simulates the transaction with TxGuard BEFORE calling walletProvider.sendTransaction.
   * Refuses to sign/broadcast when verdict is BLOCK (or WARN if blockOnWarn is enabled).
   */
  async safeSendTransaction(walletProvider, args) {
    const parsed = this._schemas.safeSendTransaction.parse(args);
    if (!walletProvider || typeof walletProvider.sendTransaction !== "function") {
      throw new Error("txguard_safe_send_transaction requires an AgentKit EvmWalletProvider with sendTransaction()");
    }
    const blockOnWarn = parsed.blockOnWarn ?? this.blockOnWarn;
    const preflight = await this.preflightTx(walletProvider, {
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

    const txReq = {
      to: parsed.to,
      data: parsed.data || "0x",
      ...(parsed.value !== undefined ? { value: BigInt(parsed.value) } : {}),
    };
    const txHash = await walletProvider.sendTransaction(txReq);
    return {
      sent: true,
      blocked: false,
      txHash,
      verdict: preflight.verdict,
      preflight,
    };
  }

  /**
   * Returns AgentKit Action[] definitions ready for AgentKit.from({ actionProviders }).
   */
  getActions(walletProvider) {
    return [
      {
        name: "txguard_preflight_tx",
        description:
          "Simulate an unsigned EVM or Solana transaction on live chain state with TxGuard BEFORE signing. Returns ALLOW, WARN, or BLOCK with reasonCodes, remediation, and an EIP-191 signed attestation. Uses free tier by default and upgrades to x402 USDC forensic report when configured.",
        schema: this._schemas.preflightTx,
        invoke: async (args) => JSON.stringify(await this.preflightTx(walletProvider, args)),
      },
      {
        name: "txguard_check_token",
        description:
          "Screen an ERC-20 or Solana token for honeypots, hidden buy/sell taxes, freeze/mint authority, and rug vectors using TxGuard before buying or swapping.",
        schema: this._schemas.checkToken,
        invoke: async (args) => JSON.stringify(await this.checkToken(walletProvider, args)),
      },
      {
        name: "txguard_check_typed_data",
        description:
          "Screen an EIP-712 typed-data signature (Permit, Permit2, Seaport, SafeTx, EIP-7702) with TxGuard before signing to catch phishing and wallet-drain approvals.",
        schema: this._schemas.checkTypedData,
        invoke: async (args) => JSON.stringify(await this.checkTypedData(walletProvider, args)),
      },
      {
        name: "txguard_check_address",
        description:
          "Screen an EVM or Solana address/contract for risk signals, malicious code patterns, and security flags using TxGuard.",
        schema: this._schemas.checkAddress,
        invoke: async (args) => JSON.stringify(await this.checkAddress(walletProvider, args)),
      },
      {
        name: "txguard_wallet_guard",
        description:
          "Run TxGuard's one-shot agent wallet policy guard combining transaction simulation, optional token honeypot check, and strict policy rules.",
        schema: this._schemas.walletGuard,
        invoke: async (args) => JSON.stringify(await this.walletGuard(walletProvider, args)),
      },
      {
        name: "txguard_safe_send_transaction",
        description:
          "Pre-sign guarded sendTransaction: simulates the transaction on live chain state with TxGuard FIRST, blocks BLOCK verdicts (and WARN when blockOnWarn is true), and only broadcasts via walletProvider.sendTransaction on ALLOW.",
        schema: this._schemas.safeSendTransaction,
        invoke: async (args) => JSON.stringify(await this.safeSendTransaction(walletProvider, args)),
      },
    ];
  }
}

/**
 * Factory function matching Coinbase AgentKit's `xxxActionProvider()` convention.
 */
export function txGuardActionProvider(config = {}) {
  return new TxGuardActionProvider(config);
}

/**
 * Wrap any Coinbase AgentKit EvmWalletProvider so EVERY `sendTransaction()` call
 * (from any ActionProvider — ERC20, Uniswap, Aerodrome, Morpho, etc.) is automatically
 * simulated with TxGuard before signing. Throws TxGuardBlockedError on BLOCK
 * (or WARN when `blockOnWarn: true`).
 */
export function wrapWalletProviderWithTxGuard(walletProvider, config = {}) {
  const provider = new TxGuardActionProvider(config);
  const blockOnWarn = Boolean(config.blockOnWarn);
  const onVerdict = typeof config.onVerdict === "function" ? config.onVerdict : null;

  return new Proxy(walletProvider, {
    get(target, prop, receiver) {
      if (prop === "sendTransaction") {
        return async function guardedSendTransaction(tx) {
          const preflight = await provider.preflightTx(target, {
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
