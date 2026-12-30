/**
 * ElizaOS plugin for TxGuard.
 * Register in your agent's plugins: [txguardPlugin].
 *
 * Free checks are the default. Prepaid reports require both operator settings
 * TXGUARD_API_KEY and TXGUARD_ALLOW_PAID=true. Each plugin instance is limited
 * to TXGUARD_MAX_PAID_CALLS report attempts (default 3).
 */
type Data = Record<string, any>;
type Runtime = { getSetting?: (key: string) => unknown } | null | undefined;
type Message = { content?: Data };
type Callback = (content: Data) => Promise<unknown> | unknown;

const REPORTS: Record<string, { path: string; price: string }> = {
  token: { path: "/v1/token-verdict", price: "0.01" },
  pump: { path: "/v1/pump-check", price: "0.005" },
  tx: { path: "/v1/preflight", price: "0.01" },
  guard: { path: "/v1/guard-report", price: "0.01" },
  address: { path: "/v1/address-report", price: "0.01" },
  typedData: { path: "/v1/typed-data-report", price: "0.01" },
  batchToken: { path: "/v1/batch-token-verdict", price: "0.03" },
};

const CHAINS = ["base", "ethereum", "arbitrum", "optimism", "polygon", "bsc", "avalanche", "linea", "scroll", "zksync", "fantom", "mantle", "solana"];

function env(key: string): string | undefined {
  return typeof process !== "undefined" ? process.env?.[key] : undefined;
}
function setting(runtime: Runtime, key: string): string | undefined {
  const v = runtime?.getSetting?.(key);
  return v !== undefined && v !== null && v !== "" ? String(v) : env(key);
}
function object(v: unknown): Data | null {
  if (typeof v === "string") {
    try { v = JSON.parse(v); } catch { return null; }
  }
  return v && typeof v === "object" && !Array.isArray(v) ? v as Data : null;
}

function readInput(message: Message, options?: Data): Data {
  const content = object(message?.content) || {};
  const text = typeof content.text === "string" ? content.text.trim() : "";
  let parsed: Data = {};
  if (text) {
      const fence = String.fromCharCode(96).repeat(3);
      const fi = text.indexOf(fence);
      const fe = fi >= 0 ? text.indexOf(fence, fi + 3) : -1;
      let fenced: string[] | null = null;
      if (fi >= 0 && fe > fi) {
        let inner = text.slice(fi + 3, fe).trim();
        if (inner.startsWith("json")) inner = inner.slice(4).trim();
        fenced = [text.slice(fi, fe + 3), inner];
      }
    const candidate = fenced ? fenced[1].trim() : text;
    const direct = object(candidate);
    if (direct) parsed = direct;
    else {
      const start = candidate.indexOf("{");
      const end = candidate.lastIndexOf("}");
      const embedded = start >= 0 && end > start ? object(candidate.slice(start, end + 1)) : null;
      if (embedded) parsed = embedded;
      else {
        const evm: string[] = Array.from(new Set<string>(candidate.match(/\b0x[a-fA-F0-9]{40}\b/g) || []));
        const chain = CHAINS.find(c => new RegExp("\\b" + c + "\\b", "i").test(candidate));
        const input: Data = {};
        if (chain) input.chain = chain;
        if (evm.length === 1) input.singleAddress = evm[0];
        else if (evm.length === 0) {
          const sol = Array.from(new Set<string>(candidate.match(/\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g) || []));
          if (sol.length === 1) {
            input.singleAddress = sol[0];
            if (!input.chain) input.chain = "solana";
          }
        }
        parsed = input;
      }
    }
  }
  const params = object(options?.parameters) || {};
  const merged: Data = { ...parsed };
  for (const k of ["chain", "token", "from", "to", "data", "value", "tx", "address", "typedData", "signer", "report", "items", "policy", "preset"]) {
    if (content[k] !== undefined) merged[k] = content[k];
    if (params[k] !== undefined && params[k] !== null && params[k] !== "") merged[k] = params[k];
  }
  return merged;
}

const param = (name: string, description: string, required = false) => ({
  name, description, required, schema: { type: "string" },
});
const chainParam = param("chain", "Blockchain, for example base (default), ethereum, arbitrum or solana");

export interface TxGuardElizaConfig {
  baseUrl?: string;
  apiKey?: string;
  allowPaid?: boolean;
  maxPaidCalls?: number;
  fetch?: typeof fetch;
}

export function createTxGuardElizaPlugin(config: TxGuardElizaConfig = {}) {
  let paidCalls = 0;

  function transaction(c: Data): Data {
    const tx = object(c.tx) || c;
    if (!tx.from || !tx.to) throw new Error("Missing from/to addresses. Provide JSON with from, to, data and value.");
    const out: Data = { from: tx.from, to: tx.to, data: tx.data ?? "0x", value: String(tx.value ?? "0") };
    if (tx.authorizationList !== undefined) out.authorizationList = tx.authorizationList;
    return out;
  }

  function reportBody(kind: string, c: Data): Data {
    const chain = c.chain || "base";
    const require = (k: string) => {
      if (!c[k]) throw new Error("Missing " + k);
      return c[k];
    };
    if (kind === "token" || kind === "pump") return { chain, token: c.token || c.singleAddress || require("token") };
    if (kind === "address") return { chain, address: c.address || c.singleAddress || require("address") };
    if (kind === "tx") return { chain, ...transaction(c) };
    if (kind === "guard") {
      return { chain, tx: transaction(c), ...(c.policy ? { policy: object(c.policy) } : {}), ...(c.preset ? { preset: c.preset } : {}) };
    }
    if (kind === "typedData") {
      const td = object(require("typedData"));
      if (!td) throw new Error("typedData must be a JSON object");
      return { chain, typedData: td, ...(c.signer ? { signer: c.signer } : {}) };
    }
    if (kind === "batchToken") {
      let items = c.items;
      if (typeof items === "string") { try { items = JSON.parse(items); } catch { items = null; } }
      if (!Array.isArray(items) || items.length < 1 || items.length > 5) throw new Error("items must contain 1 to 5 {chain, token} objects");
      return { items };
    }
    throw new Error("Unknown report type. Use " + Object.keys(REPORTS).join(", "));
  }

  async function finish(callback: Callback | undefined, result: Data): Promise<Data> {
    if (callback) await callback({ text: result.text, data: result });
    return result;
  }

  async function execute(
    mode: string, runtime: Runtime, message: Message, state: Data | undefined,
    options: Data | undefined, callback?: Callback
  ): Promise<Data> {
    let paid = false;
    try {
      const c = readInput(message, options);
      const chain = c.chain || "base";
      let path: string;
      let body: Data;
      let report = "";
      if (mode === "token") {
        path = "/v1/token-check";
        body = reportBody("token", c);
      } else if (mode === "tx") {
        path = "/v1/verdict";
        body = { chain, ...transaction(c) };
      } else if (mode === "address") {
        path = "/v1/address-check";
        body = reportBody("address", c);
      } else if (mode === "typedData") {
        path = "/v1/typed-data-check";
        body = reportBody("typedData", c);
      } else {
        report = c.report || (c.items ? "batchToken" : c.typedData ? "typedData" : c.tx || (c.from && c.to) ? "guard" : c.address ? "address" : "token");
        if (!Object.prototype.hasOwnProperty.call(REPORTS, report)) throw new Error("Unknown report type. Use " + Object.keys(REPORTS).join(", "));
        body = reportBody(report, c);
        path = REPORTS[report].path;
        paid = true;
      }
      let base = config.baseUrl || setting(runtime, "TXGUARD_BASE_URL") || "https://txguard.aiutino-sfida.workers.dev";
      while (base.endsWith("/")) base = base.slice(0, -1);
      const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json" };
      if (paid) {
        const key = config.apiKey || setting(runtime, "TXGUARD_API_KEY");
        const allowed = config.allowPaid ?? String(setting(runtime, "TXGUARD_ALLOW_PAID") || "").toLowerCase() === "true";
        const limit = config.maxPaidCalls ?? Number(setting(runtime, "TXGUARD_MAX_PAID_CALLS") || 3);
        const price = REPORTS[report].price;
        if (!key || !allowed || !Number.isInteger(limit) || limit < 0 || paidCalls >= limit) {
          const reason = key && allowed ? "The operator's paid-call limit was reached." : "Paid reports are not enabled by the agent operator.";
          return await finish(callback, {
            success: false, ok: false, paid: false,
            error: reason,
            text: "TxGuard: " + reason + " The report costs " + price + " USDC on Base. Starter Pass: 0.10 USDC for 12 credits.",
            paymentRequired: {
              endpoint: base + path, method: "POST", body, priceUsdc: price, network: "eip155:8453",
              starterPass: { endpoint: base + "/v1/starter-pass", priceUsdc: "0.10", credits: 12 },
            },
          });
        }
        paidCalls++;
        headers["X-TxGuard-Key"] = key;
      }
      const res = await (config.fetch || fetch)(base + path, {
        method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(25000),
      });
      const data: any = await res.json().catch(() => null);
      const verdict = data?.verdict || data?.worstVerdict;
      if (!res.ok || !["ALLOW", "WARN", "BLOCK"].includes(verdict)) {
        throw new Error("TxGuard check failed (HTTP " + res.status + ")." + (paid ? " Payment was not retried." : ""));
      }
      const reasons = Array.isArray(data.reasonCodes) ? data.reasonCodes.join(", ") : "";
      let text = "TxGuard " + verdict + (reasons ? ": " + reasons : "") + ".";
      if (verdict === "BLOCK") text += " DO NOT SIGN OR BROADCAST.";
      if (!paid && data.upgrade?.endpoint) {
        text += " Optional full report: " + data.upgrade.priceUsdc + " USDC at " + data.upgrade.endpoint + ".";
      }
      return await finish(callback, { success: true, ok: true, paid, text, data, result: data });
    } catch (e) {
      const error = e instanceof Error && !/fetch|abort|timeout/i.test(e.name + " " + e.message)
        ? e.message : "TxGuard request failed." + (paid ? " Payment was not retried." : "");
      return await finish(callback, {
        success: false, ok: false, paid: false, error,
        text: "TxGuard ERROR: " + error + " DO NOT SIGN OR BROADCAST without a successful check.",
      });
    }
  }

  const action = (name: string, mode: string, similes: string[], description: string, parameters: ReturnType<typeof param>[]) => ({
    name, similes, description, parameters,
    validate: async () => true,
    handler: (runtime: Runtime, message: Message, state?: Data, options?: Data, callback?: Callback) =>
      execute(mode, runtime, message, state, options, callback),
  });

  return {
    name: "plugin-txguard",
    description: "Pre-sign EVM & Solana transaction simulation, token honeypot screening, and EIP-712 signature firewall powered by TxGuard (free verdicts + x402 USDC forensic reports).",
    actions: [
      action("TXGUARD_CHECK_TOKEN", "token", ["CHECK_TOKEN_SAFETY", "SCAN_HONEYPOT", "VERIFY_TOKEN"],
        "Free: check whether an ERC-20 or Solana token is a honeypot using TxGuard.",
        [param("token", "Token contract or mint address", true), chainParam]),
      action("TXGUARD_CHECK_TX", "tx", ["SIMULATE_TX", "PREFLIGHT_TX", "CHECK_TRANSACTION"],
        "Free: simulate an unsigned EVM/Solana transaction with TxGuard before signing.",
        [param("from", "Sender address", true), param("to", "Recipient or contract address", true),
          param("data", "Hex calldata"), param("value", "Native value in wei"), chainParam]),
      action("TXGUARD_CHECK_ADDRESS", "address", ["CHECK_RECIPIENT_SAFETY"],
        "Free: screen a recipient or contract for phishing and drainer risk.",
        [param("address", "Address to check", true), chainParam]),
      action("TXGUARD_CHECK_TYPED_DATA", "typedData", ["CHECK_PERMIT_SAFETY"],
        "Free: check EIP-712, Permit or Permit2 typed data before signing.",
        [param("typedData", "EIP-712 typed data as a JSON string", true), param("signer", "Signer address"), chainParam]),
      action("TXGUARD_PAID_REPORT", "paid", ["GET_TXGUARD_FORENSIC_REPORT"],
        "Buy a signed TxGuard report with prepaid credits, only if enabled by the operator. token/tx/guard/address/typedData: 0.01 USDC; pump: 0.005; batchToken: 0.03.",
        [param("report", "One of token, pump, tx, guard, address, typedData, batchToken", true),
          param("token", "Token address"), param("address", "Address to inspect"),
          param("from", "Transaction sender"), param("to", "Transaction recipient or contract"),
          param("data", "Hex calldata"), param("value", "Native value in wei"),
          param("typedData", "EIP-712 typed data as a JSON string"), param("signer", "Signer address"),
          param("items", "JSON array of 1 to 5 {chain, token} objects"), chainParam]),
    ],
  };
}

export const txguardPlugin = createTxGuardElizaPlugin();
export default txguardPlugin;
