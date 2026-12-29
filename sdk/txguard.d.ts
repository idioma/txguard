export const DEFAULT_BASE_URL: string;

export const CHAIN_ID_MAP: Readonly<Record<number, Chain>>;

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export type Chain = "base" | "ethereum" | "eth" | "arbitrum" | "optimism" | "polygon" | "bsc" | "avalanche" | "avax" | "gnosis" | "xdai" | "linea" | "unichain" | "solana" | (string & {});

export interface ContractSecurity {
  source: "goplus";
  chainId: number;
  token: string;
  isOpenSource: boolean | null;
  isProxy: boolean | null;
  isMintable: boolean | null;
  hiddenOwner: boolean | null;
  canTakeBackOwnership: boolean | null;
  ownerChangeBalance: boolean | null;
  buyTaxPct: number | null;
  sellTaxPct: number | null;
  holderCount: number | null;
  flags: string[];
  warnings: Array<{ level: string; code: string; message: string }>;
  riskLevel?: "LOW" | "MEDIUM" | "HIGH";
  [key: string]: unknown;
}

export interface RemediationCalldata {
  to: string;
  data: string;
  value: string;
  chainId: number | null;
}

export interface Remediation {
  action: "PROCEED" | "REVOKE_OR_CAP_APPROVAL" | "REVOKE_OPERATOR" | "SET_SLIPPAGE_PROTECTION" | "ABORT_TRANSACTION" | "REVIEW_BEFORE_SIGNING";
  summary: string;
  revokeCalldata?: RemediationCalldata;
  guidance?: string;
  reason?: string;
  [key: string]: unknown;
}

export interface TxGuardResult {
  /** Paid /v1/token-verdict (and batch items): GoPlus contract security audit, signed in the receipt. */
  contractSecurity?: ContractSecurity | null;
  /** Paid /v1/guard-report and /v1/batch-guard-report: actionable remediation, signed in the receipt. */
  remediation?: Remediation;
  verdict: Verdict;
  findings?: number;
  reasonCodes?: string[];
  reasons?: string[];
  riskScore?: number;
  verdictHash?: string;
  chain?: string | null;
  chainId?: number | null;
  service?: string;
  signature?: Record<string, unknown>;
  [key: string]: unknown;
}

export class TxGuardBlockedError extends Error {
  verdict: Verdict;
  reasonCodes: string[];
  remediation: Remediation | null;
  result: TxGuardResult;
  constructor(result: TxGuardResult);
}

export interface WalletPolicy {
  maxValueWei?: string;
  maxApprovalWei?: string;
  allowUnlimitedApproval?: boolean;
  allowUnverifiedTarget?: boolean;
  allowedTargets?: string[];
  blockedTargets?: string[];
  requireKnownProtocol?: boolean;
  allowedSelectors?: string[];
  blockedSelectors?: string[];
  [key: string]: unknown;
}

export interface OpenAIFunctionTool {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface TxGuardPaymentSigner {
  address?: string;
  account?: string | { address: string };
  signTypedData?(typedData: any): Promise<string>;
  request?(args: { method: string; params?: any[] }): Promise<any>;
}
export interface TxGuardSpending {
  authorizedUsdc: string;
  maxPerCallUsdc: string;
  maxTotalUsdc: string;
  remainingUsdc: string;
  signedPayments: number;
}
export interface TxGuardPaymentLimits {
  /** Maximum USDC authorized for one payment. Default: 0.10. */
  maxPerCallUsdc?: string | number;
  /** Maximum cumulative USDC authorized by this client. Default: 1.00. */
  maxTotalUsdc?: string | number;
  /** Required for self-hosted deployments; pinned automatically for the hosted service. */
  payTo?: string | null;
  address?: string | null;
  onPayment?: ((payment: { path: string; amountUsdc: string; totalAuthorizedUsdc: string }) => void | Promise<void>) | null;
}
export interface TxGuardX402 {
  createPayment(required: Record<string, any>, expectedPath: string): Promise<Record<string, any>>;
  fetch: typeof fetch;
  getSpending(): TxGuardSpending;
}
export declare function createTxGuardX402(options: TxGuardPaymentLimits & { signer: TxGuardPaymentSigner; baseUrl?: string; fetchImpl?: typeof fetch }): TxGuardX402;
export declare class TxGuardPaymentError extends Error { code: string; }
export declare const TXGUARD_BASE_USDC: string;
export declare const TXGUARD_HOSTED_PAY_TO: string;
export declare const TXGUARD_MCP_PAID_PATHS: Readonly<Record<string, string>>;

export class TxGuardClient {
  baseUrl: string;
  paidFetch: typeof fetch | null;
  constructor(options?: { baseUrl?: string; fetchImpl?: typeof fetch; paidFetch?: typeof fetch | null; apiKey?: string | null; signer?: TxGuardPaymentSigner | null; paymentLimits?: TxGuardPaymentLimits; prepaid?: "starter" | false | null; onCreditPass?: ((pass: Record<string, unknown>) => void | Promise<void>) | null });
  apiKey: string | null;
  x402: TxGuardX402 | null;
  buyStarterPass(params?: { label?: string; existingKey?: string }, opts?: { use?: boolean; paidFetch?: typeof fetch; payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>); headers?: Record<string, string> }): Promise<Record<string, unknown>>;
  getSpending(): TxGuardSpending | null;
  getHealth(): Promise<{ ok: boolean; version: string }>;
  getInfo(): Promise<Record<string, unknown>>;
  getPricing(): Promise<Record<string, unknown>>;
  walletAudit(params: { address: string; chain?: string; chains?: string[]; tokens?: string[]; spenders?: string[]; nftCollections?: string[] }, opts?: { paidFetch?: typeof fetch; payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>); apiKey?: string; headers?: Record<string, string> }): Promise<TxGuardResult>;
  pumpCheck(input: { chain?: Chain; token: string }, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  addressScreen(input: { chain?: Chain; address: string }, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  safeSwap(input: { chain?: Chain; tokenIn: string; tokenOut: string; amountIn: string; sender: string; recipient?: string; slippageBps?: number; maxSellTaxPct?: number }, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  buyCreditPass(params?: { label?: string; existingKey?: string }, opts?: { paidFetch?: typeof fetch; payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>); headers?: Record<string, string> }): Promise<Record<string, unknown>>;
  creditBalance(apiKey?: string): Promise<Record<string, unknown>>;
  checkToken(input: { chain?: Chain; token: string; amountNative?: string }): Promise<TxGuardResult>;
  checkTx(input: { chain?: Chain; from: string; to: string; data?: string; value?: string }): Promise<TxGuardResult>;
  checkTypedData(input: { chain?: Chain; typedData: Record<string, unknown>; signer?: string; expectedSpender?: string; expectedAmount?: string }): Promise<TxGuardResult>;
  checkX402(payload: Record<string, unknown>): Promise<TxGuardResult>;
  checkAddress(input: { chain?: Chain; address: string }): Promise<TxGuardResult>;
  guardWallet(input: { chain?: Chain; tx?: { from: string; to: string; data?: string; value?: string; transaction?: string }; from?: string; to?: string; data?: string; value?: string; token?: string; preset?: "strict" | "balanced" | "defi-trader"; policy?: WalletPolicy }): Promise<TxGuardResult>;
  batchGuardWallet(input: { txs: Array<{ chain?: Chain; from: string; to: string; data?: string; value?: string }>; preset?: "strict" | "balanced" | "defi-trader"; policy?: WalletPolicy }): Promise<TxGuardResult>;
  guardAndEscalate(input: Record<string, unknown>, options?: { kind?: "tx" | "token" | "address" | "typed-data" | "guard" | "batch-guard"; escalateThreshold?: number; paidFetch?: typeof fetch; payment?: string | ((upgrade: Record<string, unknown>, input: Record<string, unknown>) => string | Promise<string>); blockOnWarn?: boolean }): Promise<{ escalated: boolean; free: TxGuardResult; paid?: TxGuardResult; result: TxGuardResult; verdict?: Verdict; verdictHash?: string }>;
  escalate(freeResult: TxGuardResult, body: Record<string, unknown>, paidFetch?: typeof fetch): Promise<TxGuardResult>;
  preflightReport(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  tokenVerdict(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  batchTokenVerdict(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  addressReport(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  typedDataReport(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  guardReport(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  batchGuardReport(input: Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  x402Report(input: { url?: string; method?: "GET" | "POST"; paymentRequired?: Record<string, unknown>; challenge?: Record<string, unknown>; accepts?: Array<Record<string, unknown>>; paymentRequiredHeader?: string; authorization?: Record<string, unknown>; [key: string]: unknown }, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  guardOrThrow<T extends TxGuardResult>(checkPromise: Promise<T>, options?: { blockOnWarn?: boolean }): Promise<T>;
  openaiTools(options?: { includePaid?: boolean }): OpenAIFunctionTool[];
  handleToolCall(name: string, rawArgs: string | Record<string, unknown>, opts?: Record<string, unknown>): Promise<TxGuardResult>;
  vercelAiTools(options?: { includePaid?: boolean; paidFetch?: typeof fetch; payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>) }): Record<string, { description: string; parameters: Record<string, unknown>; execute: (args: Record<string, unknown>) => Promise<TxGuardResult> }>;
}

export interface GuardViemOptions {
  client?: TxGuardClient;
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  paidFetch?: typeof fetch | null;
  apiKey?: string | null;
  payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>);
  paid?: "always" | "escalate" | "never";
  chain?: Chain;
  preset?: "strict" | "balanced" | "defi-trader";
  policy?: WalletPolicy;
  blockOnWarn?: boolean;
  escalateThreshold?: number;
  onReceipt?: (result: TxGuardResult, ctx: { method: string; args: Record<string, unknown>; chain: string }) => void | Promise<void>;
}

export function guardViemClient<T extends Record<string, any>>(walletClient: T, options?: GuardViemOptions): T;

export interface GuardX402FetchOptions {
  client?: TxGuardClient;
  baseUrl?: string;
  probeFetch?: typeof fetch;
  txguardPaidFetch?: typeof fetch | null;
  payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>);
  paid?: boolean;
  blockOnWarn?: boolean;
  onReceipt?: (result: TxGuardResult, ctx: { url: string; status: number }) => void | Promise<void>;
}

export function guardX402Fetch(innerPaidFetch: typeof fetch, options?: GuardX402FetchOptions): typeof fetch;

export interface AgentKitActionDescriptor {
  name: string;
  description: string;
  schema: Record<string, unknown>;
  invoke: (args: Record<string, unknown>) => Promise<TxGuardResult>;
}

export function createAgentKitActions(clientOrOptions?: TxGuardClient | { baseUrl?: string; fetchImpl?: typeof fetch; paidFetch?: typeof fetch | null }, options?: { includePaid?: boolean; paidFetch?: typeof fetch; payment?: string | ((path: string, body: Record<string, unknown>) => string | Promise<string>) }): AgentKitActionDescriptor[];

export function createTxGuard(options?: { baseUrl?: string; fetchImpl?: typeof fetch; paidFetch?: typeof fetch | null; apiKey?: string | null }): TxGuardClient;

export default TxGuardClient;
