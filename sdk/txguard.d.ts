export const DEFAULT_BASE_URL: string;

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export type Chain = "base" | "ethereum" | "eth" | "arbitrum" | "optimism" | "polygon" | "bsc" | "avalanche" | "avax" | "gnosis" | "xdai" | "linea" | "unichain" | "solana" | (string & {});

export interface TxGuardResult {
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

export class TxGuardClient {
  baseUrl: string;
  paidFetch: typeof fetch | null;
  constructor(options?: { baseUrl?: string; fetchImpl?: typeof fetch; paidFetch?: typeof fetch | null });
  getHealth(): Promise<{ ok: boolean; version: string }>;
  getInfo(): Promise<Record<string, unknown>>;
  checkToken(input: { chain?: Chain; token: string; amountNative?: string }): Promise<TxGuardResult>;
  checkTx(input: { chain?: Chain; from: string; to: string; data?: string; value?: string }): Promise<TxGuardResult>;
  checkTypedData(input: { chain?: Chain; typedData: Record<string, unknown>; signer?: string; expectedSpender?: string; expectedAmount?: string }): Promise<TxGuardResult>;
  checkX402(payload: Record<string, unknown>): Promise<TxGuardResult>;
  checkAddress(input: { chain?: Chain; address: string }): Promise<TxGuardResult>;
  guardWallet(input: { chain?: Chain; tx?: { from: string; to: string; data?: string; value?: string; transaction?: string }; from?: string; to?: string; data?: string; value?: string; token?: string; preset?: "strict" | "balanced" | "defi-trader"; policy?: WalletPolicy }): Promise<TxGuardResult>;
  batchGuardWallet(input: { txs: Array<{ chain?: Chain; from: string; to: string; data?: string; value?: string }>; preset?: "strict" | "balanced" | "defi-trader"; policy?: WalletPolicy }): Promise<TxGuardResult>;
  guardAndEscalate(input: Record<string, unknown>, options?: { kind?: "tx" | "token" | "address" | "typed-data"; escalateThreshold?: number; paidFetch?: typeof fetch; payment?: string | ((upgrade: Record<string, unknown>, input: Record<string, unknown>) => string | Promise<string>); blockOnWarn?: boolean }): Promise<{ escalated: boolean; free: TxGuardResult; paid?: TxGuardResult; result: TxGuardResult; verdict?: Verdict; verdictHash?: string }>;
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
}

export function createTxGuard(options?: { baseUrl?: string; fetchImpl?: typeof fetch }): TxGuardClient;

export default TxGuardClient;
