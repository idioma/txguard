export const DEFAULT_BASE_URL: string;

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export interface TxGuardResult {
  verdict: Verdict;
  findings?: number;
  reasonCodes?: string[];
  reasons?: string[];
  riskScore?: number;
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
  constructor(options?: { baseUrl?: string; fetchImpl?: typeof fetch });
  getHealth(): Promise<{ ok: boolean; version: string }>;
  getInfo(): Promise<Record<string, unknown>>;
  checkToken(input: { chain?: string; token: string; amountNative?: string }): Promise<TxGuardResult>;
  checkTx(input: { chain?: string; from: string; to: string; data?: string; value?: string }): Promise<TxGuardResult>;
  checkTypedData(input: { chain?: string; typedData: Record<string, unknown>; signer?: string; expectedSpender?: string; expectedAmount?: string }): Promise<TxGuardResult>;
  checkX402(payload: Record<string, unknown>): Promise<TxGuardResult>;
  checkAddress(input: { chain?: string; address: string }): Promise<TxGuardResult>;
  guardWallet(input: { chain?: string; tx?: { from: string; to: string; data?: string; value?: string; transaction?: string }; from?: string; to?: string; data?: string; value?: string; token?: string; preset?: "strict" | "balanced" | "defi-trader"; policy?: WalletPolicy }): Promise<TxGuardResult>;
  batchGuardWallet(input: { txs: Array<{ chain?: string; from: string; to: string; data?: string; value?: string }>; preset?: "strict" | "balanced" | "defi-trader"; policy?: WalletPolicy }): Promise<TxGuardResult>;
  guardOrThrow<T extends TxGuardResult>(checkPromise: Promise<T>, options?: { blockOnWarn?: boolean }): Promise<T>;
}

export function createTxGuard(options?: { baseUrl?: string; fetchImpl?: typeof fetch }): TxGuardClient;

export default TxGuardClient;
