// TypeScript definitions for TxGuard zero-dependency JS SDK (sdk/txguard.mjs)
export declare const DEFAULT_BASE_URL: "https://txguard.aiutino-sfida.workers.dev";

export type Verdict = "ALLOW" | "WARN" | "BLOCK";

export interface TxGuardAttestation {
  issuer: string;
  kind: string;
  chain: string | null;
  chainId: number | null;
  blockNumber: number | null;
  verdict: Verdict;
  reasonCodes: string[];
  inputHash: string;
  reportHash: string;
  issuedAt: string;
  scheme: "EIP-191 personal_sign";
  message: string;
  signature: string;
  signer: string;
  verify: string;
}

export interface TxGuardResult {
  verdict: Verdict;
  findings?: number;
  reasonCodes: string[];
  reasons?: string[];
  chain?: string | null;
  chainId?: number | null;
  simulatedAtBlock?: number | null;
  service: string;
  attestation?: TxGuardAttestation;
  [key: string]: unknown;
}

export declare class TxGuardBlockedError extends Error {
  verdict: Verdict;
  reasonCodes: string[];
  result: TxGuardResult;
  constructor(result: TxGuardResult);
}

export interface TxGuardClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof globalThis.fetch;
}

export declare class TxGuardClient {
  baseUrl: string;
  fetch: typeof globalThis.fetch;
  constructor(options?: TxGuardClientOptions);
  checkToken(input: { chain?: string; token: string; amountNative?: string }): Promise<TxGuardResult>;
  checkTx(input: { chain?: string; from: string; to: string; data?: string; value?: string }): Promise<TxGuardResult>;
  checkTypedData(input: { chain?: string; typedData: Record<string, unknown>; signer?: string; expectedSpender?: string; expectedAmount?: string }): Promise<TxGuardResult>;
  checkX402(payload: Record<string, unknown>): Promise<TxGuardResult>;
  guardOrThrow<T extends TxGuardResult>(checkPromise: Promise<T>, options?: { blockOnWarn?: boolean }): Promise<T>;
}

export default TxGuardClient;
