export const DEFAULT_BASE_URL: string;
export const SUPPORTED_EVM_CHAIN_IDS: Readonly<Record<number, string>>;
export const SUPPORTED_CHAINS: readonly string[];

export type GoatChain = { type: "evm"; id: number } | { type: "solana" } | { type: string; id?: number };

export interface GoatWalletClient {
  getAddress(): string;
  getChain(): GoatChain;
  sendTransaction?(tx: { to: string; data?: string; value?: bigint | string }): Promise<{ hash: string } | string>;
}

export interface TxGuardPluginOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  /** Optional x402-wrapped fetch (e.g. from @x402/fetch) backed by a Base USDC wallet for paid forensic reports. */
  paidFetch?: typeof fetch;
  /** Optional TxGuard Credit Pass key (txg_...) for prepaid paid-tier reports. */
  apiKey?: string;
  defaultChain?: string;
  blockOnWarn?: boolean;
  policy?: string | Record<string, unknown>;
  /** Defaults to true when paidFetch or apiKey is provided, false otherwise (free tier by default). */
  usePaidByDefault?: boolean;
  /** Optional zod module instance if your GOAT framework adapter expects Zod schemas. */
  zod?: unknown;
  onVerdict?: (verdict: TxGuardResult, tx: unknown) => void;
}

export interface TxGuardResult {
  tier: "free" | "paid";
  endpoint: string;
  verdict: "ALLOW" | "WARN" | "BLOCK";
  reasonCodes?: string[];
  riskScore?: number;
  remediation?: unknown;
  attestation?: unknown;
  [key: string]: unknown;
}

export interface GoatTool {
  name: string;
  description: string;
  parameters: unknown;
  execute: (params: Record<string, unknown>) => Promise<unknown>;
}

export class TxGuardBlockedError extends Error {
  verdict: string;
  reasonCodes: string[];
  remediation: unknown;
  result: TxGuardResult;
  constructor(result: TxGuardResult);
}

export function resolveGoatChain(chain: GoatChain | string | number | undefined): string | null;

export class TxGuardPlugin {
  name: string;
  toolProviders: unknown[];
  constructor(options?: TxGuardPluginOptions);
  supportsChain(chain: GoatChain | string | number): boolean;
  preflightTransaction(walletClient: GoatWalletClient | undefined, args: Record<string, unknown>): Promise<TxGuardResult>;
  checkToken(walletClient: GoatWalletClient | undefined, args: Record<string, unknown>): Promise<TxGuardResult>;
  checkTypedData(walletClient: GoatWalletClient | undefined, args: Record<string, unknown>): Promise<TxGuardResult>;
  checkAddress(walletClient: GoatWalletClient | undefined, args: Record<string, unknown>): Promise<TxGuardResult>;
  walletGuard(walletClient: GoatWalletClient | undefined, args: Record<string, unknown>): Promise<TxGuardResult>;
  guardSendTransaction(walletClient: GoatWalletClient, args: Record<string, unknown>): Promise<{
    sent: boolean;
    blocked: boolean;
    hash?: string;
    receipt?: unknown;
    verdict: string;
    reasonCodes?: string[];
    remediation?: unknown;
    preflight: TxGuardResult;
  }>;
  getTools(walletClient?: GoatWalletClient): GoatTool[];
}

export function txguard(options?: TxGuardPluginOptions): TxGuardPlugin;

export function guardGoatWalletClient<T extends GoatWalletClient>(
  walletClient: T,
  options?: TxGuardPluginOptions,
): T;
