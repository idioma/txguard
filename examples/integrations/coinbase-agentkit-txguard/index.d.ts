export const DEFAULT_BASE_URL: string;
export const SUPPORTED_CHAIN_IDS: Readonly<Record<number, string>>;
export const AGENTKIT_NETWORK_MAP: Readonly<Record<string, string>>;
export const SUPPORTED_CHAINS: readonly string[];

export interface AgentKitNetwork {
  protocolFamily?: string;
  networkId?: string;
  chainId?: string | number;
}

export interface AgentKitWalletProvider {
  getAddress(): string;
  getNetwork(): AgentKitNetwork;
  sendTransaction?(tx: { to: string; data?: string; value?: bigint | string }): Promise<string>;
}

export interface TxGuardActionProviderConfig {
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
  /** Optional zod module instance if your AgentKit framework extension requires Zod schemas. */
  zod?: unknown;
  onVerdict?: (verdict: TxGuardVerdictResult, tx: unknown) => void;
}

export interface TxGuardVerdictResult {
  tier: "free" | "paid";
  endpoint: string;
  verdict: "ALLOW" | "WARN" | "BLOCK";
  reasonCodes?: string[];
  riskScore?: number;
  remediation?: unknown;
  attestation?: unknown;
  [key: string]: unknown;
}

export interface AgentKitAction {
  name: string;
  description: string;
  schema: unknown;
  invoke: (args: Record<string, unknown>) => Promise<string>;
}

export class TxGuardBlockedError extends Error {
  verdict: string;
  reasonCodes: string[];
  remediation: unknown;
  result: TxGuardVerdictResult;
  constructor(result: TxGuardVerdictResult);
}

export function resolveTxGuardChain(networkOrChain: string | number | AgentKitNetwork | undefined): string | null;

export class TxGuardActionProvider {
  name: string;
  actionProviders: unknown[];
  constructor(config?: TxGuardActionProviderConfig);
  supportsNetwork(network: AgentKitNetwork | string | number): boolean;
  preflightTx(walletProvider: AgentKitWalletProvider | undefined, args: Record<string, unknown>): Promise<TxGuardVerdictResult>;
  checkToken(walletProvider: AgentKitWalletProvider | undefined, args: Record<string, unknown>): Promise<TxGuardVerdictResult>;
  checkTypedData(walletProvider: AgentKitWalletProvider | undefined, args: Record<string, unknown>): Promise<TxGuardVerdictResult>;
  checkAddress(walletProvider: AgentKitWalletProvider | undefined, args: Record<string, unknown>): Promise<TxGuardVerdictResult>;
  walletGuard(walletProvider: AgentKitWalletProvider | undefined, args: Record<string, unknown>): Promise<TxGuardVerdictResult>;
  safeSendTransaction(walletProvider: AgentKitWalletProvider, args: Record<string, unknown>): Promise<{
    sent: boolean;
    blocked: boolean;
    txHash?: string;
    verdict: string;
    reasonCodes?: string[];
    remediation?: unknown;
    preflight: TxGuardVerdictResult;
  }>;
  getActions(walletProvider?: AgentKitWalletProvider): AgentKitAction[];
}

export function txGuardActionProvider(config?: TxGuardActionProviderConfig): TxGuardActionProvider;

export function wrapWalletProviderWithTxGuard<T extends AgentKitWalletProvider>(
  walletProvider: T,
  config?: TxGuardActionProviderConfig,
): T;
