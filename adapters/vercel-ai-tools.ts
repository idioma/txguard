/**
 * Vercel AI SDK / LangChain-friendly tool definitions for TxGuard.
 * Pass directly into generateText({ tools: createTxGuardTools() }) or wrap with zod/DynamicStructuredTool.
 */
import { TxGuardClient } from "./txguard-client.mjs";

export function createTxGuardTools(opts: { baseUrl?: string; apiKey?: string } = {}) {
  const client = new TxGuardClient(opts);

  return {
    txguard_verdict: {
      description: "Simulate an unsigned EVM or Solana transaction on live state before signing (free, keyless, EIP-191 signed).",
      execute: async (params: { chain: string; from: string; to: string; data?: string; value?: string }) =>
        (await client.verdict(params)).data
    },
    txguard_token_check: {
      description: "Check an ERC-20 or Solana token for honeypots, hidden buy/sell taxes, and authority risks (free, keyless).",
      execute: async (params: { chain: string; token: string }) =>
        (await client.tokenCheck(params)).data
    },
    txguard_address_check: {
      description: "Screen an EVM or Solana address/contract for risk signals (free, keyless).",
      execute: async (params: { chain: string; address: string }) =>
        (await client.addressCheck(params)).data
    },
    txguard_typed_data_check: {
      description: "Screen an EIP-712 typed-data signature (Permit, Permit2, Seaport, SafeTx, EIP-7702) before signing (free, keyless).",
      execute: async (params: { chain: string; typed_data: Record<string, unknown> }) =>
        (await client.typedDataCheck(params)).data
    }
  };
}
