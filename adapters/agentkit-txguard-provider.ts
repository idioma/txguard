/**
 * Coinbase AgentKit-compatible ActionProvider adapter for TxGuard.
 * Drop into any @coinbase/agentkit TypeScript project to enforce pre-sign
 * EVM/Solana transaction simulation, token honeypot checks, and EIP-712 screening.
 */
import { TxGuardClient } from "./txguard-client.mjs";

export interface TxGuardProviderConfig {
  baseUrl?: string;
  apiKey?: string;
}

export function createTxGuardAgentKitActions(config: TxGuardProviderConfig = {}) {
  const client = new TxGuardClient(config);

  return [
    {
      name: "txguard_check_transaction",
      description:
        "Simulate an unsigned EVM or Solana transaction on live state before signing. Returns ALLOW, WARN, or BLOCK with reasons and an EIP-191 signed receipt.",
      parameters: {
        type: "object",
        properties: {
          chain: { type: "string", enum: ["base", "ethereum", "arbitrum", "optimism", "polygon", "bsc", "solana"] },
          from: { type: "string", description: "Sender wallet address" },
          to: { type: "string", description: "Target contract or recipient address" },
          data: { type: "string", description: "Hex calldata (default 0x)" },
          value: { type: "string", description: "Native value in wei (default 0)" }
        },
        required: ["chain", "from", "to"]
      },
      invoke: async (args: { chain: string; from: string; to: string; data?: string; value?: string }) => {
        const res = await client.verdict({
          chain: args.chain,
          from: args.from,
          to: args.to,
          data: args.data ?? "0x",
          value: args.value ?? "0"
        });
        return JSON.stringify(res.data);
      }
    },
    {
      name: "txguard_check_token",
      description:
        "Screen an ERC-20 or Solana token for honeypots, sell restrictions, hidden taxes, and authority hazards before swapping.",
      parameters: {
        type: "object",
        properties: {
          chain: { type: "string", enum: ["base", "ethereum", "arbitrum", "optimism", "polygon", "bsc", "solana"] },
          token: { type: "string", description: "Token contract or mint address" }
        },
        required: ["chain", "token"]
      },
      invoke: async (args: { chain: string; token: string }) => {
        const res = await client.tokenCheck(args);
        return JSON.stringify(res.data);
      }
    },
    {
      name: "txguard_check_typed_data",
      description:
        "Screen an EIP-712 typed-data payload (Permit, Permit2, Seaport, SafeTx, EIP-7702) before signing.",
      parameters: {
        type: "object",
        properties: {
          chain: { type: "string" },
          typed_data: { type: "object", description: "EIP-712 typed data JSON object" }
        },
        required: ["chain", "typed_data"]
      },
      invoke: async (args: { chain: string; typed_data: Record<string, unknown> }) => {
        const res = await client.typedDataCheck(args);
        return JSON.stringify(res.data);
      }
    }
  ];
}
