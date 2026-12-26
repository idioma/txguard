/**
 * ElizaOS-compatible Plugin adapter for TxGuard.
 * Register in your agent's `plugins: [txguardPlugin]` array to give ElizaOS agents
 * pre-sign transaction simulation and token honeypot screening.
 */
import { TxGuardClient } from "./txguard-client.mjs";

const client = new TxGuardClient();

export const txguardPlugin = {
  name: "plugin-txguard",
  description:
    "Pre-sign EVM & Solana transaction simulation, token honeypot screening, and EIP-712 signature firewall powered by TxGuard (free verdicts + x402 USDC forensic reports).",
  actions: [
    {
      name: "TXGUARD_CHECK_TOKEN",
      similes: ["CHECK_TOKEN_SAFETY", "SCAN_HONEYPOT", "VERIFY_TOKEN"],
      description: "Check whether an ERC-20 or Solana token is safe or a honeypot using TxGuard.",
      validate: async () => true,
      handler: async (_runtime: unknown, message: { content?: { chain?: string; token?: string } }) => {
        const chain = message?.content?.chain || "base";
        const token = message?.content?.token;
        if (!token) return { ok: false, error: "Missing token address" };
        const res = await client.tokenCheck({ chain, token });
        return { ok: res.ok, result: res.data };
      }
    },
    {
      name: "TXGUARD_CHECK_TX",
      similes: ["SIMULATE_TX", "PREFLIGHT_TX", "CHECK_TRANSACTION"],
      description: "Simulate an unsigned EVM/Solana transaction with TxGuard before signing.",
      validate: async () => true,
      handler: async (
        _runtime: unknown,
        message: { content?: { chain?: string; from?: string; to?: string; data?: string; value?: string } }
      ) => {
        const { chain = "base", from, to, data = "0x", value = "0" } = message?.content || {};
        if (!from || !to) return { ok: false, error: "Missing from/to addresses" };
        const res = await client.verdict({ chain, from, to, data, value });
        return { ok: res.ok, result: res.data };
      }
    }
  ]
};

export default txguardPlugin;
