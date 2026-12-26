// Runnable example: 1-line x402 merchant firewall + Vercel AI SDK & AgentKit adapters.
// Usage: node examples/x402-merchant-firewall.mjs
import { TxGuardClient, guardX402Fetch, createAgentKitActions } from "../sdk/txguard.mjs";

const client = new TxGuardClient();

export function wrapPaidFetchWithFirewall(paidFetch) {
  return guardX402Fetch(paidFetch, { txguardPaidFetch: paidFetch, blockOnWarn: false });
}

export const vercelTools = client.vercelAiTools({ includePaid: true });
export const agentKitActions = createAgentKitActions(client, { includePaid: true });

if (import.meta.url === "file://" + process.argv[1]) {
  console.log("Vercel AI SDK tools:", Object.keys(vercelTools).join(", "));
  console.log("AgentKit actions:", agentKitActions.map((a) => a.name).join(", "));
}
