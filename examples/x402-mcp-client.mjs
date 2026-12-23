// Example: calling a paid TxGuard MCP tool over Streamable HTTP using the official @x402/mcp transport.
// 1. Unpaid call returns isError:true + structuredContent.x402Version=2 + accepts[] + _meta['x402/payment-required'].
// 2. Retry with params._meta['x402/payment'] set to the signed PaymentPayload object.
// 3. Settled response includes _meta['x402/payment-response'] = { success, transaction, network, payer }.

const MCP_URL = "https://txguard.aiutino-sfida.workers.dev/mcp";

export async function callPaidMcpTool(toolName, args, signX402Payment) {
  // Step 1: Discover payment requirements
  const r1 = await fetch(MCP_URL, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: toolName, arguments: args } }),
  });
  const j1 = await r1.json();
  if (!j1.result?.isError || j1.result?.structuredContent?.x402Version !== 2) return j1.result?.structuredContent;

  // Step 2: Sign x402 v2 payment payload using your wallet / @x402/evm signer
  const paymentRequired = j1.result.structuredContent;
  const paymentPayload = await signX402Payment(paymentRequired);

  // Step 3: Retry with standard _meta['x402/payment']
  const r2 = await fetch(MCP_URL, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: toolName, arguments: args, _meta: { "x402/payment": paymentPayload } },
    }),
  });
  const j2 = await r2.json();
  return { report: j2.result?.structuredContent, settlement: j2.result?._meta?.["x402/payment-response"] };
}
