# Install TxGuard (MCP + HTTP + x402)

TxGuard is a free-to-verdict, EIP-191 signed pre-sign transaction & EIP-712 signature firewall for AI agents (6 EVM chains + Solana).

- **Remote MCP endpoint (Streamable HTTP):** `https://txguard.aiutino-sfida.workers.dev/mcp`
- **9 MCP tools:** `tx_verdict` (free), `token_check` (free), `typed_data_check` (free), `x402_check` (free), `tx_preflight` (0.01 USDC x402), `token_verdict` (0.01 USDC x402), `batch_token_verdict` (0.03 USDC x402 for 1–5 tokens)
- **No API key required.**

## Cursor (`.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "txguard": {
      "url": "https://txguard.aiutino-sfida.workers.dev/mcp"
    }
  }
}
```

## Claude Desktop (`claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "txguard": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://txguard.aiutino-sfida.workers.dev/mcp"]
    }
  }
}
```

## OpenClaw / Generic Remote MCP Client
Point any Streamable HTTP MCP client at:
`https://txguard.aiutino-sfida.workers.dev/mcp`

## Direct HTTP (Free Verdicts)
```bash
# 1. Check an EVM or Solana token (honeypot, tax, proxy/admin risk)
curl -s -X POST https://txguard.aiutino-sfida.workers.dev/v1/token-check \
  -H "content-type: application/json" \
  -d '{"chain":"base","token":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"}'

# 2. Check an unsigned EVM transaction before signing
curl -s -X POST https://txguard.aiutino-sfida.workers.dev/v1/verdict \
  -H "content-type: application/json" \
  -d '{"chain":"base","from":"0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60","to":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","data":"0x","value":"0"}'

# 3. Check EIP-712 typed data (Permit, Permit2, Seaport, EIP-3009) before signing
curl -s -X POST https://txguard.aiutino-sfida.workers.dev/v1/typed-data-check \
  -H "content-type: application/json" \
  -d '{"chain":"ethereum","typedData":{"domain":{"name":"Seaport","version":"1.6","chainId":1,"verifyingContract":"0x0000000000000068F116a894984e2DB1123eB395"},"primaryType":"OrderComponents","message":{"offerer":"0x1111111111111111111111111111111111111111","offer":[{"itemType":2,"token":"0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d","startAmount":"1"}],"consideration":[],"endTime":"1999999999"}}}'
```

## Paid Full Reports via x402 (0.01 USDC on Base, charged only after result)
```js
// With any x402-enabled fetch client (e.g. @x402/fetch, x402-fetch):
const res = await fetchWithPayment("https://txguard.aiutino-sfida.workers.dev/v1/token-verdict", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }),
});
const report = await res.json();
```

## Verification & Benchmarks
- Public reproducible benchmark (14/14 pass, 146 ms median): https://txguard.aiutino-sfida.workers.dev/benchmark
- Verify EIP-191 attestations: https://txguard.aiutino-sfida.workers.dev/verify
- Open source (MIT): https://github.com/idioma/txguard

## Zero-Dependency JS SDK
```js
import { TxGuardClient } from "https://txguard.aiutino-sfida.workers.dev/sdk/txguard.mjs";
const tg = new TxGuardClient();
await tg.guardOrThrow(tg.checkToken({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }));
```

## TypeScript Types & Zero-Dep Python SDK
- TypeScript definitions: `https://txguard.aiutino-sfida.workers.dev/sdk/txguard.d.ts`
- Python 3 SDK (stdlib only): `https://txguard.aiutino-sfida.workers.dev/sdk/txguard.py`
- Ready-to-run examples (`viem-guard.mjs`, `langchain-tool.py`, `x402-paid-client.mjs`): `https://github.com/idioma/txguard/tree/main/examples`

## Solana Transaction Preflight
```bash
curl -s -X POST https://txguard.aiutino-sfida.workers.dev/v1/verdict \
  -H "content-type: application/json" \
  -d '{"chain":"solana","transaction":"<base64-serialized-tx>"}'
```

## Address Inspector & Paid EIP-712 Forensic Report (1.4.0)
- Free signed address check: `POST /v1/address-check` (`address_check` MCP tool)
- Paid EIP-712 forensic report (0.01 USDC x402): `POST /v1/typed-data-report` (`typed_data_report` MCP tool)

## One-Shot Agent Wallet Policy Guard (`/v1/guard` & `/v1/guard-report`)
- Free signed guard: `POST https://txguard.aiutino-sfida.workers.dev/v1/guard`
- Paid forensic report ($0.01 USDC x402): `POST https://txguard.aiutino-sfida.workers.dev/v1/guard-report`
- MCP tool: `wallet_guard` (10 tools total)
- Framework drop-in examples: `examples/agentkit-policy-guard.mjs` (Coinbase AgentKit / viem) and `examples/elizaos-txguard-action.mjs` (ElizaOS).

## Zero-Clone 1-Command Local MCP
```bash
npx -y github:idioma/txguard
```
Interactive copy-paste configs, SDKs, x402 pricing, risk score calibration, and policy presets: https://txguard.aiutino-sfida.workers.dev/docs
- Bundle Guard (1–5 txs): `POST https://txguard.aiutino-sfida.workers.dev/v1/batch-guard` & MCP tool `batch_wallet_guard` (11 tools total).
- Zero-leak shareable verification links: `https://txguard.aiutino-sfida.workers.dev/verify#proof=<base64url>`.
