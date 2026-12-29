# Install TxGuard (MCP + A2A + HTTP + x402)

TxGuard is a free-to-verdict, EIP-191 signed pre-sign transaction, token honeypot, address, and EIP-712 signature firewall for AI agents across 10 EVM chains (Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, Avalanche, Gnosis, Linea, Unichain) + Solana.

- **Remote MCP endpoint (Streamable HTTP):** `https://txguard.aiutino-sfida.workers.dev/mcp`
- **19 MCP tools:** 7 free (`tx_verdict`, `token_check`, `address_check`, `typed_data_check`, `x402_check`, `wallet_guard`, `batch_wallet_guard`) + 8 paid x402 forensic reports (`tx_preflight`, `token_verdict`, `address_report`, `typed_data_report`, `guard_report`, `x402_report` at 0.01 USDC; `batch_token_verdict`, `batch_guard_report` at 0.03 USDC on Base).
- **A2A JSON-RPC 2.0 endpoint:** `https://txguard.aiutino-sfida.workers.dev/a2a` (Agent Card at `/.well-known/agent-card.json`).
- **No API key required.** Every free response includes a machine-readable `upgrade` object pointing to its paid x402 forensic report.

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

## Claude Code (CLI)
```bash
claude mcp add --transport http txguard https://txguard.aiutino-sfida.workers.dev/mcp
```

## Claude Desktop (`claude_desktop_config.json`) & Windsurf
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

## Zero-Clone Local Stdio MCP
```bash
npx -y github:idioma/txguard
```

## OpenAI Responses API (Remote MCP Tool)
```json
{
  "type": "mcp",
  "server_label": "txguard",
  "server_url": "https://txguard.aiutino-sfida.workers.dev/mcp",
  "require_approval": "never"
}
```

## Paid Full Reports via x402 (USDC on Base, pay-after-success)
Every free response contains `upgrade.endpoint`, `upgrade.mcpTool`, and `upgrade.priceUsdc`. With any x402 client (`x402-fetch`, `@x402/fetch`, `awal`):
```js
const free = await fetch("https://txguard.aiutino-sfida.workers.dev/v1/token-check", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }),
}).then((r) => r.json());
// Programmatically escalate to the full signed forensic report (0.01 USDC on Base):
const full = await fetchWithPayment(free.upgrade.endpoint, {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }),
}).then((r) => r.json());
```

## Zero-Dependency SDKs & Framework Adapters
- **JS/TS SDK:** `https://txguard.aiutino-sfida.workers.dev/sdk/txguard.mjs` + `/sdk/txguard.d.ts`
- **Python 3 SDK (stdlib only):** `https://txguard.aiutino-sfida.workers.dev/sdk/txguard.py`
- **Framework examples (`https://github.com/idioma/txguard/tree/main/examples`):**
  - `vercel-ai-sdk-tools.mjs` (Vercel AI SDK + automatic `upgrade` x402 escalation)
  - `openai-agents-tool.py` (OpenAI Agents SDK `@function_tool`)
  - `agentkit-policy-guard.mjs` (Coinbase AgentKit / viem)
  - `langchain-tool.py` (LangChain)
  - `elizaos-txguard-action.mjs` (ElizaOS)
  - `viem-guard.mjs` & `x402-paid-client.mjs`
  - `crewai-tool.py` (CrewAI tools: TxGuardTxTool, TxGuardTokenTool, TxGuardTypedDataTool)
  - `ethers-guard.mjs` (Ethers.js v6 `createGuardedSigner` / `guardEthersTx`)
  - `solana-guard.mjs` (Solana `guardSolanaTransaction` pre-sign middleware)
- EIP-712 coverage (1.9.7): ERC-7683 cross-chain intents, Hyperliquid L1 actions, Polymarket CTF Exchange orders

## Verification, Docs & Benchmarks
- Interactive docs & configs: https://txguard.aiutino-sfida.workers.dev/docs
- Live 14-case benchmark: https://txguard.aiutino-sfida.workers.dev/benchmark
- Verify EIP-191 attestations: https://txguard.aiutino-sfida.workers.dev/verify
- Discovery: `/.well-known/x402.json` · `/.well-known/mcp/server-card.json` · `/.well-known/agent-card.json` · `/openapi.json` · `/llms.txt`
- Open source (MIT): https://github.com/idioma/txguard

## 1-Line Drop-In Agent SDK Wrappers (v2.26–v2.31)
```js
// Zero-dependency ES module (Node 18+ / Workers / browsers):
import { guardViemClient, guardX402Fetch, TxGuardClient, createAgentKitActions } from "https://txguard.aiutino-sfida.workers.dev/sdk/txguard.mjs";
const safeWallet = guardViemClient(walletClient, { paidFetch, preset: "balanced" }); // intercepts sendTransaction & signTypedData
const safeFetch = guardX402Fetch(paidFetch, { txguardPaidFetch: paidFetch });        // audits 3rd-party HTTP 402 merchants
const tg = new TxGuardClient({ paidFetch });
const vercelTools = tg.vercelAiTools();         // Vercel AI SDK tools map
const agentKit = createAgentKitActions(tg);     // Coinbase AgentKit actions
const openaiTools = tg.openaiTools();           // OpenAI / xAI / Anthropic function calling
```

```python
# Zero-dependency Python 3 SDK: https://txguard.aiutino-sfida.workers.dev/sdk/txguard.py
from txguard import TxGuardClient, guard_account, guard_x402_request
safe_acct = guard_account(account, paid_post=your_x402_post, preset="balanced")
safe_req = guard_x402_request(paid_req, probe_req, client=TxGuardClient())
```

## A2A CLI Catalog Discovery
```bash
a2a catalog add txguard https://txguard.aiutino-sfida.workers.dev   # resolves /.well-known/ai-catalog.json
```

## High-Value Wallet Audit & Prepaid Credit Pass (v2.34.0)

- **Fast Memecoin Honeypot & Liquidity Screen** (`POST /v1/pump-check`, MCP tool `pump_check`, A2A skill `pump_check`, $0.005 USDC or 1 credit): half-cent fast honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen.
- **Fast Counterparty Screen** (`POST /v1/address-screen`, MCP tool `address_screen`, A2A skill `address_screen`, $0.005 USDC or 1 credit): half-cent sanctions, phishing, drainer, mixer & protocol counterparty screen.
- **Atomic Safe Swap Builder** (`POST /v1/safe-swap`, MCP tool `safe_swap`, A2A skill `safe_swap`, $0.015 USDC or 2 credits + 0.15% SwapRail fee): screens tokenOut, builds SwapRail calldata, runs `eth_simulateV1` preflight, omits `unsignedTx` on `BLOCK`.
- **1-line Zero-Credential Installs:** `npx -y github:idioma/txguard` (stdio MCP) · `pip install git+https://github.com/idioma/txguard.git` (Python SDK) · `claude mcp add --transport http txguard https://txguard.aiutino-sfida.workers.dev/mcp`
- **Multi-Chain Wallet Hygiene Audit** (`POST /v1/wallet-audit`, MCP tool `wallet_audit`, A2A skill `wallet_audit`, $0.05 USDC or 5 credits): inspects EIP-7702 delegation, native & ERC-20 USD balances, active/unlimited token & NFT approvals, GoPlus risk signals, and returns ready-to-sign revoke calldata.
- **Prepaid Credit Pass** (`POST /v1/credit-pass`, $1.00 USDC = 150 credits, 90-day TTL): eliminates per-call x402 signing latency for bots & frameworks. Pass `X-TxGuard-Key: txg_...` (or `Authorization: Bearer txg_...`) on any paid endpoint, or `txguard_key` in MCP/A2A paid tool calls. Check remaining credits free via `GET /v1/credit-balance`.


## Paid reports from desktop MCP clients and SDKs (v2.48.0)

The free tools need no configuration. To let Claude Desktop, Cursor, Claude Code, or another stdio MCP client use paid reports, set credentials in that client's local MCP configuration. Payments remain disabled when neither credential is set.

```json
{
  "mcpServers": {
    "txguard": {
      "command": "npx",
      "args": ["-y", "github:idioma/txguard"],
      "env": {
        "TXGUARD_API_KEY": "txg_your_existing_credit_key"
      }
    }
  }
}
```

Alternatively, configure a dedicated wallet holding a small amount of Base USDC:

```json
{
  "mcpServers": {
    "txguard": {
      "command": "npx",
      "args": ["-y", "github:idioma/txguard"],
      "env": {
        "TXGUARD_PRIVATE_KEY": "0x_your_dedicated_wallet_private_key",
        "TXGUARD_AUTO_PREPAID": "starter",
        "TXGUARD_MAX_PER_CALL_USDC": "0.10",
        "TXGUARD_MAX_TOTAL_USDC": "0.30",
        "TXGUARD_CREDIT_FILE": "/absolute/path/to/txguard-credits.json"
      }
    }
  }
}
```

- `TXGUARD_API_KEY`: use an existing prepaid Credit Pass. The key travels in a header, outside the model's tool arguments.
- `TXGUARD_PRIVATE_KEY`: sign x402 v2 payments for paid tool calls. The private key stays in the local process. Free tool calls never pay.
- `TXGUARD_MAX_PER_CALL_USDC`: default `0.10`. The $1.00 bulk Credit Pass requires raising this limit explicitly.
- `TXGUARD_MAX_TOTAL_USDC`: default `1.00` per bridge process. Every signed authorization counts toward this limit, including requests whose outcome is unknown.
- `TXGUARD_AUTO_PREPAID=starter`: on the first paid report, buy the $0.10 Starter Pass (12 credits), reuse its credits, and top it up only when needed and within the same budget.
- `TXGUARD_CREDIT_FILE`: save a purchased key with owner-only file permissions so the next process can reuse it. Without this file or your own copy, unused credits are unavailable after the process exits.
- `TXGUARD_PAY_TO`: required for wallet payments to a self-hosted instance. Payments to the hosted service are pinned to its published recipient on Base USDC.

A manually or automatically purchased pass is reused by the same bridge process for later paid calls. The MCP tool `starter_pass` also exposes the $0.10 pass to remote MCP clients using their own x402 payment support.

### JavaScript: one-line x402 payments

```js
import { privateKeyToAccount } from "viem/accounts";
import { TxGuardClient } from "./sdk/txguard.mjs";

const tg = new TxGuardClient({
  signer: privateKeyToAccount(process.env.EVM_PRIVATE_KEY),
  paymentLimits: { maxPerCallUsdc: "0.10", maxTotalUsdc: "0.30" },
  prepaid: "starter", // optional: omit to pay for each report separately
  onCreditPass: async (pass) => {
    // Save pass.apiKey securely to reuse remaining credits in another process.
  },
});

const report = await tg.tokenVerdict({ chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
console.log(report.verdict, report.billing, tg.getSpending());
```

The signer can be a viem account, a viem wallet client, or a browser EIP-1193 wallet. No additional x402 package is required. `paidFetch` from an existing x402 client continues to work.

```js
const credits = new TxGuardClient({ apiKey: process.env.TXGUARD_API_KEY });
// Free check first; if the verdict is WARN or BLOCK, spend credits on the full report.
const result = await credits.guardAndEscalate(
  { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
  { kind: "token" },
);
```

### Python: prepaid credits

```python
from txguard import TxGuardClient

tg = TxGuardClient(api_key="txg_your_existing_credit_key")
report = tg.token_verdict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")
print(report["verdict"], report["billing"])
```

Use `node examples/credit-pass-quickstart.mjs` for a no-payment price preview; add `--pay` with `EVM_PRIVATE_KEY` to buy a Starter Pass, save its key locally, and request one report.
