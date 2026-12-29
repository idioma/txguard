# @txguard/goat-plugin — GOAT SDK Integration

Pre-sign transaction firewall plugin for **GOAT SDK (`@goat-sdk/core`)** autonomous onchain agents on Base (and 11 other EVM chains + Solana).

Because GOAT plugins are framework-agnostic, this single plugin gives **Vercel AI SDK**, **LangChain**, **ElizaOS**, and **CrewAI** agents pre-sign EVM/Solana transaction simulation, token honeypot detection, and EIP-712 signature screening via [TxGuard](https://txguard.aiutino-sfida.workers.dev).

- **Free tier by default**: Keyless, EIP-191 signed `ALLOW / WARN / BLOCK` verdicts (`/v1/verdict`, `/v1/token-check`, `/v1/typed-data-check`, `/v1/address-check`, `/v1/guard`).
- **Automatic x402 paid tier**: Pass an x402-wrapped `paidFetch` (e.g. from `@x402/fetch` backed by your Base USDC wallet) or a TxGuard Credit Pass `apiKey` (`txg_...`) to unlock full forensic reports ($0.01 USDC on Base).
- **Drop-in `EVMWalletClient` firewall**: Wrap your GOAT wallet with `guardGoatWalletClient(wallet)` so **every** `sendTransaction()` call from Uniswap, 1inch, ERC-20, or any other GOAT plugin is simulated by TxGuard before signing.
- **Zero required runtime dependencies**: Works directly on Node 18+.

## Quick Start with Vercel AI SDK + Viem on Base (Copy & Paste)

```js
import { getOnChainTools } from "@goat-sdk/adapter-vercel-ai";
import { viem } from "@goat-sdk/wallet-viem";
import { generateText } from "ai";
import { openai } from "@ai-sdk/openai";
import {
  txguard,
  guardGoatWalletClient,
} from "./examples/integrations/goat-sdk-txguard/index.mjs";

// 1. Wrap your GOAT viem wallet so every plugin's sendTransaction is screened first
const safeWallet = guardGoatWalletClient(viem(walletClient), {
  blockOnWarn: false, // set true to also block WARN verdicts
});

// 2. Register the TxGuard GOAT plugin (free keyless tier by default)
const tools = await getOnChainTools({
  wallet: safeWallet,
  plugins: [txguard()],
});

const result = await generateText({
  model: openai("gpt-4o-mini"),
  tools,
  maxSteps: 5,
  prompt: "Check whether 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 on Base is safe before swapping.",
});
```

## Paid Forensic Tier (x402 Base USDC or Credit Pass)

```js
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";
import { txguard } from "./examples/integrations/goat-sdk-txguard/index.mjs";

// Option A: Pay-per-call via x402 USDC on Base ($0.01/report)
const client = new x402Client().register("eip155:8453", new ExactEvmScheme(privateKeyToAccount(process.env.EVM_PRIVATE_KEY)));
const paidFetch = wrapFetchWithPayment(fetch, client);
const paidPlugin = txguard({ paidFetch });

// Option B: Prepaid Credit Pass ($1.00 USDC = 150 credits, 33% discount)
const creditPassPlugin = txguard({ apiKey: process.env.TXGUARD_API_KEY });
```

## Exposed GOAT Tools

| Tool | Free Endpoint | Paid x402 Endpoint | Purpose |
|---|---|---|---|
| `txguard_preflight_transaction` | `POST /v1/verdict` | `POST /v1/preflight` | Simulate unsigned EVM/Solana tx before signing |
| `txguard_check_token` | `POST /v1/token-check` | `POST /v1/token-verdict` | Honeypot, buy/sell tax & admin-authority check |
| `txguard_check_typed_data` | `POST /v1/typed-data-check` | `POST /v1/typed-data-report` | EIP-712 Permit/Permit2/Seaport/SafeTx firewall |
| `txguard_check_address` | `POST /v1/address-check` | `POST /v1/address-report` | Address & contract risk screening |
| `txguard_wallet_guard` | `POST /v1/guard` | `POST /v1/guard-report` | One-shot agent wallet policy guard |
| `txguard_guard_send_transaction` | `POST /v1/verdict` + `sendTransaction` | `POST /v1/preflight` + `sendTransaction` | Pre-sign gated broadcast (blocks `BLOCK` verdicts) |

## Supported Chains (12 EVM + Solana)

Base (`8453`), Ethereum (`1`), Arbitrum (`42161`), Optimism (`10`), Polygon (`137`), BSC (`56`), Avalanche (`43114`), zkSync (`324`), Linea (`59144`), Scroll (`534352`), Gnosis (`100`), Unichain (`130`), and Solana.

## Run Tests

```bash
cd examples/integrations/goat-sdk-txguard
npm test
```
