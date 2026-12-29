# @txguard/agentkit-provider — Coinbase AgentKit Integration

Pre-sign transaction firewall for **Coinbase AgentKit** autonomous agents holding Base USDC (and 12 EVM chains + Solana).

Simulates every unsigned transaction, ERC-20/Solana token, and EIP-712 Permit/Permit2/Seaport/SafeTx signature on **live chain state** via [TxGuard](https://txguard.aiutino-sfida.workers.dev) **before** your agent signs.

- **Free tier by default**: Keyless, EIP-191 signed `ALLOW / WARN / BLOCK` verdicts (`/v1/verdict`, `/v1/token-check`, `/v1/typed-data-check`, `/v1/address-check`, `/v1/guard`).
- **Automatic x402 paid tier**: Pass an x402-wrapped `paidFetch` (e.g. from `@x402/fetch` backed by your AgentKit Base USDC wallet) or a TxGuard Credit Pass `apiKey` (`txg_...`) to unlock full forensic reports (`/v1/preflight`, `/v1/token-verdict`, `/v1/typed-data-report`, `/v1/guard-report` — $0.01 USDC on Base).
- **Drop-in `sendTransaction` firewall**: Use `wrapWalletProviderWithTxGuard(walletProvider)` to automatically screen every outgoing transaction from **every** AgentKit ActionProvider before it is signed.
- **Zero required runtime dependencies**: Works out of the box on Node 18+ with `@coinbase/agentkit`.

## Quick Start (Free Tier — Copy & Paste)

```js
import { AgentKit, ViemWalletProvider } from "@coinbase/agentkit";
import {
  txGuardActionProvider,
  wrapWalletProviderWithTxGuard,
} from "./examples/integrations/coinbase-agentkit-txguard/index.mjs";

// 1. Wrap your AgentKit walletProvider so EVERY sendTransaction is screened before signing
const safeWallet = wrapWalletProviderWithTxGuard(walletProvider, {
  blockOnWarn: false, // set true for strict policy (blocks WARN as well as BLOCK)
});

// 2. Register TxGuard as an AgentKit ActionProvider
const agentkit = await AgentKit.from({
  walletProvider: safeWallet,
  actionProviders: [
    txGuardActionProvider(), // free keyless tier by default
  ],
});
```

## Paid Forensic Tier (x402 Base USDC or Credit Pass)

```js
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";
import { txGuardActionProvider } from "./examples/integrations/coinbase-agentkit-txguard/index.mjs";

// Option A: Pay-per-call via x402 USDC on Base ($0.01/report)
const client = new x402Client().register("eip155:8453", new ExactEvmScheme(privateKeyToAccount(process.env.EVM_PRIVATE_KEY)));
const paidFetch = wrapFetchWithPayment(fetch, client);
const txguard = txGuardActionProvider({ paidFetch });

// Option B: Prepaid Credit Pass ($1.00 USDC = 150 credits, 33% discount)
const txguardWithPass = txGuardActionProvider({
  apiKey: process.env.TXGUARD_API_KEY, // txg_...
});
```

## Exposed AgentKit Actions

| Action | Free Endpoint | Paid x402 Endpoint | Purpose |
|---|---|---|---|
| `txguard_preflight_tx` | `POST /v1/verdict` | `POST /v1/preflight` | Simulate unsigned EVM/Solana tx before signing |
| `txguard_check_token` | `POST /v1/token-check` | `POST /v1/token-verdict` | Honeypot, buy/sell tax & admin-authority check |
| `txguard_check_typed_data` | `POST /v1/typed-data-check` | `POST /v1/typed-data-report` | EIP-712 Permit/Permit2/Seaport/SafeTx firewall |
| `txguard_check_address` | `POST /v1/address-check` | `POST /v1/address-report` | Address & contract risk screening |
| `txguard_wallet_guard` | `POST /v1/guard` | `POST /v1/guard-report` | One-shot agent wallet policy guard |
| `txguard_safe_send_transaction` | `POST /v1/verdict` + `sendTransaction` | `POST /v1/preflight` + `sendTransaction` | Pre-sign gated broadcast (blocks `BLOCK` verdicts) |

## Supported Networks (12 EVM + Solana)

Base (`8453`), Ethereum (`1`), Arbitrum (`42161`), Optimism (`10`), Polygon (`137`), BSC (`56`), Avalanche (`43114`), zkSync (`324`), Linea (`59144`), Scroll (`534352`), Gnosis (`100`), Unichain (`130`), and Solana (`solana-mainnet`).

## Run Tests

```bash
cd examples/integrations/coinbase-agentkit-txguard
npm test
```
