# TxGuard — pre-sign transaction firewall for AI agents

[![TxGuard 2.52.1](https://txguard.aiutino-sfida.workers.dev/badge.svg)](https://txguard.aiutino-sfida.workers.dev/benchmark) [![TxGuard MCP server](https://glama.ai/mcp/servers/idioma/txguard/badges/score.svg)](https://glama.ai/mcp/servers/idioma/txguard)

Agents now hold wallets and sign calldata they did not write: from dApps, aggregators, other agents, or a prompt. **TxGuard simulates the exact unsigned EVM transaction on the live chain state before it is signed** and answers **ALLOW / WARN / BLOCK** with reasons.

- **Real asset changes** for the signing wallet (native, ERC-20, NFTs) from an `eth_simulateV1` transfer trace — not calldata guessing.
- **Approvals granted**: unlimited allowances, `setApprovalForAll`, approvals to plain wallets (drainer pattern) → BLOCK.
- **Same-block sell-back test**: for every token the wallet would receive, TxGuard routes and simulates selling it back *right after your tx, in the same simulated block*. Revert = honeypot (BLOCK); loss vs quote = hidden sell tax (WARN/BLOCK). Measured, not looked up in a blacklist.
- **Reverting transactions** are caught before they burn gas.

Chains: Base, Ethereum, Arbitrum, Optimism, Polygon, BNB Chain, Avalanche, Gnosis, Linea, Unichain (transaction + token checks) and Solana (transaction preflight + v0 ALT warning + token checks). No account, no API key.

**Guide:** [Pre-sign checks for AI agent wallets with TxGuard and SwapRail](docs/pre-sign-checks.md).

**Solana token check** (`{"chain":"solana","token":"<mint>"}` on /v1/token-check or /v1/token-verdict): mint and freeze authority, Token-2022 extensions (permanent delegate, transfer hook, transfer fee and its authority, non-transferable, default-frozen accounts, pausable), plus a Jupiter buy (SOL -> token) and sell-back quote to measure round-trip loss and exit liquidity. Quote-based on Solana; nothing is signed.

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

### Python: built-in x402 payments (v2.52.0)

Download `/sdk/txguard.py` into your project. Free checks still use only the Python standard library; paid reports need only `eth-account`.

```python
import os
from eth_account import Account
from txguard import TxGuardClient

# pip install eth-account; download txguard.py from https://txguard.aiutino-sfida.workers.dev/sdk/txguard.py
tg = TxGuardClient(
    signer=Account.from_key(os.environ["EVM_PRIVATE_KEY"]),
    max_per_call_usdc="0.10",
    max_total_usdc="0.30",
)
report = tg.token_verdict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")
print(report["verdict"], report.get("billing"), tg.get_spending())

# For repeated checks, also pass prepaid="starter" and on_credit_pass=save_callback.
# This buys a 0.10 USDC Starter Pass (12 credits) on the first paid report.
# save_callback receives the purchase response; store its apiKey securely.
```

Supports x402 v2 by default and legacy v1 with `x402_version=1`. Payments are restricted to Base USDC and the configured recipient. Every signed authorization counts against the budget, and failed or uncertain payments are not retried automatically.

```bash
python3 examples/python-budget-client.py --token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
# Free preview above. Add --pay --prepaid to buy a Starter Pass and save its key for later runs.
```

Paid LangChain and CrewAI tools can use the same payer: pass `paid_post=tg.x402` to `create_txguard_tools(include_paid=True, ...)` where `tg` is configured as above. For prepaid use across LangChain/CrewAI tools, save the purchased key and set `TXGUARD_API_KEY`.

Remote MCP clients can supply a prepaid key through the `X-TxGuard-Key` connection header (preferred) or the `txguard_key` argument, which is now declared by all 12 credit-payable report tools.

### Python: prepaid credits

```python
from txguard import TxGuardClient

tg = TxGuardClient(api_key="txg_your_existing_credit_key")
report = tg.token_verdict("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")
print(report["verdict"], report["billing"])
```

Use `node examples/credit-pass-quickstart.mjs` for a no-payment price preview; add `--pay` with `EVM_PRIVATE_KEY` to buy a Starter Pass, save its key locally, and request one report.


## Endpoints

Hosted at https://txguard.aiutino-sfida.workers.dev

| | |
|---|---|
| `POST /v1/verdict` | **free** — verdict only |
| `POST /v1/preflight` | **0.01 USDC on Base via [x402](https://x402.org)** (v1 `X-PAYMENT` or v2 `PAYMENT-SIGNATURE`) — full signed report; charged only after the report is produced |
| `POST /v1/token-check` | **free**, token-only verdict, body `{"chain":"base","token":"0x…"}` |
| `POST /v1/token-verdict` | **0.01 USDC**, full signed token report: simulated buy + sell-back, honeypot, hidden taxes, round-trip loss |
| `POST /v1/pump-check` | **0.005 USDC** (or 1 credit) fast memecoin honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen (Base, Solana & 12 EVM chains) |
| `POST /v1/address-screen` | **0.005 USDC** (or 1 credit) fast-path sanctions, phishing, drainer, mixer & protocol counterparty screen (12 EVM chains & Solana) |
| `POST /v1/safe-swap` | **0.015 USDC** (or 2 credits + 0.15% SwapRail fee) atomic tokenOut honeypot screen + SwapRail best-price calldata + `eth_simulateV1` preflight (omits `unsignedTx` on `BLOCK`) |
| `POST /v1/wallet-audit` | **0.05 USDC** (or 5 credits) multi-chain EVM wallet hygiene & exposure audit: EIP-7702 delegation, native & ERC-20 USD exposure, active/unlimited token & NFT approvals, GoPlus address risk signals, and ready-to-sign revoke calldata (`approve(0)` / `setApprovalForAll(false)`), EIP-191 signed. |
| `POST /v1/credit-pass` ($1.00 = 150 credits; legacy `x402-fetch` v1: pass `BigInt(1_000_000)` as 3rd arg `maxValue`) or `POST /v1/starter-pass` ($0.10 = 12 credits, works with default `x402-fetch` v1) | **1.00 USDC** (x402, Base) Prepaid Credit Pass API key (`txg_...`) loaded with **150 credits** (90-day TTL, 33% bulk discount). Pass `X-TxGuard-Key: txg_...` or `Authorization: Bearer txg_...` on any paid `/v1/*` endpoint for zero per-call x402 signing latency. Free balance check: `GET /v1/credit-balance`. |
| `POST /v1/x402-report` | **0.01 USDC** (x402, Base) paid x402 merchant forensic report: audits a merchant `PaymentRequired` challenge (provided as `paymentRequired` / `challenge` / `accepts` / base64 `paymentRequiredHeader`, or captured live from an SSRF-protected HTTPS `url`): on-chain `payTo` inspection (EOA/contract/proxy, balance, txCount), official USDC asset verification, Bazaar discovery compliance, optional EIP-3009 authorization check, EIP-191 receipt. MCP `x402_report`, A2A `x402_report`. Free `/v1/x402-check` advertises it via `upgrade` + `X-TxGuard-Upgrade-x402` |
| `POST /v1/x402-check` | **free**, signed check of an x402 payment authorization (EIP-3009 or Permit2) against the expected quote (recipient, amount, asset, network, window, nonce, signature) |
| `POST /v1/typed-data-check` | **free**, EIP-712 Signature Firewall (Permit, Permit2, PermitBatch, Seaport, EIP-3009, Gnosis Safe `SafeTx`, ERC-7683 intents, Hyperliquid, Polymarket) |
| `POST /v1/address-check` | **free**, EVM (6 chains) + Solana address/contract/proxy/burn/SELFDESTRUCT inspector |
| `POST /v1/guard` | **free**, one-shot Wallet Policy Guard (`preset: strict \| balanced \| defi-trader` or custom policy) |
| `POST /v1/batch-guard` | **free**, bundle policy guard for 1–5 transactions in parallel |
| `POST /mcp` | **MCP (Streamable HTTP, 22 tools)** — 7 free verdicts + 14 paid x402 tools + credit balance; SEP-1649 Server Card at `/.well-known/mcp/server-card.json` |
| `POST /a2a` | **A2A JSON-RPC 2.0** (`message/send`, `SendMessage`); Agent Card at `/.well-known/agent-card.json` |
| `GET /.well-known/x402.json` | x402 Bazaar discovery manifest for all 6 paid endpoints |
| `GET /benchmark` | public reproducible benchmark (JSON at `/benchmark.json`) |
| `GET /status`, `GET /stats` | live RPC status; real usage counters |
| `GET /verify` | how to verify signed results |
| `GET /v1/info` | metadata, example body |

Body: `{"chain":"base","from":"0xSigner","to":"0x…","data":"0x…","value":"0"}`

```js
import { wrapFetchWithPayment } from "x402-fetch";
const fetchPaid = wrapFetchWithPayment(fetch, walletClient);
const r = await fetchPaid("https://txguard.aiutino-sfida.workers.dev/v1/preflight", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ chain: "base", from: me, to: tx.to, data: tx.data, value: String(tx.value ?? 0) }) });
const { verdict, reasons } = await r.json();
if (verdict === "BLOCK") throw new Error("TxGuard: " + reasons.join("; "));
```

MCP client config:
```json
{ "mcpServers": { "txguard": { "url": "https://txguard.aiutino-sfida.workers.dev/mcp" } } }
```

## Trust

- Verdicts are free. Paid reports are charged only after the result is computed; if the check fails you are not charged.
- Every verdict and report carries an `attestation` signed with EIP-191 by the dedicated TxGuard signer `0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25` (not the payment wallet). It includes chain, block number, verdict, reason codes, a hash of your input and a hash of the report. See https://txguard.aiutino-sfida.workers.dev/verify and `verify-attest.mjs`.
- Public benchmark: https://txguard.aiutino-sfida.workers.dev/benchmark (reproduce with `node benchmark/run-benchmark.mjs`).

## Testing

Run the deterministic unit & handler test suite (mocked RPC/DEX, no network or keys required):

```bash
npm ci
npm test
```

## Source

`src/index.js` is the whole server (a Cloudflare Worker). It is open source (MIT) and can be run and deployed independently — see [Self-Hosting](#self-hosting-run-your-own-instance).

## 1-Click MCP & SDK Install (Zero Credentials Required)

- **Cursor (1-click MCP install):** [Install TxGuard in Cursor](cursor://anysphere.cursor-deeplink/mcp/install?name=txguard&config=eyJ1cmwiOiJodHRwczovL3R4Z3VhcmQuYWl1dGluby1zZmlkYS53b3JrZXJzLmRldi9tY3AifQ==)
- **VS Code (1-click MCP install):** [Install TxGuard in VS Code](vscode:mcp/install?%7B%22name%22%3A%22txguard%22%2C%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Ftxguard.aiutino-sfida.workers.dev%2Fmcp%22%7D)
- **Claude Code (1-line):** `claude mcp add --transport http txguard https://txguard.aiutino-sfida.workers.dev/mcp`
- **Node / stdio MCP bridge (1-line):** `npx -y github:idioma/txguard`
- **Python SDK (1-line, zero dependencies):** `pip install git+https://github.com/idioma/txguard.git`

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/idioma/txguard)

## Self-Hosting (Run Your Own Instance)

TxGuard is a single Cloudflare Worker (`src/index.js`) plus static files in `public/`. You can run it locally and deploy your own instance to your own Cloudflare account; it does not depend on the hosted `txguard.aiutino-sfida.workers.dev` deployment.

```bash
git clone https://github.com/idioma/txguard.git
cd txguard
npm install
npm test                 # deterministic unit & handler tests (mocked RPC/DEX, no keys needed)
npx wrangler dev         # local instance, e.g. http://localhost:8787
npx wrangler login       # once, to use your own Cloudflare account
npx wrangler deploy      # deploy your own instance
```

Configuration (`wrangler.toml`):

- `PAY_TO` — the Base address that receives USDC for the 13 paid x402 endpoints. Set it to your own wallet before deploying.
- `TXGUARD_SIGNER_KEY` (optional secret) — private key of the EIP-191 attestation signer. Set it with `npx wrangler secret put TXGUARD_SIGNER_KEY`. If it is not set, responses are returned without the signed `attestation`; verdicts still work.
- `TXGUARD_KV` (optional KV binding) — used for usage counters and the A2A task store (`tasks/get`, `tasks/cancel`). Create your own namespace with `npx wrangler kv namespace create TXGUARD_KV` and put its id in `wrangler.toml`, or remove the `[[kv_namespaces]]` block; features that use KV fall back to in-memory state or are skipped.
- Remove or change `account_id` in `wrangler.toml` so the deploy targets your Cloudflare account.

The MCP stdio server can also be run directly: `node stdio.mjs`.

## Limits

Simulation of current state; state can change before inclusion. Off-chain EIP-712 signatures (Permit, Permit2, Seaport, EIP-3009, SafeTx) are checked statically plus live bytecode/EOA verification via `POST /v1/typed-data-check` and `POST /v1/typed-data-report`. Not financial advice.

License: MIT

## 0.5.0 Highlights
- **Deeper EVM token risk signals (Issue #2):** parallel on-chain checks for upgradeable proxies (known issuers like USDC/USDT/cbBTC emit `TOKEN_PROXY_KNOWN_ISSUER` as INFO; unknown proxies emit `TOKEN_UPGRADEABLE_PROXY` as WARN), `paused()` (`TOKEN_PAUSED`), `owner()` renounced check (`OWNER_RENOUNCED`), and instruction-aware bytecode scan for `SELFDESTRUCT` and admin selectors (blacklist, pause, mint, fee-setter).
- **RPC rate-limit failover:** automatic detection of HTTP 429 / JSON-RPC rate-limit errors with 60s per-URL cooldown and expanded Base RPC pool.

## 0.6.0 Highlights
- **EIP-712 Signature Firewall (`POST /v1/typed-data-check` + MCP `typed_data_check`, free & EIP-191 signed):** catches phishing/drainer off-chain signatures before signing — ERC-2612/DAI `Permit`, Permit2 `PermitSingle`/`PermitBatch`/`PermitTransferFrom`, Seaport `OrderComponents` zero-consideration drains, and EIP-3009 authorizations.
- **v1.9.9 DeFi drainer defenses & verdict receipts:** Aave V3 approveDelegation credit-delegation defense (CREDIT_DELEGATION_BURN / CREDIT_DELEGATION_UNLIMITED BLOCK, direct and nested in Multicall3/Safe MultiSend/ERC-4337/ERC-7579), ERC-4626 vault receiver checks (VAULT_BURN_RECEIVER BLOCK, VAULT_THIRD_PARTY_RECEIVER WARN), ERC-20 transfer/transferFrom TRANSFER_TO_BURN BLOCK for zero/0x…01 recipients and any burn recipient hidden in a nested batch (a direct 0x…dead burn stays informational), Aave V3 Pool + Morpho Blue in the known-protocol registry, deterministic SHA-256 verdictHash receipt on every verdict, and SDK guardAndEscalate() / guard_and_escalate() free-to-x402 escalation.
- **v1.9.8 EVM bytecode & multi-chain:** EIP-1167 minimal proxy (clone) resolver (`CLONE_IMPLEMENTATION_BURN` BLOCK, `EIP1167_CLONE_KNOWN`, `cloneImplementation` metadata), PUSH-aware SELFDESTRUCT opcode walker (`CONTRACT_HAS_SELFDESTRUCT`), 4 new verified EVM chains (Avalanche C-Chain `43114`/`avax`, Gnosis `100`/`xdai`, Linea `59144`, Unichain `130`) with multi-RPC failover, and 5 new one-click playground presets.
- **v1.9.7 DeFi / Perps / Cross-chain EIP-712 coverage:** ERC-7683 cross-chain intents (`CROSSCHAIN_INTENT_ZERO_OUTPUT`, `CROSSCHAIN_INTENT_BURN_RECIPIENT`), Hyperliquid L1 actions (`ApproveAgent`, `UsdSend`, `Withdraw3`, `SpotSend`: `HYPERLIQUID_APPROVE_AGENT`, `HYPERLIQUID_BURN_RECIPIENT`, `HYPERLIQUID_OUTBOUND_TRANSFER`), Polymarket CTF Exchange orders (`POLYMARKET_ZERO_VALUE_ORDER`, `POLYMARKET_BURN_TAKER`), plus Uniswap Universal Router, 1inch v6 and Polymarket exchanges in the verified-protocol list.
- **Token-check latency & reliability:** fast 429 cooldown + direct V2/V3 fallback on both buy and sell routes, `SIM_HEDGE_MS = 750`, and skipping `tokenMeta` on free verdicts.

## Quick Install
Copy-paste setup for Cursor, Claude Desktop, OpenClaw / remote MCP, and x402 clients: [llms-install.md](https://txguard.aiutino-sfida.workers.dev/llms-install.md)

## 0.7.0 Highlights
- **Batch Token Verdict (`POST /v1/batch-token-verdict` + MCP `batch_token_verdict`, 0.03 USDC x402):** check 1–5 EVM/Solana tokens in parallel in one EIP-191 signed report (40% cheaper than 5 single calls).
- **Live Playground (`/try`):** interactive 1-click browser playground with presets and client-side attestation hash verification.
- **Zero-dep JS SDK (`/sdk/txguard.mjs`, `sdk/txguard.mjs`)** and **local `stdio` MCP bridge (`stdio.mjs`, `Dockerfile`, `glama.json`)** for Glama & stdio-only clients.

## 0.8.0 Highlights
- **EOA Approval / Permit Phishing Guard:** live `eth_getCode` verification of spenders/operators on `/v1/verdict`, `/v1/preflight`, and `/v1/typed-data-check` — unlimited ERC-20 approve, NFT `setApprovalForAll`, and unlimited EIP-712 `Permit`/`Permit2` to non-contract EOAs return `BLOCK` (`APPROVAL_TO_EOA` / `PERMIT_TO_EOA`); bounded EOA approvals return `WARN` (`APPROVAL_TO_EOA_BOUNDED` / `PERMIT_TO_EOA_BOUNDED`).
- **Framework Integration Packages ([`examples/integrations/`](examples/integrations/)):**
  - [`examples/integrations/coinbase-agentkit-txguard`](examples/integrations/coinbase-agentkit-txguard) — Tested Coinbase AgentKit `ActionProvider` (`txGuardActionProvider()`) + `wrapWalletProviderWithTxGuard()` pre-sign `sendTransaction` firewall (free tier by default, x402 Base USDC / Credit Pass paid tier when configured)
  - [`examples/integrations/goat-sdk-txguard`](examples/integrations/goat-sdk-txguard) — Tested GOAT SDK (`@goat-sdk/core`) plugin (`txguard()`) + `guardGoatWalletClient()` firewall for Vercel AI SDK, LangChain, CrewAI & ElizaOS agents on 12 EVM chains + Solana
- **Ready-to-run paid x402 client ([`examples/x402-fetch-pay-report.mjs`](examples/x402-fetch-pay-report.mjs)):** dry run by default (prints the live HTTP 402 price, network, payTo and Bazaar flag, no wallet needed); `--pay` with `EVM_PRIVATE_KEY` buys a report through `@x402/fetch` (x402 v2, Base USDC) and prints the settlement receipt.
- **Production Starter Kits ([`examples/starters/`](examples/starters/)):**
  - [`examples/starters/base-safe-swap-bot-ts`](examples/starters/base-safe-swap-bot-ts) — TypeScript Base Safe-Swap Bot (TxGuard preflight + SwapRail quote + EIP-191 receipt verification)
  - [`examples/starters/base-safe-swap-bot-py`](examples/starters/base-safe-swap-bot-py) — Python Base Safe-Swap Bot (zero-dep `txguard.py` + SwapRail quote + fail-closed guard)
  - [`examples/starters/mcp-agent-configs`](examples/starters/mcp-agent-configs) — Copy-paste MCP configs for Claude Desktop, Cursor, Windsurf, Cline, OpenClaw, and LangGraph/CrewAI
- **Python SDK & TypeScript types:** zero-dep `sdk/txguard.py` (`/sdk/txguard.py`), `sdk/txguard.d.ts` (`/sdk/txguard.d.ts`), and ready-to-run `examples/` (`viem-guard.mjs`, `langchain-tool.py`, `x402-paid-client.mjs`, and new in 1.9.7: `crewai-tool.py` CrewAI tools, `ethers-guard.mjs` Ethers.js v6 guarded signer, `solana-guard.mjs` Solana pre-sign middleware).

## 0.9.0 Highlights
- **Solana Transaction Preflight (`POST /v1/verdict`, `POST /v1/preflight`, MCP `tx_verdict`/`tx_preflight`):** pass `{ chain: "solana", transaction: "<base64>" }` (or `serializedTransaction`) to run live `simulateTransaction` and detect simulation errors (`SOLANA_SIMULATION_FAILED`), System Program `Assign` drainers (`SOLANA_SYSTEM_ASSIGN`), `SetAuthority` (`SOLANA_SET_AUTHORITY`), `CloseAccount` (`SOLANA_CLOSE_ACCOUNT`), and SPL `Approve` delegates (`SOLANA_TOKEN_DELEGATE`).

## 1.5.0 Flagship Release
- **Free Signed Address & Contract Inspector (`POST /v1/address-check` + MCP `address_check`):** inspect any EVM (6 chains) or Solana address for EOA vs contract, bytecode size, proxy implementation, `SELFDESTRUCT` opcode, known protocol/stablecoin recognition, or Solana account owner/executable status.
- **Paid EIP-712 Forensic Report (`POST /v1/typed-data-report` + MCP `typed_data_report`, 0.01 USDC x402):** full forensic enrichment (spender bytecode/proxy + verifyingContract proxy & token metadata) on top of the EIP-712 Signature Firewall.
- **9 MCP tools**, **4 x402 paid endpoints**, **12 EVM chains + Solana**, **201 deterministic unit tests**, **14/14 public benchmark (146 ms median)**, zero-dep JS/TS & Python SDKs.

## One-Shot Agent Wallet Policy Guard (`1.5.0`)

Combine transaction simulation, approval inspection, optional token safety check, and custom wallet policy rules in **one EIP-191 signed call**:
- Free signed: `POST /v1/guard` (and MCP tool `wallet_guard`)
- Paid forensic report ($0.01 USDC x402 on Base): `POST /v1/guard-report`
- Drop-in framework examples: [`examples/agentkit-policy-guard.mjs`](examples/agentkit-policy-guard.mjs) (Coinbase AgentKit / viem) and [`examples/elizaos-txguard-action.mjs`](examples/elizaos-txguard-action.mjs) (ElizaOS)

## Zero-Clone 1-Command MCP Install & Docs (`1.5.0`)

- **Interactive Docs & Copy-Paste Config Hub:** [`https://txguard.aiutino-sfida.workers.dev/docs`](https://txguard.aiutino-sfida.workers.dev/docs)
- **Local stdio MCP (zero clone):** `npx -y github:idioma/txguard`
- **Calibrated Risk Scoring on every verdict:** `riskScore` (`0–100`), `riskLevel` (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`), `recommendedAction` (`PROCEED` / `REVIEW_BEFORE_SIGNING` / `REJECT_DO_NOT_SIGN`)
- **Built-in Policy Presets on `/v1/guard` & `wallet_guard`:** `preset: "strict" | "balanced" | "defi-trader"` (explicit `policy` fields override preset defaults)

## Drainer & Admin Intelligence + Architecture Comparison (`1.5.0`)

- **Drainer & Admin Selector Intelligence:** detects `setApprovalForAll` to EOA (`NFT_SET_APPROVAL_FOR_ALL_TO_EOA` -> `BLOCK`), on-chain Permit/Permit2 calls (`PERMIT_ONCHAIN_CALL`), admin privilege calls (`transferOwnership`, `upgradeTo`, `upgradeToAndCall` -> `WARN` or `BLOCK` under `strict` preset), and multicall batches.
- **Verified DeFi Protocol Directory (`KNOWN_PROTOCOLS`):** recognizes canonical routers & tokens (Permit2, Uniswap Universal Router, Aerodrome, 1inch v6, Aave V3, USDC, WETH) and attaches `knownProtocol: { name, category }` to reduce false positives.
- **Architecture Comparison:** [`https://txguard.aiutino-sfida.workers.dev/compare`](https://txguard.aiutino-sfida.workers.dev/compare)

## Transaction Bundle Guard & Zero-Leak Proof Links (`1.5.0`)

- **Bundle Policy Guard (`POST /v1/batch-guard` & MCP `batch_wallet_guard`):** evaluate 1–5 multi-step transactions (`approve` + `swap` + `stake`) in parallel against custom policy presets (`strict` | `balanced` | `defi-trader`), returning `verdict`, max `riskScore`, `allPassed`, `blockedIndex`, and an EIP-191 signed receipt (11 MCP tools total).
- **Zero-Leak Shareable Proof Links (`/verify#proof=<base64url>`):** click **Copy Shareable Proof Link** on `/try` to verify any signed TxGuard receipt 100% client-side in `/verify`.

## Paid x402 Bundle Report & Bazaar Discovery (`1.5.0`)

- **6 paid x402 endpoints** on Base USDC (all with full x402 Bazaar `outputSchema` discovery metadata in HTTP `402` and `/.well-known/x402`): `/v1/preflight` ($0.01), `/v1/token-verdict` ($0.01), `/v1/batch-token-verdict` ($0.03), `/v1/typed-data-report` ($0.01), `/v1/guard-report` ($0.01), and **`/v1/batch-guard-report` ($0.03)**.

## Add the Protected by TxGuard badge

```markdown
[![Protected by TxGuard](https://txguard.aiutino-sfida.workers.dev/protected-badge.svg)](https://txguard.aiutino-sfida.workers.dev)
```

## 1.6.x–1.7.x Highlights
- **A2A JSON-RPC 2.0 (`POST /a2a`) & Full Discovery:** Agent Card (`/.well-known/agent-card.json` & `/.well-known/agent.json`), SEP-1649 MCP Server Card (`/.well-known/mcp/server-card.json`, 13 tools), and x402 discovery (`/.well-known/x402.json`, 6 paid resources).
- **Multi-Chain Direct V2/V3 Fast-Path (All 10 EVM Chains):** parallel direct V2 + V3 pool round-trip checks with canonical stables across Base, Ethereum, Arbitrum, Optimism, Polygon, BSC (direct V2/V3) plus Avalanche, Gnosis, Linea, Unichain — resilient to aggregator outages and 14/14 on the public benchmark.
- **EIP-712 `SafeTx` DELEGATECALL Defense & Burn Protection:** blocks unverified Gnosis Safe `DELEGATECALL` (`operation=1`), supports `PermitBatchTransferFrom` / `PermitBatchWitnessTransferFrom`, blocks zero/burn-address targets (`0x0`, `0x...dEaD`, `0x...0001`), and recognizes verified DeFi protocols.
- **Expanded Calldata Decoder (`DEC_ABI`) & Full SDK Parity:** decodes Base SwapRouter02, Permit2 on-chain approvals, Gnosis Safe `execTransaction`, EIP-3009 `receiveWithAuthorization`, and admin takeover selectors (`transferOwnership`, `renounceOwnership`, `upgradeTo`, `upgradeToAndCall`, `grantRole`, `revokeRole`). Zero-dependency JS, TypeScript, and Python SDKs (`sdk/` & `/sdk/*`) cover all free endpoints.

## v2.10–v2.11 — x402scan Discovery, Official `@x402/mcp` Transport & Verified Listings

- **x402scan OpenAPI Discovery (`GET /openapi.json`)**: `info.x-guidance`, `x-payment-info.protocols: [{ x402: {} }]`, `security: []` on all 11 free routes, and JSON `200` output schemas on all 17 endpoints — validated live on x402scan (`18/18` classified, `7` paid registered, `0` failed).
- **Official `@x402/mcp` Transport (`POST /mcp`)**: unpaid calls to all 7 paid MCP tools return `isError: true` + `x402Version: 2` `PaymentRequired` + `_meta["x402/payment-required"]` (even on empty-args discovery probes); paid calls accept `_meta["x402/payment"]` and return `_meta["x402/payment-response"]`. See [`examples/x402-mcp-client.mjs`](examples/x402-mcp-client.mjs).
- **Verified Ecosystem Listings**: [x402scan](https://www.x402scan.com/server/398b5332-38cd-4f05-ba20-63a2c55083ac) · [402index.io](https://402index.io) (domain-verified, 7 approved endpoints) · [x402-trust.com](https://x402-trust.com/endpoint/621151) (live scored + `/mcp` queued) · [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=dev.workers.aiutino-sfida.txguard) · [Glama](https://glama.ai/mcp/connectors/dev.workers.aiutino-sfida.txguard/txguard).

## v2.40.0 — Prepaid Credit Pass Promotion, SwapRail Cross-Links & Ecosystem Consistency (12 EVM + Solana, 13 Paid x402 v2, 21 MCP Tools)
- Featured Prepaid Credit Pass (`POST /v1/credit-pass`, $1.00 USDC = 150 credits via `X-TxGuard-Key`, zero per-call signing latency) across `/`, `/.well-known/agent-card.json`, and `/apis.json`.
- Updated `POST /a2a` `agent/authenticatedExtendedCard`, `/apis.json`, `/docs`, `/llms.txt`, `/skill.md`, `server-card.json`, and `server.json` to `2.40.0` (12 EVM chains + Solana, 13 paid x402 v2 endpoints, 21 MCP tools) with direct cross-links to sister service [SwapRail](https://swaprail.aiutino-sfida.workers.dev).

## v2.31.0 — Complete `llms-install.md` (All 15 MCP Tools + 1-Line SDK Wrappers) & `stdio.mjs` Test Coverage

- **Updated `public/llms-install.md`**: lists all 8 paid MCP tools (adding `x402_report` and `batch_token_verdict`), 1-line JS/Python SDK wrappers, and `a2a-cli` AI Catalog discovery.
- **Added `test/stdio.test.mjs`**: end-to-end subprocess test verifying `stdio.mjs` MCP JSON-RPC bridging, parse-error handling (`-32700`), and notification suppression.

## v2.30.0 — Fix `ksRoute` Cooldown Bypass on Fallback Retry & Homepage 1-Line Wrapper Snippets

- **Fixed `ksRoute` cooldown bypass**: when both direct V2 and V3 pool fallbacks return no result on EVM token checks, the fallback retry now passes `{ bypassCooldown: true }` with a 3.5 s timeout, eliminating false `500 routing service unavailable` responses under burst traffic.
- **Homepage (`public/index.html`)**: updated verified listing counts (8 paid endpoints on x402scan & 402index.io) and added 1-line `guardViemClient` / `guardX402Fetch` snippets.

## v2.29.0 — Vercel AI SDK & Coinbase AgentKit Native Adapters + `/try` x402 v2 Fix

- **`client.vercelAiTools()` & `createAgentKitActions()`** (`sdk/txguard.mjs`): zero-dependency tool/action adapters for Vercel AI SDK (`ai`) and Coinbase `@coinbase/agentkit` covering all 4 free + 6 paid x402 forensic tools.
- **Fixed `/try` `@x402/fetch` v2 snippets**: updated copy-paste snippets to pass `new ExactEvmScheme(account)` so developers can run live paid calls out of the box.
- **New runnable examples**: `examples/x402-merchant-firewall.mjs` and `examples/python-agent-guard.py`.

## v2.28.0 — EVM Token-Check Retry Hardening & 1-Line x402 Guide Upgrade

- **Resilient EVM token checks**: automatic 250 ms retry of `ksRoute` when both upstream aggregator and direct V2/V3 fallbacks hit a transient error, eliminating burst 500s on `/v1/token-check` and paid `/v1/token-verdict`.
- **`/x402` Guide upgrade**: added copy-paste 1-line `guardViemClient` and `guardX402Fetch` integration snippets for `viem` / Coinbase AgentKit / ElizaOS agents.

## v2.27.0 — Python SDK 1-line `guard_account`, `guard_x402_request`, & LLM Tool Adapters

- **`guard_account(account, ...)`** (`sdk/txguard.py`): 1-line pre-sign firewall wrapper for any `eth_account` `LocalAccount` (`web3.py` / `coinbase-agentkit`). Intercepts `sign_transaction` and `sign_typed_data`, auto-routes to paid `/v1/guard-report` & `/v1/typed-data-report` ($0.01 USDC on Base) when `paid_post` is supplied, and raises `TxGuardBlockedError` (with `.remediation`) before signing on `BLOCK`.
- **`guard_x402_request(paid_request_fn, probe_request_fn, ...)`**: 1-line Python x402 merchant firewall that audits third-party HTTP 402 challenges via TxGuard before signing EIP-3009 USDC transfers.
- **`client.openai_tools()` & `client.handle_tool_call(name, raw_args)`**: Full Python SDK parity with JS SDK for OpenAI / xAI / Anthropic function calling, backed by `test/test_python_sdk.py`.

## v2.26.0 — 1-line Viem & x402 Firewall Wrappers, LLM Tool Adapters, AI Catalog

- **`guardViemClient(walletClient, options)`** (`sdk/txguard.mjs`): 1-line pre-sign firewall wrapper for any `viem` `WalletClient` (Coinbase AgentKit, ElizaOS, GOAT, custom Base/EVM agents). Intercepts `sendTransaction`, `signTransaction`, and `signTypedData`, auto-routes to paid `/v1/guard-report` & `/v1/typed-data-report` ($0.01 USDC on Base) when `paidFetch` (`@x402/fetch`) is supplied, and throws `TxGuardBlockedError` (with signed `remediation` revoke calldata) before signing on `BLOCK`.
- **`guardX402Fetch(paidFetch, options)`**: 1-line x402 payment firewall wrapper around `@x402/fetch`. Probes third-party HTTP 402 challenges and audits `payTo`, official USDC asset, and EIP-3009 terms via TxGuard before your agent signs an x402 payment.
- **`client.openaiTools()` & `client.handleToolCall(name, args)`**: Zero-dependency OpenAI / xAI / Anthropic function-calling tool definitions (4 free + 6 paid x402 forensic tools) with direct dispatch.
- **`GET /.well-known/ai-catalog.json`**: Official `a2a-cli` AI Catalog discovery document indexing TxGuard's A2A Agent Card and MCP Server Card.

```js
import { guardViemClient, guardX402Fetch } from "https://txguard.aiutino-sfida.workers.dev/sdk/txguard.mjs";
const safeWallet = guardViemClient(walletClient, { paidFetch: fetchWithPayment, preset: "balanced" });
const safeFetch = guardX402Fetch(fetchWithPayment, { txguardPaidFetch: fetchWithPayment });
```

## v2.25.0 — A2A TCK conformance (trailing-slash JSON-RPC endpoint, ListTasks, task/media-type errors)

- A2A JSON-RPC now also accepts `POST /a2a/` (trailing slash). The official A2A TCK JSON-RPC client uses the agent card interface URL as an HTTP base URL and posts to `/`, which resolves to `/a2a/`; previously that returned an empty 404, which caused the JSON-RPC failures reported on inference-gateway/awesome-a2a#43.
- `ListTasks` (A2A 1.0): cursor pagination (`nextPageToken` empty on the last page), sorted by status timestamp descending, `artifacts` omitted unless `includeArtifacts` is true. Tasks are listed only for an explicit `contextId`.
- `message/send` / `SendMessage` referencing an unknown `taskId` returns `TaskNotFoundError` (-32001); parts with a `mediaType` outside `defaultInputModes` return `ContentTypeNotSupportedError` (-32005).
- TCK SUT scenarios for artifact parts (text, file, file URL, data) and direct Message responses.
- x402 Bazaar: all 8 paid endpoints pass the official `@x402/extensions/bazaar` validators and the Coinbase CDP `validate` API (`valid: true`, `simulation.outcome: accepted`) for POST.

## v2.24.0 — invalid payment 402 before input validation & A2A TCK JSON-RPC conformance

- All 8 paid HTTP endpoints return HTTP 402 with a `PAYMENT-REQUIRED` header when the payment header is missing, malformed, or invalid, before request-body validation. MCP paid tools likewise return an x402 rejection for an invalid `_meta["x402/payment"]` instead of an input-validation error.
- A2A JSON-RPC: unsupported push-notification methods return `-32003`, unsupported streaming returns `-32004`, unsupported `A2A-Version` returns `-32009`, A2A errors include `google.rpc.ErrorInfo` in `error.data`, `POST /` accepts A2A JSON-RPC (TCK client), and A2A-Version 1.0 responses use the v1 task wrapper and `TASK_STATE_*` enums. Messages to terminal tasks return `-32004`. The 0.3 A2A x402 payment continuation is unchanged.

## v2.23.0 — x402-MCP settlement & A2A x402 task continuation

**MCP (POST /mcp, official @x402/mcp transport)** for the 8 paid tools (tx_preflight, token_verdict, batch_token_verdict, address_report, typed_data_report, guard_report, batch_guard_report, x402_report):

1. Unpaid tools/call -> isError: true, structuredContent and content[0].text carry the x402 v2 PaymentRequired (x402Version: 2, accepts[]), plus _meta["x402/payment-required"].
2. Retry with params._meta["x402/payment"] = signed x402 PaymentPayload (object or base64 string), or arguments.x402_payment (object, JSON string or base64). TxGuard verifies and settles through the Coinbase Developer Platform (CDP) facilitator (primary), with PayAI as fallback, only after the report is produced.
3. Success -> report in structuredContent and _meta["x402/payment-response"] = { success, transaction, network, payer }. Invalid payment or failed settlement -> isError: true with a fresh PaymentRequired and the reason; nothing is charged.

**A2A (POST /a2a, A2A x402 Payments Extension v0.1)**:

- The Agent Card declares the canonical extension URI `https://github.com/google-a2a/a2a-x402/v0.1` ([spec v0.1](https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.1), plus mirror aliases). If the client sends X-A2A-Extensions with that URI, the response echoes it in X-A2A-Extensions.
- Unpaid paid skill -> Task status.state: "input-required", status.message.metadata["x402.payment.status"]: "payment-required" and ["x402.payment.required"].
- Official continuation: send a new message/send with message.taskId = that task id and message.metadata["x402.payment.payload"] = signed PaymentPayload (the original data part is optional). TxGuard recovers the original skill and input from the stored task, settles, and returns the same task id with status.state: "completed", x402.payment.status: "payment-completed" and x402.payment.receipts: [{ success, transaction, network, payer }].
- Failed verification/settlement -> same task, input-required, x402.payment.status: "payment-failed", x402.payment.error (e.g. INVALID_SIGNATURE, INSUFFICIENT_FUNDS, SETTLEMENT_FAILED), a failed receipt and fresh x402.payment.required. x402.payment.status: "payment-rejected" from the client cancels the task. Unknown taskId -> -32001; paying an already completed task -> -32602.

## v2.22.0 — x402 v2 manifest compatibility & self-hosting

- `/.well-known/x402` (and `/.well-known/x402.json`) now include top-level `x402Version: 2` and `accepts[]` with the standard x402 v2 payment requirements for all 8 paid endpoints, plus `url` and `accepts[]` on every `endpoints[]` entry, for x402 bazaar crawlers. All previous manifest fields are unchanged.
- HTTP 402 responses mirror the full x402 v2 `PaymentRequired` object (same content as the `PAYMENT-REQUIRED` header) in the JSON body as `paymentRequired`; the body stays `x402Version: 1` for v1 clients.
- New `test/x402-compat.test.mjs` strict x402 v2 client-compatibility suite; copy-paste `@x402/fetch` and Python `x402` snippets on the landing page and `/x402` guide; README self-hosting section.

## v2.21.0 — A2A tasks/get & tasks/cancel, /try Paid x402 Challenge Inspector

- **A2A task lifecycle (A2A v0.3 / v1.0):** `POST /a2a` now stores every returned Task snapshot by `task.id` (Cloudflare KV `TXGUARD_KV` with `expirationTtl: 3600`, bounded in-memory fallback) and implements `tasks/get` / `GetTask` and `tasks/cancel` / `CancelTask`. Lookup accepts `params.id` or A2A v1 `params.name` (`tasks/<id>`). Unknown ids return the A2A error `-32001 Task not found`; cancelling a terminal task (`completed` / `failed` / `canceled`) returns `-32002 Task is not cancelable`; cancelling an `input-required` task (e.g. unpaid x402 paid skill) transitions it to `canceled` and returns the updated task.
- **/try Paid x402 Challenge Inspector:** pick any of the 8 paid endpoints, click **Inspect Live 402 Challenge** (one unpaid request, no wallet, no USDC spent) to see the decoded x402 v2 `PAYMENT-REQUIRED` JSON (price, network `eip155:8453`, payTo, facilitator, Bazaar schema) and copy ready-to-run `@x402/fetch` and Python snippets for that endpoint.
- **/try fix:** repaired the playground script, which had been broken since v2.10.0 by a misplaced block in the paid-upgrade banner (the free playground and its upgrade snippet now render again).

## v2.19.0 — paid-only USD value-at-risk telemetry & AgentKit paid x402 tools

- Paid `POST /v1/preflight`, `POST /v1/guard-report` and `POST /v1/batch-guard-report` now include `usdTelemetry`: live DeFiLlama USD prices for the native asset and touched tokens, USD value of native/token outflows and approval exposure, `estimatedValueAtRiskUsd` and `highValueAlert` (>= $500). Fail-open (2 s timeout, 60 s in-memory cache): price outages never change the verdict or block the report.
- Free `/v1/verdict`, `/v1/guard` and `/v1/batch-guard` advertise `usd_value_at_risk_telemetry` in `upgrade.includes`; `/v1/pricing` lists it under `paidOnlyFeatures`.
- `examples/agentkit-policy-guard.mjs`: `guardedSendTransaction(..., { paidFetch })` auto-escalates WARN / high-value transactions to the paid `/v1/guard-report`; new `createAgentKitTxGuardTools({ paidFetch })` exports `txguard_guard_report` and `txguard_x402_report` tools for Coinbase AgentKit agents.
- `/verify` lists all 8 paid receipt kinds including `/v1/x402-report` and shows the signed USD value at risk.

## v2.18.0 — paid x402 merchant forensic report & DEX market telemetry

- New 8th paid endpoint `POST /v1/x402-report` ($0.01 USDC on Base), MCP tool `x402_report` (15th tool) and A2A skill `x402_report`.
- Paid `POST /v1/token-verdict` and `POST /v1/batch-token-verdict` now include paid-only `marketTelemetry` (DexScreener: top-liquidity pair, priceUsd, liquidityUsd, volume24hUsd, fdvUsd, pairAgeHours, txns24h) and `marketSignals` (very low liquidity < $5k, pair younger than 24h, zero sells vs active buys). Informational: they do not change the verdict. Free `/v1/token-check` is unchanged.

## Agent Skills (`skills.sh`) & Framework Adapters

Install TxGuard skills directly into Claude Code, Cursor, Codex, OpenClaw, or any `skills.sh`-compatible agent:

```bash
npx skills add idioma/txguard
```

Included skills (`skills.sh.json` & `skills/`):
- `txguard-preflight` — EVM/Solana transaction simulation before signing (supports `chain`, numeric `chainId`, CAIP-2 `eip155:*`, and EIP-7702 `authorizationList`)
- `txguard-token-safety` — live buy+sell-back honeypot & tax screening across 12 EVM chains + Solana
- `txguard-eip712-firewall` — Permit/Permit2, Seaport, SafeTx, EIP-7702 & x402 EIP-3009 authorization firewall

Drop-in TypeScript adapters in `adapters/`:
- `adapters/agentkit-txguard-provider.ts` (Coinbase AgentKit)
- `adapters/elizaos-plugin-txguard.ts` (ElizaOS)
- `adapters/vercel-ai-tools.ts` (Vercel AI SDK)

## Native LangChain, CrewAI and ElizaOS tools (v2.52.1)

Use the [framework integration guide](examples/FRAMEWORKS.md) for native LangChain/LangGraph `StructuredTool`s, CrewAI tools and an ElizaOS plugin. Free checks show available paid reports; paid reports require operator-configured prepaid credits or x402 payments and enforce call limits.

## Wallet audit reliability (v2.52.1)

Wallet audits use bounded batched RPC requests and a Multicall3 fallback, reserving capacity for payment settlement. If required on-chain data cannot be read, the audit fails without charging instead of returning an incomplete report.

## Policies

[Terms of Service](https://txguard.aiutino-sfida.workers.dev/terms) · [Privacy Policy](https://txguard.aiutino-sfida.workers.dev/privacy)
