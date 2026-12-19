# TxGuard — pre-sign transaction firewall for AI agents

[![TxGuard 1.5.0](https://txguard.aiutino-sfida.workers.dev/badge.svg)](https://txguard.aiutino-sfida.workers.dev/benchmark)

Agents now hold wallets and sign calldata they did not write: from dApps, aggregators, other agents, or a prompt. **TxGuard simulates the exact unsigned EVM transaction on the live chain state before it is signed** and answers **ALLOW / WARN / BLOCK** with reasons.

- **Real asset changes** for the signing wallet (native, ERC-20, NFTs) from an `eth_simulateV1` transfer trace — not calldata guessing.
- **Approvals granted**: unlimited allowances, `setApprovalForAll`, approvals to plain wallets (drainer pattern) → BLOCK.
- **Same-block sell-back test**: for every token the wallet would receive, TxGuard routes and simulates selling it back *right after your tx, in the same simulated block*. Revert = honeypot (BLOCK); loss vs quote = hidden sell tax (WARN/BLOCK). Measured, not looked up in a blacklist.
- **Reverting transactions** are caught before they burn gas.

Chains: Base, Ethereum, Arbitrum, Optimism, Polygon, BNB Chain (transaction + token checks) and Solana (token checks). No account, no API key.

**Solana token check** (`{"chain":"solana","token":"<mint>"}` on /v1/token-check or /v1/token-verdict): mint and freeze authority, Token-2022 extensions (permanent delegate, transfer hook, transfer fee and its authority, non-transferable, default-frozen accounts, pausable), plus a Jupiter buy (SOL -> token) and sell-back quote to measure round-trip loss and exit liquidity. Quote-based on Solana; nothing is signed.

## Endpoints

Hosted at https://txguard.aiutino-sfida.workers.dev

| | |
|---|---|
| `POST /v1/verdict` | **free** — verdict only |
| `POST /v1/preflight` | **0.01 USDC on Base via [x402](https://x402.org)** (v1 `X-PAYMENT` or v2 `PAYMENT-SIGNATURE`) — full signed report; charged only after the report is produced |
| `POST /v1/token-check` | **free**, token-only verdict, body `{"chain":"base","token":"0x…"}` |
| `POST /v1/token-verdict` | **0.01 USDC**, full signed token report: simulated buy + sell-back, honeypot, hidden taxes, round-trip loss |
| `POST /v1/x402-check` | **free**, signed check of an x402 payment authorization (EIP-3009 or Permit2) against the expected quote (recipient, amount, asset, network, window, nonce, signature) |
| `POST /mcp` | MCP (Streamable HTTP): `tx_verdict`, `token_check`, `x402_check` (free), `tx_preflight`, `token_verdict` (paid; pass `x402_payment` or the header) |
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

`src/index.js` is the whole server (a Cloudflare Worker). Deploy your own with `npx wrangler deploy` (set `PAY_TO` in `wrangler.toml`).

## Limits

Simulation of current state; state can change before inclusion. Off-chain signatures (permit / Permit2 typed data) are not covered — submit the transaction that would use them. Not financial advice.

License: MIT

## 0.5.0 Highlights
- **Deeper EVM token risk signals (Issue #2):** parallel on-chain checks for upgradeable proxies (known issuers like USDC/USDT/cbBTC emit `TOKEN_PROXY_KNOWN_ISSUER` as INFO; unknown proxies emit `TOKEN_UPGRADEABLE_PROXY` as WARN), `paused()` (`TOKEN_PAUSED`), `owner()` renounced check (`OWNER_RENOUNCED`), and instruction-aware bytecode scan for `SELFDESTRUCT` and admin selectors (blacklist, pause, mint, fee-setter).
- **RPC rate-limit failover:** automatic detection of HTTP 429 / JSON-RPC rate-limit errors with 60s per-URL cooldown and expanded Base RPC pool.

## 0.6.0 Highlights
- **EIP-712 Signature Firewall (`POST /v1/typed-data-check` + MCP `typed_data_check`, free & EIP-191 signed):** catches phishing/drainer off-chain signatures before signing — ERC-2612/DAI `Permit`, Permit2 `PermitSingle`/`PermitBatch`/`PermitTransferFrom`, Seaport `OrderComponents` zero-consideration drains, and EIP-3009 authorizations.
- **Token-check latency & reliability:** fast 429 cooldown + direct V2/V3 fallback on both buy and sell routes, `SIM_HEDGE_MS = 750`, and skipping `tokenMeta` on free verdicts.

## Quick Install
Copy-paste setup for Cursor, Claude Desktop, OpenClaw / remote MCP, and x402 clients: [llms-install.md](https://txguard.aiutino-sfida.workers.dev/llms-install.md)

## 0.7.0 Highlights
- **Batch Token Verdict (`POST /v1/batch-token-verdict` + MCP `batch_token_verdict`, 0.03 USDC x402):** check 1–5 EVM/Solana tokens in parallel in one EIP-191 signed report (40% cheaper than 5 single calls).
- **Live Playground (`/try`):** interactive 1-click browser playground with presets and client-side attestation hash verification.
- **Zero-dep JS SDK (`/sdk/txguard.mjs`, `sdk/txguard.mjs`)** and **local `stdio` MCP bridge (`stdio.mjs`, `Dockerfile`, `glama.json`)** for Glama & stdio-only clients.

## 0.8.0 Highlights
- **EOA Approval / Permit Phishing Guard:** live `eth_getCode` verification of spenders/operators on `/v1/verdict`, `/v1/preflight`, and `/v1/typed-data-check` — unlimited ERC-20 approve, NFT `setApprovalForAll`, and unlimited EIP-712 `Permit`/`Permit2` to non-contract EOAs return `BLOCK` (`APPROVAL_TO_EOA` / `PERMIT_TO_EOA`); bounded EOA approvals return `WARN` (`APPROVAL_TO_EOA_BOUNDED` / `PERMIT_TO_EOA_BOUNDED`).
- **Python SDK & TypeScript types:** zero-dep `sdk/txguard.py` (`/sdk/txguard.py`), `sdk/txguard.d.ts` (`/sdk/txguard.d.ts`), and ready-to-run `examples/` (`viem-guard.mjs`, `langchain-tool.py`, `x402-paid-client.mjs`).

## 0.9.0 Highlights
- **Solana Transaction Preflight (`POST /v1/verdict`, `POST /v1/preflight`, MCP `tx_verdict`/`tx_preflight`):** pass `{ chain: "solana", transaction: "<base64>" }` (or `serializedTransaction`) to run live `simulateTransaction` and detect simulation errors (`SOLANA_SIMULATION_FAILED`), System Program `Assign` drainers (`SOLANA_SYSTEM_ASSIGN`), `SetAuthority` (`SOLANA_SET_AUTHORITY`), `CloseAccount` (`SOLANA_CLOSE_ACCOUNT`), and SPL `Approve` delegates (`SOLANA_TOKEN_DELEGATE`).

## 1.5.0 Flagship Release
- **Free Signed Address & Contract Inspector (`POST /v1/address-check` + MCP `address_check`):** inspect any EVM (6 chains) or Solana address for EOA vs contract, bytecode size, proxy implementation, `SELFDESTRUCT` opcode, known protocol/stablecoin recognition, or Solana account owner/executable status.
- **Paid EIP-712 Forensic Report (`POST /v1/typed-data-report` + MCP `typed_data_report`, 0.01 USDC x402):** full forensic enrichment (spender bytecode/proxy + verifyingContract proxy & token metadata) on top of the EIP-712 Signature Firewall.
- **9 MCP tools**, **4 x402 paid endpoints**, **6 EVM chains + Solana**, **62 deterministic unit tests**, **14/14 public benchmark (146 ms median)**, zero-dep JS/TS & Python SDKs.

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
