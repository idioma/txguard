---
name: txguard
description: Pre-sign firewall for AI agent wallets. Simulates unsigned EVM (10 chains) and Solana transactions, EIP-712 signatures, tokens and addresses on live chain state and returns a signed ALLOW / WARN / BLOCK verdict before anything is signed. Free verdicts; optional paid x402 forensic reports (0.01 / 0.03 USDC on Base).
homepage: https://txguard.aiutino-sfida.workers.dev
tags: [security, x402, mcp, a2a, evm, solana, transaction-simulation, honeypot, wallet-guard]
---

# TxGuard — pre-sign firewall for AI agents

Use TxGuard **before** signing or broadcasting any transaction, token approval, swap, or EIP-712 signature. It simulates the exact payload on live chain state and answers `ALLOW`, `WARN` or `BLOCK` with `riskScore` (0-100), `reasonCodes`, and an EIP-191 signature from TxGuard signer `0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25` (verify at https://txguard.aiutino-sfida.workers.dev/verify).

Supported chains: Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, Avalanche, Gnosis, Linea, Unichain, Solana.

## 1-step remote MCP setup

Remote Streamable HTTP MCP server (no API key, no install):

```
https://txguard.aiutino-sfida.workers.dev/mcp
```

- **Claude Code:** `claude mcp add --transport http txguard https://txguard.aiutino-sfida.workers.dev/mcp`
- **Cursor** (`.cursor/mcp.json`) / generic MCP clients:
  ```json
  { "mcpServers": { "txguard": { "url": "https://txguard.aiutino-sfida.workers.dev/mcp" } } }
  ```
- **Codex CLI** (`~/.codex/config.toml`):
  ```toml
  [mcp_servers.txguard]
  url = "https://txguard.aiutino-sfida.workers.dev/mcp"
  ```
- **OpenClaw:** add the same remote URL as an MCP server (`url: https://txguard.aiutino-sfida.workers.dev/mcp`, transport `streamable-http`), or install this file as a skill.
- **Claude Desktop / stdio-only clients:** `npx -y mcp-remote https://txguard.aiutino-sfida.workers.dev/mcp`

- `POST /v1/starter-pass` ($0.10 USDC): Mint or top up a 12-credit Starter Pass (`txg_...`, $0.0083/ea, 90-day TTL, `X-TxGuard-Key`, works with legacy `x402-fetch` v1 default `maxValue`).
22 MCP tools: 7 free verdict tools, 13 paid x402 v2 endpoints ($0.005-$0.05 USDC + Prepaid Credit Pass `POST /v1/credit-pass` at $1.00 USDC = 150 credits via `X-TxGuard-Key` for zero per-call signing latency), and `credit_balance` across 12 EVM chains + Solana (v2.52.1).

## Free verdicts (no payment, no key)

| Check | HTTP | MCP tool |
| --- | --- | --- |
| Transaction simulation | `POST /v1/verdict` | `tx_verdict` |
| Token honeypot / tax | `POST /v1/token-check` | `token_check` |
| Wallet policy guard | `POST /v1/guard` | `wallet_guard` |
| Bundle policy guard | `POST /v1/batch-guard` | `batch_wallet_guard` |
| EIP-712 signature | `POST /v1/typed-data-check` | `typed_data_check` |
| Address / contract | `POST /v1/address-check` | `address_check` |
| x402 payment authorization | `POST /v1/x402-check` | `x402_check` |

Example:

```bash
curl -s -X POST https://txguard.aiutino-sfida.workers.dev/v1/verdict \
  -H 'content-type: application/json' \
  -d '{"chain":"base","from":"0xYOUR_WALLET","to":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","data":"0x095ea7b3...","value":"0"}'
```

Rule: **never sign on `BLOCK`**; review `WARN` before signing. Every free response carries an `upgrade` object (`upgrade.endpoint`, `upgrade.mcpTool`, `upgrade.priceUsdc`) pointing at the matching paid report.

## Paid x402 forensic reports (USDC on Base)

Full signed reports with asset changes, approvals, sell-back honeypot tests, decoded calls and forensic detail. Payment uses the x402 protocol (v1 `X-PAYMENT` or v2 `PAYMENT-SIGNATURE`), USDC on Base (`eip155:8453`). Without payment the endpoint answers `HTTP 402` with a `PAYMENT-REQUIRED` header. You are charged only after the result is computed; if the check fails you are not charged.

| Report | Endpoint | Price |
| --- | --- | --- |
| Transaction preflight report | `POST /v1/preflight` | 0.01 USDC |
| Token verdict report | `POST /v1/token-verdict` | 0.01 USDC |
| Address forensic report | `POST /v1/address-report` | 0.01 USDC |
| EIP-712 forensic report | `POST /v1/typed-data-report` | 0.01 USDC |
| Wallet guard report | `POST /v1/guard-report` | 0.01 USDC |
| Batch token report (1-5 tokens) | `POST /v1/batch-token-verdict` | 0.03 USDC |
| Batch guard report | `POST /v1/batch-guard-report` | 0.03 USDC |
| x402 merchant forensic report | `POST /v1/x402-report` | 0.01 USDC (1 cr) |
| Fast memecoin honeypot & DEX liquidity screen | `POST /v1/pump-check` | 0.005 USDC (1 cr) |
| Fast sanctions, phishing & drainer counterparty screen | `POST /v1/address-screen` | 0.005 USDC (1 cr) |
| Atomic safe swap builder + SwapRail calldata + preflight | `POST /v1/safe-swap` | 0.015 USDC (2 cr + 0.15% fee) |
| Multi-chain EVM wallet hygiene & exposure audit | `POST /v1/wallet-audit` | 0.05 USDC (5 cr) |
| Prepaid Credit Pass (150 credits, 90-day TTL) | `POST /v1/credit-pass` | 1.00 USDC |
| Check Credit Pass balance | `GET /v1/credit-balance` | Free |

Any x402 client (`@x402/fetch`, `x402-fetch`) can pay automatically:

```js
import { wrapFetchWithPayment, x402Client } from "@x402/fetch";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";

const client = new x402Client().register("eip155:8453", new ExactEvmScheme(privateKeyToAccount(process.env.EVM_PRIVATE_KEY)));
const fetchWithPayment = wrapFetchWithPayment(fetch, client);
const report = await fetchWithPayment("https://txguard.aiutino-sfida.workers.dev/v1/token-verdict", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ chain: "base", token: "0x..." }),
}).then((r) => r.json());
```

Discovery: https://txguard.aiutino-sfida.workers.dev/.well-known/x402 · MCP Server Card: https://txguard.aiutino-sfida.workers.dev/.well-known/mcp/server-card.json · guide: https://txguard.aiutino-sfida.workers.dev/x402 · pricing: https://txguard.aiutino-sfida.workers.dev/v1/pricing

## A2A endpoint

Google A2A (JSON-RPC 2.0, `message/send` / `SendMessage`) with the A2A x402 extension v0.1:

- Endpoint: `POST https://txguard.aiutino-sfida.workers.dev/a2a`
- Agent Card: https://txguard.aiutino-sfida.workers.dev/.well-known/agent-card.json
- Send a data part such as `{ "skill": "tx_verdict", "chain": "base", "from": "0x...", "to": "0x...", "data": "0x", "value": "0" }`. Paid skills answer `input-required` with `x402.payment.required` until a payment is supplied in `message.metadata["x402.payment.payload"]`.

## Links

- Docs: https://txguard.aiutino-sfida.workers.dev/docs
- llms.txt: https://txguard.aiutino-sfida.workers.dev/llms.txt
- Install guide: https://txguard.aiutino-sfida.workers.dev/llms-install.md
- Source (MIT): https://github.com/idioma/txguard
- Public benchmark: https://txguard.aiutino-sfida.workers.dev/benchmark

## v2.19.0 paid-only USD value-at-risk telemetry

Paid `POST /v1/preflight`, `POST /v1/guard-report` and `POST /v1/batch-guard-report` include `usdTelemetry` (live DeFiLlama USD prices, `estimatedValueAtRiskUsd`, `highValueAlert` when >= $500). Free verdicts list `usd_value_at_risk_telemetry` in `upgrade.includes`.

## v2.20.0 A2A tasks/get & tasks/cancel

After `message/send` / `SendMessage`, call `tasks/get` or `GetTask` with `{"id": "<task.id>"}` (or `{"name": "tasks/<task.id>"}`) to retrieve the stored Task (kept 1 hour). `tasks/cancel` / `CancelTask` cancels an `input-required` task (returns it with `status.state: "canceled"`); terminal tasks return `-32002 Task is not cancelable`; unknown ids return `-32001 Task not found`.

## v2.21.0 paid contract security audit & actionable remediation

- Paid `POST /v1/token-verdict` and `POST /v1/batch-token-verdict` add `contractSecurity` (GoPlus contract security audit: `isOpenSource`, `isProxy`, `isMintable`, `hiddenOwner`, `canTakeBackOwnership`, `ownerChangeBalance`, `buyTaxPct`, `sellTaxPct`, `holderCount`, flags such as `GOPLUS_HIDDEN_OWNER`, `GOPLUS_OWNER_BALANCE_OVERRIDE`, `GOPLUS_HIGH_SELL_TAX`, `GOPLUS_MINTABLE_PROXY`). Signed inside the EIP-191 receipt. The free `POST /v1/token-check` lists `contract_security_audit` in `upgrade.includes`.
- Paid `POST /v1/guard-report` and `POST /v1/batch-guard-report` add `remediation`: `REVOKE_OR_CAP_APPROVAL` with ready-to-sign `revokeCalldata` (`approve(spender, 0)`), `REVOKE_OPERATOR` (`setApprovalForAll(operator, false)`), `SET_SLIPPAGE_PROTECTION`, `ABORT_TRANSACTION` with verification steps, or `{ "action": "PROCEED", "summary": "No remediation required." }` on ALLOW. Signed inside the EIP-191 receipt. Free `/v1/guard` and `/v1/batch-guard` list `actionable_remediation_calldata` in `upgrade.includes`.
- MCP Server Card (SEP-1649): https://txguard.aiutino-sfida.workers.dev/.well-known/mcp/server-card.json

## v2.31.0 — Complete llms-install.md & stdio.mjs Tests
- Updated `/llms-install.md` with all 15 MCP tools and 1-line SDK wrappers.

## v2.30.0 — Fix ksRoute Cooldown Bypass
- Hardened `/v1/token-check` and `/v1/token-verdict` fallback retry to bypass stale aggregator cooldown when direct V2/V3 fallbacks don't resolve.

## v2.29.0 — Vercel AI SDK & Coinbase AgentKit Native Adapters
- Use `client.vercelAiTools()` or `createAgentKitActions()` from `https://txguard.aiutino-sfida.workers.dev/sdk/txguard.mjs` for zero-dep Vercel AI SDK and AgentKit integration.

## v2.28.0 — EVM Token-Check Retry Hardening & /x402 Guide
- Hardened `/v1/token-check` and `/v1/token-verdict` with automatic 250 ms retry on transient aggregator failures.

## v2.27.0 — Python SDK 1-line guard_account, guard_x402_request, & LLM Tool Adapters
- In Python (`https://txguard.aiutino-sfida.workers.dev/sdk/txguard.py`), wrap `eth_account` with `guard_account(account, paid_post=...)`, wrap x402 HTTP clients with `guard_x402_request(...)`, or use `client.openai_tools()` + `client.handle_tool_call()`.

## v2.26.0 — 1-line Viem & x402 Firewall Wrappers, LLM Tool Adapters, AI Catalog
- Wrap any viem `WalletClient` with `guardViemClient(walletClient, { paidFetch })` from `https://txguard.aiutino-sfida.workers.dev/sdk/txguard.mjs` to enforce pre-sign TxGuard checks automatically.
- Wrap `@x402/fetch` with `guardX402Fetch(fetchWithPayment)` to audit third-party x402 merchants before signing USDC transfers.
- Use `client.openaiTools()` + `client.handleToolCall(name, args)` for LLM tool-use frameworks, or discover via `GET /.well-known/ai-catalog.json`.

## v2.25.0 — A2A TCK conformance (trailing-slash JSON-RPC endpoint, ListTasks, task/media-type errors)

- A2A JSON-RPC now also accepts `POST /a2a/` (trailing slash). The official A2A TCK JSON-RPC client uses the agent card interface URL as an HTTP base URL and posts to `/`, which resolves to `/a2a/`; previously that returned an empty 404, which caused the JSON-RPC failures reported on inference-gateway/awesome-a2a#43.
- `ListTasks` (A2A 1.0): cursor pagination (`nextPageToken` empty on the last page), sorted by status timestamp descending, `artifacts` omitted unless `includeArtifacts` is true. Tasks are listed only for an explicit `contextId`.
- `message/send` / `SendMessage` referencing an unknown `taskId` returns `TaskNotFoundError` (-32001); parts with a `mediaType` outside `defaultInputModes` return `ContentTypeNotSupportedError` (-32005).
- TCK SUT scenarios for artifact parts (text, file, file URL, data) and direct Message responses.
- x402 Bazaar: all 8 paid endpoints pass the official `@x402/extensions/bazaar` validators and the Coinbase CDP `validate` API (`valid: true`, `simulation.outcome: accepted`) for POST.

## v2.24.0 invalid payment 402 before input validation & A2A TCK JSON-RPC conformance

- All 8 paid HTTP endpoints return HTTP 402 with a `PAYMENT-REQUIRED` header when the payment header is missing, malformed, or invalid, before request-body validation. MCP paid tools likewise return an x402 rejection for an invalid `_meta["x402/payment"]` instead of an input-validation error.
- A2A JSON-RPC: unsupported push-notification methods return `-32003`, unsupported streaming returns `-32004`, unsupported `A2A-Version` returns `-32009`, A2A errors include `google.rpc.ErrorInfo` in `error.data`, `POST /` accepts A2A JSON-RPC, and A2A-Version 1.0 responses use the v1 task wrapper and `TASK_STATE_*` enums. Messages to terminal tasks return `-32004`. The 0.3 A2A x402 payment continuation is unchanged.

## v2.23.0 x402-MCP settlement & A2A x402 task continuation

**MCP (POST /mcp, official @x402/mcp transport)** for the 8 paid tools (tx_preflight, token_verdict, batch_token_verdict, address_report, typed_data_report, guard_report, batch_guard_report, x402_report):

1. Unpaid tools/call -> isError: true, structuredContent and content[0].text carry the x402 v2 PaymentRequired (x402Version: 2, accepts[]), plus _meta["x402/payment-required"].
2. Retry with params._meta["x402/payment"] = signed x402 PaymentPayload (object or base64 string), or arguments.x402_payment (object, JSON string or base64). TxGuard verifies and settles through the Coinbase Developer Platform (CDP) facilitator (primary), with PayAI as fallback, only after the report is produced.
3. Success -> report in structuredContent and _meta["x402/payment-response"] = { success, transaction, network, payer }. Invalid payment or failed settlement -> isError: true with a fresh PaymentRequired and the reason; nothing is charged.

**A2A (POST /a2a, A2A x402 Payments Extension v0.1)**:

- The Agent Card declares the canonical extension URI https://github.com/google-a2a/a2a-x402/v0.1 (human-readable spec: https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.1, plus mirror aliases). If the client sends X-A2A-Extensions with that URI, the response echoes it in X-A2A-Extensions.
- Unpaid paid skill -> Task status.state: "input-required", status.message.metadata["x402.payment.status"]: "payment-required" and ["x402.payment.required"].
- Official continuation: send a new message/send with message.taskId = that task id and message.metadata["x402.payment.payload"] = signed PaymentPayload (the original data part is optional). TxGuard recovers the original skill and input from the stored task, settles, and returns the same task id with status.state: "completed", x402.payment.status: "payment-completed" and x402.payment.receipts: [{ success, transaction, network, payer }].
- Failed verification/settlement -> same task, input-required, x402.payment.status: "payment-failed", x402.payment.error (e.g. INVALID_SIGNATURE, INSUFFICIENT_FUNDS, SETTLEMENT_FAILED), a failed receipt and fresh x402.payment.required. x402.payment.status: "payment-rejected" from the client cancels the task. Unknown taskId -> -32001; paying an already completed task -> -32602.
