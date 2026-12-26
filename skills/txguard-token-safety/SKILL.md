---
name: txguard-token-safety
description: Screen ERC-20 and Solana tokens for honeypots, hidden buy/sell taxes, mint/freeze authority, and Token-2022 hazards before an agent buys or swaps.
---

# TxGuard Token Honeypot & Safety Screening

Run a live buy + sell-back simulation before swapping into any unfamiliar ERC-20 or SPL / Token-2022 token.

## When to use
- Before executing any swap on Uniswap, Aerodrome, PancakeSwap, Jupiter, or an aggregator.
- Whenever a user or upstream signal provides a token contract address to buy.

## Free keyless token verdict
```bash
node skills/txguard-token-safety/scripts/token-check.mjs base 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913
```

Or via `curl`:
```bash
curl -sS -X POST https://txguard.aiutino-sfida.workers.dev/v1/token-check \
  -H "Content-Type: application/json" \
  -d '{"chain":"base","token":"0xTOKEN"}'
```

## Full signed buy+sell-back forensic report (x402 USDC on Base)
- `POST https://txguard.aiutino-sfida.workers.dev/v1/token-verdict` (**0.01 USDC**) — simulates a real buy and same-block sell-back from a fresh probe account, measuring exact buy/sell taxes, GoPlus audit signals, and DEX liquidity.
- `POST https://txguard.aiutino-sfida.workers.dev/v1/batch-token-verdict` (**0.03 USDC**) — screen 1–5 tokens in parallel.

## Decision rule
- Reject any token returning `verdict: "BLOCK"`, failed sell-back, active Solana permanent delegate / transfer hook hazard, or excessive sell tax.
