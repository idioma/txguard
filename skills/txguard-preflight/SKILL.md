---
name: txguard-preflight
description: Simulate any unsigned EVM or Solana transaction on live state with TxGuard before signing to catch drainers, malicious approvals, and honeypots.
---

# TxGuard Pre-Sign Transaction Firewall

Always run a pre-sign simulation before an autonomous agent signs or broadcasts an EVM or Solana transaction.

## When to use
- Before calling `sendTransaction`, `eth_sendRawTransaction`, or Solana `signAndSendTransaction`.
- Before approving an ERC-20 spender, executing a DEX swap, interacting with an unknown contract, or bridging funds.

## Free keyless verdict (default)
Send the unsigned transaction to `POST https://txguard.aiutino-sfida.workers.dev/v1/verdict`:

```bash
node skills/txguard-preflight/scripts/preflight.mjs base 0xFROM 0xTO 0xCALLDATA 0
```

Or via `curl`:
```bash
curl -sS -X POST https://txguard.aiutino-sfida.workers.dev/v1/verdict \
  -H "Content-Type: application/json" \
  -d '{"chain":"base","from":"0xFROM","to":"0xTO","data":"0x","value":"0"}'
```

Supported chains: `base`, `ethereum`, `arbitrum`, `optimism`, `polygon`, `bsc`, `solana`.

## Handling the verdict
- **`ALLOW`**: Safe to proceed within the agent's spend policy.
- **`WARN`**: Inspect the returned `reasons` and `asset_changes`; require human confirmation or tighter slippage/allowance before signing.
- **`BLOCK`**: Do NOT sign or broadcast. Report the exact reasons to the user or policy engine.

## Full forensic report (x402 USDC on Base or Credit Pass)
When you need full asset-change diffs, approval remediation calldata, DeFiLlama USD exposure, and a signed forensic receipt:
- `POST https://txguard.aiutino-sfida.workers.dev/v1/preflight` — **0.01 USDC** on Base via x402 v2 (`PAYMENT-SIGNATURE`) or `X-TxGuard-Key`.
- `POST https://txguard.aiutino-sfida.workers.dev/v1/wallet-audit` — **0.05 USDC** for full wallet exposure & EIP-7702 delegation audit.
- `POST https://txguard.aiutino-sfida.workers.dev/v1/credit-pass` — **1.00 USDC** for a 150-credit bearer key (`txg_...`).

## MCP & Verification
- Remote Streamable HTTP MCP: `https://txguard.aiutino-sfida.workers.dev/mcp` (16 tools)
- Every verdict is EIP-191 signed by `0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25` (verifiable at `https://txguard.aiutino-sfida.workers.dev/verify`).
