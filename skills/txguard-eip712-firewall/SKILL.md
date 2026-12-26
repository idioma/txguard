---
name: txguard-eip712-firewall
description: Inspect EIP-712 typed-data signatures (Permit, Permit2, Seaport, SafeTx, EIP-7702) and x402 payment authorizations before signing.
---

# TxGuard EIP-712 & x402 Signature Firewall

Off-chain signatures can drain an entire wallet without broadcasting a transaction. Always screen typed data and x402 payment challenges before signing.

## When to use
- Before calling `eth_signTypedData_v4` (Permit, Permit2, Seaport, SafeTx, ERC-7683, Hyperliquid, Polymarket, ERC-7710, EIP-7702, Aave/Morpho/Comet).
- Before signing an x402 EIP-3009 `transferWithAuthorization` or Permit2 payment payload.

## Free keyless checks
1. **EIP-712 typed data**:
```bash
node skills/txguard-eip712-firewall/scripts/typed-data-check.mjs base ./typed-data.json
```

2. **x402 payment authorization**:
```bash
curl -sS -X POST https://txguard.aiutino-sfida.workers.dev/v1/x402-check \
  -H "Content-Type: application/json" \
  -d '{"chain":"base","asset":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","authorization":{...},"expected_quote":{...}}'
```

## Paid forensic reports (x402 USDC on Base)
- `POST https://txguard.aiutino-sfida.workers.dev/v1/typed-data-report` (**0.01 USDC**) — full spender, allowance, expiry, and domain forensics.
- `POST https://txguard.aiutino-sfida.workers.dev/v1/x402-report` (**0.01 USDC**) — live audit of an x402 merchant URL/challenge before paying it.
