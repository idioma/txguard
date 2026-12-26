# Base Safe-Swap Bot (TypeScript)

Production-ready autonomous Base DeFi agent starter combining **TxGuard** (pre-sign firewall + EIP-191 signed attestations + Credit Pass / x402 v2) and **SwapRail** (non-custodial KyberSwap routing with built-in TxGuard precheck).

## What This Bot Does
1. **Token Safety Screening:** Checks the target token via TxGuard `/v1/token-check` (free) and `/v1/pump-check` ($0.005 USDC via x402 v2 or Credit Pass `X-TxGuard-Key`).
2. **Router / Address Risk Screening:** Verifies the DEX router contract via TxGuard `/v1/address-check` before trusting any quote or approval.
3. **Safe Swap Quote & Calldata:** Fetches live Base routes via SwapRail `/v1/quote?precheck=true` (or paid `/v1/pro-quote`, `/v1/safe-build`, and TxGuard `/v1/safe-swap`).
4. **Cryptographic EIP-191 Verification:** Verifies every TxGuard attestation locally with `viem.verifyMessage` against `0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25`.
5. **Hard Refusal on `BLOCK`:** Refuses to sign whenever TxGuard returns `BLOCK` (proven live in `--dry-run` using an unlimited ERC-20 approval to an untrusted EOA).

## Quickstart (Dry Run — 0 USDC, No Private Key Needed)

```bash
npm install
npm run dry-run
```

## Live Execution (x402 v2 Auto-Pay or Credit Pass)

```bash
cp .env.example .env
# Option A: Set PRIVATE_KEY (0x...) with USDC on Base for @x402/fetch auto-pay
# Option B: Buy a TxGuard Credit Pass (1.00 USDC = 150 credits) at POST /v1/credit-pass
#           and set TXGUARD_API_KEY=txg_...
npm start
```
