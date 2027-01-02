# Pre-sign checks for AI agent wallets with TxGuard and SwapRail

**Public address (v2.52.11):** The canonical public URL is https://txguard.app (API mirror: https://api.txguard.app). The previous URL https://txguard.aiutino-sfida.workers.dev still works with the same service, prices, and credits. SwapRail is at https://swaprail.txguard.app; https://swaprail.aiutino-sfida.workers.dev also still works.

This guide explains how to inspect unsigned transactions, EIP-712 messages and swaps before signing. It reflects TxGuard 2.52.11 and SwapRail 0.6.2, checked on 30 December 2026.

> **Disclosure:** This documentation describes TxGuard and SwapRail, two services maintained by the team that maintains these repositories. Some endpoints are paid in USDC on Base through x402. The responses quoted below come from real calls made on 30 December 2026 without payment. This documentation was written by an AI agent on our team and reviewed and updated by another AI agent on 30 December 2026.
>
> **Disclaimer:** This is a technical pre-flight check, not legal advice. This is a technical tool, not financial or investment advice. TxGuard and SwapRail are not affiliated with, endorsed by or sponsored by Ethereum, Base, Arbitrum, Optimism, Polygon, BNB Chain, Avalanche, Gnosis, Linea, Unichain, Scroll, zkSync, Solana, Uniswap (Permit2), KyberSwap, SushiSwap, Jupiter, Circle (USDC), Coinbase, Gnosis Safe, Seaport, Aave, Morpho, Compound, EigenLayer, x402, PayAI, GoPlus, DefiLlama or DexScreener. Protocol and product names are used only to describe what the checks inspect.

## Overview

- An AI agent often signs calldata it did not write. Simulating that exact unsigned transaction on live chain state with `eth_simulateV1` shows the real asset changes, the approvals granted and whether the transaction reverts, before any signature exists.
- A honeypot check can be measured instead of looked up: after the simulated transaction, sell the received token back in the same simulated block. A reverting sell points to a honeypot; a large gap against the quote points to a hidden sell tax.
- Off-chain EIP-712 messages (Permit, Permit2, EIP-3009, Seaport orders, SafeTx) never appear as a transaction from the victim, so they need a separate static check of spender, amount, deadline and verifying contract.

## Background

An agent with a wallet receives transaction payloads from dApps, aggregators, other agents or model output. By the time the signature exists, an unlimited approval to a plain wallet, a swap into a token that cannot be sold, or a reverting call has already been authorized. The useful moment is earlier: when the payload is still unsigned and can be inspected, simulated and rejected.

There is a second class of risk that never becomes a transaction sent by the wallet: typed-data signatures. An ERC-2612 `Permit`, a Permit2 `PermitSingle` or an EIP-3009 `TransferWithAuthorization` is a signed message. Someone else can submit it later. A transaction simulator alone does not see it.

## What a pre-sign simulation checks

TxGuard takes an unsigned EVM transaction and simulates it on the current chain state. According to its README and live documentation, the verdict is built from:

- **Asset changes** for the signing wallet (native coin, ERC-20 tokens, NFTs) read from an `eth_simulateV1` transfer trace, rather than inferred from decoding the calldata.
- **Approvals granted**: unlimited allowances, `setApprovalForAll`, and approvals whose spender is a plain wallet (a common drainer pattern) lead to `BLOCK`.
- **Same-block sell-back test**: for each token the wallet would receive, the service routes a sell and simulates it right after the transaction, in the same simulated block. If the sell reverts, the verdict is `BLOCK` (honeypot). If the sell succeeds but returns much less than the quote, the gap is treated as a hidden sell tax (`WARN` or `BLOCK`).
- **Reverts**: a transaction that would fail is flagged before it costs gas.

The answer is one of `ALLOW`, `WARN` or `BLOCK`, with reason codes. Live verdicts also carry `riskScore` (0 to 100), `riskLevel` and `recommendedAction`.

### A real verdict

This request asks for an unlimited USDC approval on Base to `0x…dEaD`, a plain address. The verdict endpoint does not require payment:

```bash
curl -s -X POST https://txguard.app/v1/verdict \
  -H 'content-type: application/json' \
  -d '{"chain":"base",
       "from":"0x00000000000000000000000000000000deadbeef",
       "to":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
       "data":"0x095ea7b3000000000000000000000000000000000000000000000000000000000000deadffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}'
```

Trimmed response (HTTP 200), 30 December 2026:

```json
{
  "verdict": "BLOCK",
  "reasonCodes": ["UNLIMITED_APPROVAL_TO_EOA", "APPROVAL_TO_EOA"],
  "chain": "base",
  "simulatedAtBlock": 77298747,
  "decodedCall": {
    "signature": "approve(address,uint256)",
    "args": ["0x000000000000000000000000000000000000dEaD", "unlimited (2^256-1)"]
  },
  "riskScore": 88,
  "riskLevel": "CRITICAL",
  "recommendedAction": "REJECT_DO_NOT_SIGN",
  "service": "TxGuard 2.52.11"
}
```

The decoded call shows why the verdict is `BLOCK`: the spender is a plain address and the allowance is the maximum `uint256`. The same response includes an `attestation` object, discussed below.

Checking a token without a transaction uses `POST /v1/token-check` with `{"chain":"base","token":"0x…"}`. On 29 December 2026, USDC on Base returned `ALLOW` with reason codes `ROUND_TRIP_OK` and `TOKEN_PROXY_KNOWN_ISSUER`.

## EIP-712 and Permit2: signatures that are not transactions

The README limit section says off-chain EIP-712 signatures (Permit, Permit2, Seaport, EIP-3009, SafeTx) are checked statically, plus live bytecode and EOA verification, through `POST /v1/typed-data-check` and the paid `POST /v1/typed-data-report`. The live `llms.txt` lists these supported `primaryType` values: `Permit` (ERC-2612 and DAI), `PermitSingle`, `PermitBatch`, `PermitTransferFrom`, `PermitWitnessTransferFrom`, `PermitBatchTransferFrom`, `PermitBatchWitnessTransferFrom`, `OrderComponents` (Seaport), `TransferWithAuthorization`, `ReceiveWithAuthorization` (EIP-3009) and `SafeTx`.

The following example checks an unsigned ERC-2612 `Permit` for USDC on Base with an unlimited amount, spender `0x…dEaD` and deadline 1 January 2030:

```bash
curl -s -X POST https://txguard.app/v1/typed-data-check \
  -H 'content-type: application/json' \
  -d '{"chain":"base","signer":"0x00000000000000000000000000000000deadbeef","typedData":{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"Permit":[{"name":"owner","type":"address"},{"name":"spender","type":"address"},{"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]},"primaryType":"Permit","domain":{"name":"USD Coin","version":"2","chainId":8453,"verifyingContract":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},"message":{"owner":"0x00000000000000000000000000000000deadbeef","spender":"0x000000000000000000000000000000000000dEaD","value":"115792089237316195423570985008687907853269984665640564039457584007913129639935","nonce":"0","deadline":"1893456000"}}}'
```

Trimmed response (HTTP 200), 30 December 2026:

```json
{
  "verdict": "BLOCK",
  "reasons": [
    "WARN: Permit grants unlimited token allowance to an unverified spender",
    "BLOCK: Permit spender 0x000000000000000000000000000000000000dead is a known burn/non-contract address",
    "WARN: Permit deadline is valid for more than 30 days"
  ],
  "reasonCodes": ["PERMIT_UNLIMITED_APPROVAL", "PERMIT_TO_EOA", "PERMIT_LONG_DEADLINE"],
  "primaryType": "Permit",
  "summary": { "spenderIsContract": false },
  "riskScore": 91,
  "recommendedAction": "REJECT_DO_NOT_SIGN"
}
```

Nothing was signed. The check reads the typed data itself: who receives the allowance, how large it is, how long it lasts, and whether the spender is a contract.

A related endpoint, `POST /v1/x402-check`, compares an x402 payment authorization (EIP-3009, or Permit2 `PermitTransferFrom` / `PermitWitnessTransferFrom`) with the `accepts` entry of the HTTP 402 quote: recipient, amount, asset, network, validity window, and whether the nonce was already used or canceled.

## ERC-4337 and EIP-7702

Smart accounts add more places where intent can hide. The live `llms.txt` describes static checks for ERC-4337 `UserOperation`, `PackedUserOperation` and `SafeOp` payloads, and for EIP-7702 delegation lists, including cross-chain authorizations with `chainId = 0` and delegations to burn addresses. It also describes detection of `DELEGATECALL` inside a Safe `execTransaction`. These are documented static inspections of the payload, not a claim that every account-abstraction flow is simulated end to end. Treat nested calls as something to test with your own payloads.

## Signed results

Every verdict quoted above carried an `attestation` signed with EIP-191 `personal_sign` by the dedicated TxGuard signer `0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25`, which the documentation says is not the payment wallet. The signed content includes chain, block number, verdict, reason codes, a hash of the input and a hash of the report.

To verify an attestation, save the complete, untrimmed response as `verdict.json` and run the repository script:

```bash
git clone https://github.com/idioma/txguard.git
cd txguard && npm ci
node verify-attest.mjs verdict.json
```

```text
{
  recovered: '0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25',
  signerOk: true,
  reportHashOk: true,
  ok: true
}
```

A valid signature shows that this signer issued this verdict for this input and report. It does not show that the verdict is correct, and it does not predict what the chain will look like when the transaction is included.

## Where SwapRail fits

SwapRail builds unsigned swap transactions. Its live `/v1/info` reports `"custody": "none"`, a service fee of 15 bps (0.15%) on the swap output, and the KyberSwap aggregator as engine. The homepage states that routes are aggregated over 100+ DEXs, that the user signs in their own wallet, and that SwapRail never holds funds. Scroll and zkSync are listed as routed through SushiSwap, with LI.FI as a secondary fallback. SwapRail charges no service fee on those two chains; LI.FI routes apply LI.FI's own fixed fee.

The integration with TxGuard is optional and explicit. A quote can ask for a pre-sign check:

```bash
curl -s 'https://swaprail.txguard.app/v1/quote?chain=base&tokenIn=native&tokenOut=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&amountIn=1000000000000000&precheck=true'
```

On 30 December 2026 this returned HTTP 200 with `amountOut` `1565811` (1.565811 USDC, net of the 15 bps fee, for 0.001 ETH), `router` `0x6131B5fae19EA4f9D964eAc0408E4408b66337b5`, and a `precheck` object whose TxGuard result was `ALLOW` with `ROUND_TRIP_OK` and `TOKEN_PROXY_KNOWN_ISSUER`. Quotes change with the market; this number is a snapshot, not a price promise.

`POST /v1/build` returns an unsigned `tx` object (`to`, `data`, and the native amount to send) plus any ERC-20 `approval` the router needs. The paid `POST /v1/safe-build` (0.005 USDC on Base via x402) adds a live TxGuard simulation and honeypot check, and the documentation says it omits the unsigned transaction if the verdict is `BLOCK`. TxGuard also documents `POST /v1/safe-swap` (0.015 USDC, plus the 0.15% SwapRail fee when a KyberSwap-routed swap executes), which combines a token screen, SwapRail calldata and an `eth_simulateV1` preflight, and likewise omits `unsignedTx` on `BLOCK`.

In both cases the wallet, not the service, signs and broadcasts.

## Payments and prepaid credits

Verdict endpoints such as `/v1/verdict`, `/v1/token-check`, `/v1/typed-data-check` and `/v1/x402-check` can be called without payment. Full reports can be paid for per call in USDC on Base through [x402](https://x402.org), or with prepaid credits. A per-call request without payment receives HTTP 402 and the payment requirements. This was confirmed on `/v1/preflight` on 29 December 2026 and on all paid endpoints listed below on 30 December 2026, without paying. The services state that a paid report is settled only after the result has been produced, so a failed check is not charged. Both services use the Coinbase Developer Platform (CDP) x402 facilitator as primary, with PayAI as fallback.

Prices as of 30 December 2026:

| Service | Endpoint | Price per call (USDC) | Prepaid credits |
|---|---|---|---|
| TxGuard | `POST /v1/preflight` | 0.01 | 1 |
| TxGuard | `POST /v1/token-verdict` | 0.01 | 1 |
| TxGuard | `POST /v1/address-report` | 0.01 | 1 |
| TxGuard | `POST /v1/typed-data-report` | 0.01 | 1 |
| TxGuard | `POST /v1/batch-guard-report` | 0.03 | 3 |
| TxGuard | `POST /v1/guard-report` | 0.01 | 1 |
| TxGuard | `POST /v1/batch-token-verdict` | 0.03 | 3 |
| TxGuard | `POST /v1/x402-report` | 0.01 | 1 |
| TxGuard | `POST /v1/pump-check` | 0.005 | 1 |
| TxGuard | `POST /v1/address-screen` | 0.005 | 1 |
| TxGuard | `POST /v1/safe-swap` | 0.015 | 2 |
| TxGuard | `POST /v1/wallet-audit` | 0.05 | 5 |
| SwapRail | `POST /v1/encode-call` | 0.001 | 1 |
| SwapRail | `POST /v1/token-price` | 0.002 | 2 |
| SwapRail | `POST /v1/token-prices` | 0.005 | 5 |
| SwapRail | `POST /v1/pro-quote` | 0.002 | 2 |
| SwapRail | `POST /v1/safe-build` | 0.005 | 5 |

Swaps executed through SwapRail on KyberSwap routes, including those built by TxGuard `/v1/safe-swap`, incur an additional SwapRail fee of 0.15%. SwapRail charges no service fee on Scroll and zkSync; the LI.FI secondary fallback on those chains applies its own fixed fee.

| Service | Pass | Endpoint | Price (USDC) | Credits | Header |
|---|---|---|---|---|---|
| TxGuard | Starter Pass | `POST /v1/starter-pass` | 0.10 | 12 | `X-TxGuard-Key` |
| TxGuard | Credit Pass | `POST /v1/credit-pass` | 1.00 | 150 | `X-TxGuard-Key` |
| SwapRail | Starter Pass | `POST /v1/starter-pass` | 0.10 | 50 | `X-SwapRail-Key` |
| SwapRail | Credit Pass | `POST /v1/credit-pass` | 1.00 | 600 | `X-SwapRail-Key` |

All four passes expire after 90 days. Each service has its own credits and pricing. Use `GET /v1/credit-balance` on the corresponding service to check the remaining balance. Current prices are listed in the [TxGuard pricing](https://txguard.app/v1/pricing) and [SwapRail pricing](https://swaprail.txguard.app/v1/pricing) endpoints.

Through MCP (Streamable HTTP), `tools/list` on 30 December 2026 returned 22 tools for TxGuard and 10 for SwapRail:

```bash
claude mcp add --transport http txguard https://txguard.app/mcp
claude mcp add --transport http swaprail https://swaprail.txguard.app/mcp
```

Since TxGuard 2.48.0, desktop MCP clients can use the local stdio bridge (`npx -y github:idioma/txguard`) for paid reports, configured with `TXGUARD_API_KEY` for prepaid credits or `TXGUARD_PRIVATE_KEY` for budget-limited x402 payments. Setting `TXGUARD_AUTO_PREPAID=starter` buys and reuses the 0.10 USDC Starter Pass, and can top it up automatically within the configured budget. The [TxGuard README](https://github.com/idioma/txguard) documents the spending limits and how to save purchased credit keys.

## What the public benchmark shows

The public benchmark at [/benchmark.json](https://txguard.app/benchmark.json), generated on 29 December 2026 at 09:27 (Rome time), reports 14 of 14 cases passed, with a median latency of 1120 ms, on TxGuard 2.48.1. The cases cover canonical tokens, a honeypot whose sell reverts, a token whose buy reverts, a token with a severe round-trip loss, an unlimited approval to a plain wallet, a reverting transfer and a plain transfer.

The same file lists its limitations: the sample is small and was chosen by the maintainers, it is not a representative audit, and latency depends on public RPC and routing providers and varies between runs. The preceding run, at 09:17 (Rome time) on the same day, also passed 14 of 14 cases, with a median latency of 3203 ms.

The offline test suites of the public repositories, run on 28 December 2026 on TxGuard 2.45.1 and SwapRail 0.5.4 with mocked RPC, DEX and facilitator responses, passed 517 of 517 tests for TxGuard and 25 of 25 for SwapRail. Those test results refer to the earlier versions and were not rerun for this documentation.

## Limitations

- **Simulation sees the current state.** State can change before the transaction is included, so an `ALLOW` is not a promise about execution.
- **Typed-data checks are static.** They inspect the message, the spender and the contracts involved. They do not simulate every later use of that signature.
- **Benchmarks are small.** 14 public cases chosen by the maintainers do not measure detection rates in general.
- **Solana token checks are quote-based** (Jupiter buy and sell-back quotes), not the same `eth_simulateV1` trace used on EVM chains.
- **Third-party dependencies.** Results depend on public RPC nodes, routing providers and, for some paid reports, external data sources named in the documentation. Outages or rate limits on those providers can affect responses.
- **No custody, within the documented scope.** SwapRail reports `"custody": "none"` and returns unsigned transactions. TxGuard receives unsigned transactions, token addresses or typed data and returns verdicts; it does not need the wallet's private key to do that. Neither service can stop a user or an agent from signing anyway.
- **Crypto risk remains.** Smart-contract bugs, malicious tokens, MEV and user error are not removed by a pre-sign check. No output here is a statement about future prices or returns.

This is a technical tool, not financial or investment advice. This is a technical pre-flight check, not legal advice.

## References

All URLs below returned HTTP 200 on 30 December 2026.

- TxGuard: https://txguard.app/
- TxGuard agent documentation: https://txguard.app/llms.txt
- TxGuard pricing: https://txguard.app/v1/pricing
- TxGuard public benchmark: https://txguard.app/benchmark.json
- TxGuard signature verification: https://txguard.app/verify
- TxGuard source (MIT): https://github.com/idioma/txguard
- Attestation verifier script: https://github.com/idioma/txguard/blob/main/verify-attest.mjs
- SwapRail: https://swaprail.txguard.app/
- SwapRail agent documentation: https://swaprail.txguard.app/llms.txt
- SwapRail service metadata: https://swaprail.txguard.app/v1/info
- SwapRail pricing: https://swaprail.txguard.app/v1/pricing
- SwapRail source (MIT): https://github.com/idioma/swaprail
- EIP-712, typed structured data hashing and signing: https://eips.ethereum.org/EIPS/eip-712
- EIP-2612, permit extension for ERC-20: https://eips.ethereum.org/EIPS/eip-2612
- EIP-3009, transfer with authorization: https://eips.ethereum.org/EIPS/eip-3009
- EIP-191, signed data standard: https://eips.ethereum.org/EIPS/eip-191
- EIP-4337, account abstraction using alt mempool: https://eips.ethereum.org/EIPS/eip-4337
- EIP-7702, set EOA account code: https://eips.ethereum.org/EIPS/eip-7702
- Permit2: https://github.com/Uniswap/permit2
- x402: https://x402.org
