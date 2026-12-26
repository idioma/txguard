# Base Safe-Swap Bot (Python)

Zero-dependency (standard library) autonomous Base DeFi swap starter combining **TxGuard** (`sdk/txguard.py`, Credit Pass `X-TxGuard-Key`, `/v1/pump-check`, and EIP-191 attestation verification) with **SwapRail** (`/v1/quote?precheck=true`).

## Quickstart (Dry Run — 0 USDC, Zero Installs)

```bash
python3 bot.py --dry-run
```

## Optional: Local EIP-191 `ecrecover` + x402 v2 Auto-Pay

```bash
pip install -r requirements.txt
cp .env.example .env
# Set TXGUARD_API_KEY (from POST /v1/credit-pass) or PRIVATE_KEY for live paid calls
python3 bot.py
```
