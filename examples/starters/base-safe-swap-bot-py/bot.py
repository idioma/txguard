#!/usr/bin/env python3
"""Autonomous Base DeFi Safe-Swap Bot (Python 3).

Combines:
- TxGuard SDK (txguard.py): pre-sign firewall, token/pump check, address risk, Credit Pass (X-TxGuard-Key),
  and EIP-191 signed attestations.
- SwapRail: non-custodial KyberSwap routing with built-in TxGuard precheck (/v1/quote?precheck=true).
- Optional x402 Python client: automatic USDC micropayments on Base for /v1/pump-check, /v1/safe-swap,
  /v1/pro-quote, and /v1/safe-build.

Usage:
    python3 bot.py --dry-run   # Runs live against both Workers, 0 USDC spent, proves BLOCK refusal
    python3 bot.py             # Live mode (uses TXGUARD_API_KEY or PRIVATE_KEY with x402)
"""
from __future__ import annotations

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional

from txguard import TxGuardBlockedError, TxGuardClient

TXGUARD_URL = os.getenv("TXGUARD_URL", "https://txguard.aiutino-sfida.workers.dev").rstrip("/")
SWAPRAIL_URL = os.getenv("SWAPRAIL_URL", "https://swaprail.aiutino-sfida.workers.dev").rstrip("/")
TXGUARD_API_KEY = os.getenv("TXGUARD_API_KEY", "").strip() or None
TXGUARD_SIGNER = "0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25"

BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
NATIVE_ETH = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
KYBERSWAP_ROUTER = "0x6131B5fae19EA4f9D964eAc0408E4408b66337b5"
DEMO_SENDER = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
ATTACKER_EOA = "0x1111111111111111111111111111111111111111"

DRY_RUN = "--dry-run" in sys.argv


def encode_approve(spender: str, amount: int) -> str:
    s = spender.lower().removeprefix("0x").rjust(64, "0")
    a = hex(amount)[2:].rjust(64, "0")
    return f"0x095ea7b3{s}{a}"


def verify_attestation(result: Dict[str, Any], label: str) -> str:
    """Verify TxGuard EIP-191 attestation signer (and cryptographic signature if eth_account is installed)."""
    att = result.get("attestation")
    if not isinstance(att, dict) or not att.get("message") or not att.get("signature"):
        raise RuntimeError(f"[{label}] Missing EIP-191 attestation in TxGuard response")
    signer = str(att.get("signer", ""))
    if signer.lower() != TXGUARD_SIGNER.lower():
        raise RuntimeError(f"[{label}] Unexpected attestation signer: {signer}")

    try:
        from eth_account import Account
        from eth_account.messages import encode_defunct

        recovered = Account.recover_message(encode_defunct(text=att["message"]), signature=att["signature"])
        if recovered.lower() != TXGUARD_SIGNER.lower():
            raise RuntimeError(f"[{label}] Invalid EIP-191 signature: recovered {recovered}")
        return "VALID (eth_account ecrecover)"
    except ImportError:
        return "SIGNER_MATCHED (install eth-account for local ecrecover)"


def enforce_policy(result: Dict[str, Any], label: str, block_on_warn: bool = False) -> None:
    verdict = result.get("verdict")
    if verdict == "BLOCK" or (block_on_warn and verdict == "WARN"):
        raise TxGuardBlockedError(result)


def probe_x402_endpoint(url: str, payload: Dict[str, Any], api_key: Optional[str] = None) -> Dict[str, Any]:
    headers = {"content-type": "application/json", "user-agent": "base-safe-swap-bot-py/1.0"}
    if api_key and url.startswith(TXGUARD_URL):
        headers["X-TxGuard-Key"] = api_key
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return {"status": resp.status, "body": json.loads(resp.read().decode("utf-8")), "x402": None}
    except urllib.error.HTTPError as exc:
        hdr = exc.headers.get("payment-required") or exc.headers.get("PAYMENT-REQUIRED")
        decoded = None
        if hdr:
            decoded = json.loads(base64.b64decode(hdr).decode("utf-8"))
        return {"status": exc.code, "body": None, "x402": decoded, "header_bytes": len(hdr or "")}


def fetch_swaprail_quote(chain: str, token_in: str, token_out: str, amount_in: str) -> Dict[str, Any]:
    qs = urllib.parse.urlencode(
        {
            "chain": chain,
            "tokenIn": token_in,
            "tokenOut": token_out,
            "amountIn": amount_in,
            "precheck": "true",
        }
    )
    req = urllib.request.Request(
        f"{SWAPRAIL_URL}/v1/quote?{qs}",
        headers={"accept": "application/json", "user-agent": "base-safe-swap-bot-py/1.0"},
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    client = TxGuardClient(base_url=TXGUARD_URL, api_key=TXGUARD_API_KEY)

    print("=== Autonomous Base Safe-Swap Bot (Python) ===")
    mode_label = 'DRY-RUN (live APIs, 0 USDC spent, no broadcast)' if DRY_RUN else 'LIVE'
    auth_label = 'TxGuard Credit Pass (X-TxGuard-Key)' if TXGUARD_API_KEY else 'Free verdicts + x402 probe'
    print(f"Mode:   {mode_label}")
    print(f"Sender: {DEMO_SENDER}")
    print(f"Auth:   {auth_label}")

    # 1. Token safety screening + /v1/pump-check probe
    print("\n[1/5] Screening Base USDC token safety...")
    tok = client.check_token(BASE_USDC, chain="base")
    att_status = verify_attestation(tok, "token-check")
    enforce_policy(tok, "token-check")
    print(f"  PASS token-check -> verdict={tok['verdict']} score={tok.get('riskScore')} EIP-191={att_status}")

    pump = probe_x402_endpoint(
        f"{TXGUARD_URL}/v1/pump-check",
        {"chain": "base", "token": BASE_USDC},
        api_key=TXGUARD_API_KEY,
    )
    if pump["status"] == 200:
        print(f"  PASS /v1/pump-check (Credit Pass) -> verdict={pump['body'].get('verdict')}")
    elif DRY_RUN and pump["status"] == 402 and pump["x402"]:
        price = pump["x402"]["accepts"][0].get("amount")
        ver = pump["x402"]["x402Version"]
        print(f"  PASS /v1/pump-check x402 v{ver} challenge verified (price={price} atomic USDC)")
    else:
        raise RuntimeError(f"Unexpected /v1/pump-check status: {pump['status']}")

    # 2. Address risk screening
    print("\n[2/5] Screening KyberSwap Router address risk on Base...")
    addr = client.check_address(KYBERSWAP_ROUTER, chain="base")
    att_status = verify_attestation(addr, "address-check")
    enforce_policy(addr, "address-check")
    print(f"  PASS address-check -> verdict={addr['verdict']} score={addr.get('riskScore')} codes={addr.get('reasonCodes')} EIP-191={att_status}")

    # 3. Live SwapRail quote with precheck=true
    print("\n[3/5] Fetching live Base swap quote (10 USDC -> ETH) via SwapRail with precheck=true...")
    quote = fetch_swaprail_quote("base", BASE_USDC, NATIVE_ETH, "10000000")
    amount_out = quote.get("amountOut") or (quote.get("routeSummary") or {}).get("amountOut")
    usd_out = quote.get("amountOutUsd") or (quote.get("routeSummary") or {}).get("amountOutUsd")
    pre_verdict = ((quote.get("precheck") or {}).get("result") or {}).get("verdict")
    if not amount_out:
        raise RuntimeError("SwapRail quote missing amountOut")
    usd_str = f'{float(usd_out or 0):.2f}'
    print(f"  PASS SwapRail /v1/quote -> amountOut={amount_out} wei (~${usd_str}), precheck={pre_verdict}")

    # 4. Pre-sign firewall check on safe bounded approval
    print("\n[4/5] Running TxGuard pre-sign firewall on safe bounded approval (10 USDC -> KyberSwap)...")
    safe_res = client.check_tx(
        from_addr=DEMO_SENDER,
        to=BASE_USDC,
        chain="base",
        data=encode_approve(KYBERSWAP_ROUTER, 10 * 10**6),
        value="0",
    )
    att_status = verify_attestation(safe_res, "safe-tx")
    enforce_policy(safe_res, "safe-tx")
    print(f"  PASS safe-tx -> verdict={safe_res['verdict']} score={safe_res.get('riskScore')} EIP-191={att_status}")

    # 5. Prove autonomous refusal on BLOCK (malicious unlimited approve to EOA)
    print("\n[5/5] Verifying autonomous refusal-to-sign on malicious unlimited approve to EOA...")
    mal_res = client.check_tx(
        from_addr=DEMO_SENDER,
        to=BASE_USDC,
        chain="base",
        data=encode_approve(ATTACKER_EOA, (1 << 256) - 1),
        value="0",
    )
    att_status = verify_attestation(mal_res, "malicious-tx")
    try:
        enforce_policy(mal_res, "malicious-tx")
        raise RuntimeError(f"Expected BLOCK on malicious tx, got {mal_res.get('verdict')}")
    except TxGuardBlockedError as exc:
        print(f"  PASS BLOCK enforced -> {exc} (score={mal_res.get('riskScore')}, EIP-191={att_status})")

    print("\nALL 5/5 CHECKS PASSED (0 USDC spent in dry-run).")


if __name__ == "__main__":
    main()
