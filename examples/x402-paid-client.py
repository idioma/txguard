#!/usr/bin/env python3
"""
TxGuard x402 Paid Forensic Report Client (Python)
=================================================
Why pay $0.01 USDC on Base instead of calling the free verdict endpoint?
  - Free endpoints (/v1/verdict, /v1/guard, /v1/address-check) return ALLOW/WARN/BLOCK + reasonCodes.
  - Paid x402 reports ($0.01-$0.03 USDC on Base) return the FULL forensic payload:
    simulated asset & approval deltas, sell-back honeypot round-trip metrics, proxy/owner/paused
    contract probes, and an EIP-191 signed audit receipt (verifiable offline).
  - Pay-after-success guarantee: payment is verified first, simulation runs, and settlement
    occurs ONLY if the report succeeds.

Usage (with x402 Python SDK / httpx or any x402-capable paid_post wrapper):
  pip install "x402[requests,evm]" eth-account
  export EVM_PRIVATE_KEY=0x...   # Base wallet funded with >= 0.05 USDC
  python3 examples/x402-paid-client.py
"""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk"))
from txguard import TxGuardClient  # noqa: E402

BASE_URL = "https://txguard.aiutino-sfida.workers.dev"


def make_x402_paid_post():
    """Create a paid_post(url, body, headers) callable backed by x402 + httpx."""
    private_key = os.environ.get("EVM_PRIVATE_KEY")
    if not private_key:
        raise RuntimeError(
            "Set EVM_PRIVATE_KEY (Base wallet with USDC) to run a live paid call, "
            "or pass --dry-run to inspect the live HTTP 402 payment requirements."
        )
    from eth_account import Account
    from x402 import x402ClientSync
    from x402.http.clients import x402_requests
    from x402.mechanisms.evm.exact.register import register_exact_evm_client

    account = Account.from_key(private_key)
    client = x402_requests(register_exact_evm_client(x402ClientSync(), account))

    def paid_post(url: str, body: dict, headers: dict | None = None) -> dict:
        resp = client.post(url, json=body, headers=headers or {}, timeout=30.0)
        resp.raise_for_status()
        return resp.json()

    return paid_post


def dry_run():
    """Inspect the live HTTP 402 challenge on /v1/guard-report without spending USDC."""
    import base64
    import urllib.request
    import urllib.error

    req = urllib.request.Request(f"{BASE_URL}/v1/guard-report", method="GET", headers={"User-Agent": "TxGuard-Python-Client/2.12.0"})
    try:
        urllib.request.urlopen(req, timeout=15)
    except urllib.error.HTTPError as err:
        assert err.code == 402, f"Expected HTTP 402, got {err.code}"
        pr_b64 = err.headers.get("PAYMENT-REQUIRED") or err.headers.get("payment-required")
        pr = json.loads(base64.b64decode(pr_b64).decode("utf-8"))
        print("Live HTTP 402 x402 v2 challenge verified:")
        print(json.dumps({
            "endpoint": pr["resource"]["url"],
            "x402Version": pr["x402Version"],
            "network": pr["accepts"][0]["network"],
            "amount_usdc_units": pr["accepts"][0]["amount"],
            "payTo": pr["accepts"][0]["payTo"],
            "header_bytes": len(pr_b64),
        }, indent=2))


def main():
    if "--dry-run" in sys.argv or not os.environ.get("EVM_PRIVATE_KEY"):
        dry_run()
        return

    tg = TxGuardClient(base_url=BASE_URL, paid_post=make_x402_paid_post())
    report = tg.guard_report({
        "chain": "base",
        "preset": "balanced",
        "tx": {
            "from": "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
            "to": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            "data": "0x095ea7b3000000000000000000000000000000000000000000000000000000000000dead" + "f" * 64,
            "value": "0",
        },
    })
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
