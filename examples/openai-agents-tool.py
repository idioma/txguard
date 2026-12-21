"""TxGuard tools for OpenAI Agents SDK (`openai-agents`).

Uses `@function_tool` when `agents` is installed, and falls back to plain callables otherwise.
"""
import json
import os
import urllib.request
from typing import Any, Dict, Optional

try:
    from agents import function_tool  # type: ignore
except ImportError:
    def function_tool(fn):
        return fn

TXGUARD_URL = os.environ.get("TXGUARD_URL", "https://txguard.aiutino-sfida.workers.dev")


def _post(path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        TXGUARD_URL + path,
        data=data,
        headers={"content-type": "application/json", "user-agent": "txguard-openai-agents/1.8"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


@function_tool
def txguard_guard_wallet(from_addr: str, to_addr: str, data: str = "0x", value: str = "0", chain: str = "base", preset: str = "strict", token: Optional[str] = None) -> Dict[str, Any]:
    """Simulate an unsigned EVM transaction on live state and enforce wallet policy limits before signing."""
    body: Dict[str, Any] = {"chain": chain, "preset": preset, "tx": {"from": from_addr, "to": to_addr, "data": data, "value": value}}
    if token:
        body["token"] = token
    return _post("/v1/guard", body)


@function_tool
def txguard_check_token(token: str, chain: str = "base") -> Dict[str, Any]:
    """Check an EVM or Solana token for honeypots, sell restrictions, hidden taxes, and admin proxy risks."""
    return _post("/v1/token-check", {"chain": chain, "token": token})


@function_tool
def txguard_check_signature(typed_data_json: str, chain: str = "base") -> Dict[str, Any]:
    """Inspect an EIP-712 typed-data JSON payload (Permit, Permit2, Seaport, SafeTx, ForwardRequest, CoW Order) before signing."""
    return _post("/v1/typed-data-check", {"chain": chain, "typedData": json.loads(typed_data_json)})


@function_tool
def txguard_check_address(address: str, chain: str = "base") -> Dict[str, Any]:
    """Inspect an EVM or Solana address for burn addresses, SELFDESTRUCT, unknown upgradeable proxies, or known protocol identity."""
    return _post("/v1/address-check", {"chain": chain, "address": address})

TXGUARD_OPENAI_TOOLS = [txguard_guard_wallet, txguard_check_token, txguard_check_signature, txguard_check_address]
