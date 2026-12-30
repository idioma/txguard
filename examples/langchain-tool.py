"""Native LangChain / LangGraph tools for TxGuard, plus the original helper functions.

    tools = create_txguard_tools()                 # free checks only
    tools = create_txguard_tools(include_paid=True)  # operator enables paid reports

Paid reports use TXGUARD_API_KEY or an operator-supplied x402 paid_post callback.
Requires langchain-core only for create_txguard_tools().
"""
from typing import Any, Dict, List, Optional, Union
import importlib.util
import json
import os
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk"))
from txguard import TxGuardClient

client = TxGuardClient(base_url=os.environ.get("TXGUARD_BASE_URL", "https://txguard.aiutino-sfida.workers.dev"))


def txguard_check_token(token: str, chain: str = "base") -> Dict[str, Any]:
    """Check an EVM or Solana token for honeypots, sell tax, and dangerous admin powers."""
    return client.check_token(token=token, chain=chain)


def txguard_check_typed_data(typed_data: Dict[str, Any], chain: str = "base") -> Dict[str, Any]:
    """Check an EIP-712 Permit / Permit2 / Seaport signature for phishing & EOA drains."""
    return client.check_typed_data(typed_data=typed_data, chain=chain)


def txguard_escalate_report(free_receipt: Dict[str, Any], payload: Dict[str, Any], payment_header: str = "") -> Dict[str, Any]:
    """Escalate a free TxGuard verdict to its paid x402 forensic report on Base USDC."""
    return client.escalate_report(free_receipt, payload, payment_signature=payment_header or None)


def create_txguard_tools(
    include_paid: bool = False,
    paid_post: Optional[Any] = None,
    api_key: Optional[str] = None,
    max_paid_calls: int = 3,
    base_url: Optional[str] = None,
) -> List[Any]:
    """Return LangChain StructuredTools. max_paid_calls is shared by all paid tools in this set."""
    from langchain_core.tools import StructuredTool
    from pydantic import BaseModel, Field

    if isinstance(max_paid_calls, bool) or not isinstance(max_paid_calls, int) or max_paid_calls < 0:
        raise ValueError("max_paid_calls must be a non-negative integer")

    # Reuse the same output and payment behavior as the CrewAI integration.
    spec = importlib.util.spec_from_file_location("_txguard_shared_tools", Path(__file__).with_name("crewai-tool.py"))
    shared = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shared)

    base = (base_url or os.environ.get("TXGUARD_BASE_URL", "https://txguard.aiutino-sfida.workers.dev")).rstrip("/")
    free = TxGuardClient(base_url=base)
    key = api_key if api_key is not None else os.environ.get("TXGUARD_API_KEY")
    lock = threading.Lock()
    budget = {"used": 0}

    class TxInput(BaseModel):
        from_addr: str = Field(description="Sender wallet address")
        to: str = Field(description="Target contract or recipient address")
        data: str = Field(default="0x", description="Hex calldata")
        value: str = Field(default="0", description="Native value in wei")
        chain: str = Field(default="base", description="Chain, e.g. base, ethereum, arbitrum or solana")

    class TokenInput(BaseModel):
        token: str = Field(description="Token contract or Solana mint address")
        chain: str = Field(default="base")

    class TypedInput(BaseModel):
        typed_data: Union[Dict[str, Any], str] = Field(description="EIP-712 typed data object or JSON string")
        chain: Optional[str] = None
        signer: Optional[str] = None

    class AddressInput(BaseModel):
        address: str = Field(description="Recipient or contract address to screen")
        chain: str = Field(default="base")

    class BatchInput(BaseModel):
        items: List[Dict[str, str]] = Field(description="1 to 5 objects with chain and token")

    def check_tx(from_addr: str, to: str, data: str = "0x", value: str = "0", chain: str = "base") -> str:
        return shared._free(lambda: free.check_tx(from_addr=from_addr, to=to, chain=chain, data=data, value=str(value)))

    def check_token(token: str, chain: str = "base") -> str:
        return shared._free(lambda: free.check_token(token=token, chain=chain))

    def parse_typed(typed_data: Union[Dict[str, Any], str]) -> Dict[str, Any]:
        td = json.loads(typed_data) if isinstance(typed_data, str) else typed_data
        if not isinstance(td, dict):
            raise ValueError("typed_data must be a JSON object")
        return td

    def check_typed(typed_data: Union[Dict[str, Any], str], chain: Optional[str] = None, signer: Optional[str] = None) -> str:
        return shared._free(lambda: free.check_typed_data(typed_data=parse_typed(typed_data), chain=chain, signer=signer))

    def check_address(address: str, chain: str = "base") -> str:
        return shared._free(lambda: free.check_address(address=address, chain=chain))

    def add(name: str, description: str, schema: Any, fn: Any) -> Any:
        return StructuredTool.from_function(func=fn, name=name, description=description, args_schema=schema)

    tail = " Never sign on BLOCK or ERROR. The response includes optional paid report prices."
    tools = [
        add("txguard_check_tx", "Free: simulate an unsigned transaction before signing." + tail, TxInput, check_tx),
        add("txguard_check_token", "Free: check a token for honeypots, sell tax and dangerous admin powers." + tail, TokenInput, check_token),
        add("txguard_check_typed_data", "Free: check EIP-712, Permit or Permit2 typed data before signing." + tail, TypedInput, check_typed),
        add("txguard_check_address", "Free: check an address or contract for phishing and drainer risk." + tail, AddressInput, check_address),
    ]
    if not include_paid:
        return tools

    def paid(path: str, body: Dict[str, Any], price: str) -> str:
        with lock:
            if path not in (
                "/v1/guard-report", "/v1/token-verdict", "/v1/pump-check", "/v1/address-report",
                "/v1/typed-data-report", "/v1/batch-token-verdict"
            ):
                raise ValueError("Unknown paid report")
            if paid_post is None and not key:
                return json.dumps({
                    "paid": False, "status": 402, "verdict": "PAYMENT_REQUIRED",
                    "endpoint": base + path, "method": "POST", "body": body, "priceUsdc": price,
                    "network": "eip155:8453",
                    "starterPass": {"endpoint": base + "/v1/starter-pass", "priceUsdc": "0.10", "credits": 12},
                    "instruction": "No report purchased. Ask the agent operator to configure TXGUARD_API_KEY or an x402 paid_post callback.",
                })
            if budget["used"] >= max_paid_calls:
                return json.dumps({"paid": False, "verdict": "LIMIT_REACHED", "instruction": "Paid-call limit reached. Do not sign based on this result."})
            budget["used"] += 1
            c = TxGuardClient(base_url=base, paid_post=paid_post, api_key=None if paid_post is not None else key)
            try:
                result = c._post_paid(path, body)
                if not isinstance(result, dict):
                    raise ValueError("Unexpected paid response")
                return json.dumps(result)
            except Exception:
                return json.dumps({"verdict": "ERROR", "instruction": "Paid report failed and was not retried. DO NOT SIGN OR BROADCAST based on this result."})

    def guard_report(from_addr: str, to: str, data: str = "0x", value: str = "0", chain: str = "base") -> str:
        return paid("/v1/guard-report", {"chain": chain, "tx": {"from": from_addr, "to": to, "data": data, "value": str(value)}}, "0.01")

    def token_report(token: str, chain: str = "base") -> str:
        return paid("/v1/token-verdict", {"chain": chain, "token": token}, "0.01")

    def pump_report(token: str, chain: str = "base") -> str:
        return paid("/v1/pump-check", {"chain": chain, "token": token}, "0.005")

    def address_report(address: str, chain: str = "base") -> str:
        return paid("/v1/address-report", {"chain": chain, "address": address}, "0.01")

    def typed_report(typed_data: Union[Dict[str, Any], str], chain: Optional[str] = None, signer: Optional[str] = None) -> str:
        try:
            body: Dict[str, Any] = {"typedData": parse_typed(typed_data)}
        except ValueError:
            return shared._error()
        if chain is not None:
            body["chain"] = chain
        if signer is not None:
            body["signer"] = signer
        return paid("/v1/typed-data-report", body, "0.01")

    def batch_report(items: List[Dict[str, str]]) -> str:
        if not 1 <= len(items) <= 5:
            return shared._error()
        return paid("/v1/batch-token-verdict", {"items": items}, "0.03")

    tools += [
        add("txguard_paid_guard_report", "Paid 0.01 USDC: full signed transaction and wallet-policy report.", TxInput, guard_report),
        add("txguard_paid_token_report", "Paid 0.01 USDC: full signed token forensic report.", TokenInput, token_report),
        add("txguard_paid_pump_check", "Paid 0.005 USDC: fast signed token honeypot and rug-pull screen.", TokenInput, pump_report),
        add("txguard_paid_address_report", "Paid 0.01 USDC: full signed address risk report.", AddressInput, address_report),
        add("txguard_paid_typed_data_report", "Paid 0.01 USDC: full signed EIP-712 forensic report.", TypedInput, typed_report),
        add("txguard_paid_batch_token_report", "Paid 0.03 USDC: signed reports for 1 to 5 tokens.", BatchInput, batch_report),
    ]
    return tools


if __name__ == "__main__":
    print(txguard_check_token("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")["verdict"])
