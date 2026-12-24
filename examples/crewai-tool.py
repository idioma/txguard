#!/usr/bin/env python3
"""CrewAI-compatible TxGuard tools (pre-sign firewall for agent wallets).

Works with or without crewai installed: falls back to a minimal BaseTool so it
can be imported and smoke-tested directly with python3.

    from examples.crewai_tool import TxGuardTxTool  # or load by path
    agent = Agent(..., tools=[TxGuardTxTool(), TxGuardTokenTool(), TxGuardTypedDataTool()])
"""
import json
import os
import sys
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sdk"))
from txguard import TxGuardClient  # noqa: E402

try:  # pragma: no cover
    from crewai.tools import BaseTool  # type: ignore
    HAS_CREWAI = True
except Exception:  # crewai not installed
    HAS_CREWAI = False

    class BaseTool:  # minimal stand-in with the same call surface
        name: str = ""
        description: str = ""

        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

        def run(self, *args: Any, **kwargs: Any) -> str:
            return self._run(*args, **kwargs)


def _client() -> TxGuardClient:
    return TxGuardClient(base_url=os.environ.get("TXGUARD_BASE_URL", "https://txguard.aiutino-sfida.workers.dev"))


def _fmt(res: Dict[str, Any]) -> str:
    out = {"verdict": res.get("verdict"), "reasonCodes": res.get("reasonCodes", []), "reasons": res.get("reasons", [])[:5]}
    if res.get("verdict") == "BLOCK":
        out["instruction"] = "DO NOT SIGN OR BROADCAST this transaction/signature."
    return json.dumps(out)


class TxGuardTxTool(BaseTool):
    name: str = "txguard_check_tx"
    description: str = ("Simulate an unsigned EVM transaction before signing. Input: from_addr, to, data (hex), value (wei), chain. "
                        "Returns ALLOW/WARN/BLOCK; never sign on BLOCK.")

    def _run(self, from_addr: str, to: str, data: str = "0x", value: str = "0", chain: str = "base") -> str:
        return _fmt(_client().check_tx(from_addr=from_addr, to=to, chain=chain, data=data, value=str(value)))


class TxGuardTokenTool(BaseTool):
    name: str = "txguard_check_token"
    description: str = "Honeypot / sell-tax / rug check for a token before buying. Input: token address, chain."

    def _run(self, token: str, chain: str = "base", amount_native: Optional[str] = None) -> str:
        return _fmt(_client().check_token(token=token, chain=chain, amount_native=amount_native))


class TxGuardTypedDataTool(BaseTool):
    name: str = "txguard_check_typed_data"
    description: str = ("EIP-712 signature firewall (Permit, Permit2, Seaport, ERC-7683 intents, Hyperliquid, Polymarket). "
                        "Input: typed_data (JSON object or string), chain, signer.")

    def _run(self, typed_data: Any, chain: Optional[str] = None, signer: Optional[str] = None) -> str:
        td = json.loads(typed_data) if isinstance(typed_data, str) else typed_data
        return _fmt(_client().check_typed_data(typed_data=td, chain=chain, signer=signer))



# ---- Paid x402 forensic reports (0.01 / 0.03 USDC on Base) ----
# Pass an x402 payment handler: TxGuardPaidTokenReportTool(paid_post=my_x402_paid_post)
# where paid_post(url, body, headers) -> dict (e.g. built on the "x402" Python package).
def _paid_client(paid_post: Optional[Any] = None) -> TxGuardClient:
    return TxGuardClient(
        base_url=os.environ.get("TXGUARD_BASE_URL", "https://txguard.aiutino-sfida.workers.dev"),
        paid_post=paid_post,
    )


class _PaidBase(BaseTool):
    def __init__(self, paid_post: Optional[Any] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.paid_post = paid_post


class TxGuardPaidGuardReportTool(_PaidBase):
    name: str = "txguard_paid_guard_report"
    description: str = ("Paid (0.01 USDC on Base via x402) full signed wallet-guard forensic report for an unsigned transaction. "
                        "Input: from_addr, to, data (hex), value (wei), chain.")

    def _run(self, from_addr: str, to: str, data: str = "0x", value: str = "0", chain: str = "base") -> str:
        body = {"chain": chain, "tx": {"from": from_addr, "to": to, "data": data, "value": str(value)}}
        return json.dumps(_paid_client(self.paid_post).guard_report(body))


class TxGuardPaidTokenReportTool(_PaidBase):
    name: str = "txguard_paid_token_report"
    description: str = "Paid (0.01 USDC on Base via x402) full signed token forensic report: buy + sell-back, honeypot, hidden taxes. Input: token, chain."

    def _run(self, token: str, chain: str = "base") -> str:
        return json.dumps(_paid_client(self.paid_post).token_verdict(token=token, chain=chain))


class TxGuardPaidBatchTokenReportTool(_PaidBase):
    name: str = "txguard_paid_batch_token_report"
    description: str = "Paid (0.03 USDC on Base via x402) batch forensic report for 1-5 tokens. Input: items = list of {chain, token}."

    def _run(self, items: Any) -> str:
        parsed = json.loads(items) if isinstance(items, str) else items
        return json.dumps(_paid_client(self.paid_post).batch_token_verdict(parsed))


PAID_TOOLS = [TxGuardPaidGuardReportTool, TxGuardPaidTokenReportTool, TxGuardPaidBatchTokenReportTool]

TOOLS = [TxGuardTxTool, TxGuardTokenTool, TxGuardTypedDataTool]
ALL_TOOLS = TOOLS + PAID_TOOLS

if __name__ == "__main__":
    tools = [t() for t in TOOLS]
    for t in tools:
        assert t.name and t.description and callable(getattr(t, "_run"))
    paid = [t() for t in PAID_TOOLS]
    for t in paid:
        assert t.name and t.description and callable(getattr(t, "_run"))
    print("crewai-tool OK (crewai installed: %s): %s" % (HAS_CREWAI, ", ".join(t.name for t in tools + paid)))
