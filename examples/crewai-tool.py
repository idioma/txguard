#!/usr/bin/env python3
"""CrewAI-compatible TxGuard tools (pre-sign firewall for agent wallets).

Works with or without crewai installed: falls back to a minimal BaseTool so it
can be imported and smoke-tested directly with python3.

    from crewai import Agent
    # Load this file by path (the filename contains a hyphen).
    agent = Agent(..., tools=[TxGuardTxTool(), TxGuardTokenTool(), TxGuardTypedDataTool()])

Paid tools use TXGUARD_API_KEY (prepaid Starter Pass / Credit Pass) or an
explicit paid_post callback supporting x402 Base USDC. Register paid tools only
when the agent operator has authorized spending.
"""
import json
import os
import sys
from typing import Any, Dict, List, Optional, Union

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


BASE_URL = "https://txguard.aiutino-sfida.workers.dev"


def _base_url() -> str:
    return os.environ.get("TXGUARD_BASE_URL", BASE_URL).rstrip("/")


def _client() -> TxGuardClient:
    return TxGuardClient(base_url=_base_url())


def _error() -> str:
    return json.dumps({
        "verdict": "ERROR",
        "instruction": "TxGuard could not verify this input. DO NOT SIGN OR BROADCAST without a successful check.",
    })


def _fmt(res: Dict[str, Any]) -> str:
    if not isinstance(res, dict) or res.get("verdict") not in ("ALLOW", "WARN", "BLOCK"):
        return _error()
    out: Dict[str, Any] = {
        "verdict": res.get("verdict"),
        "reasonCodes": res.get("reasonCodes", []),
        "reasons": (res.get("reasons") or [])[:5],
    }
    for key in ("riskScore", "riskLevel", "recommendedAction"):
        if key in res:
            out[key] = res[key]
    if res.get("verdict") == "BLOCK":
        out["instruction"] = "DO NOT SIGN OR BROADCAST this transaction/signature."
    up = res.get("upgrade")
    if isinstance(up, dict) and up.get("endpoint"):
        summary = {k: up[k] for k in ("endpoint", "priceUsdc", "credits", "network", "recommended", "whyUpgrade", "body") if k in up}
        lower = up.get("lowerCostAlternative")
        if isinstance(lower, dict):
            summary["lowerCostAlternative"] = {k: lower[k] for k in ("endpoint", "priceUsdc", "body") if k in lower}
        starter = up.get("starterPass")
        if isinstance(starter, dict):
            summary["starterPass"] = {k: starter[k] for k in ("endpoint", "priceUsdc", "credits") if k in starter}
        out["upgrade"] = summary
    return json.dumps(out)


def _free(call: Any) -> str:
    try:
        return _fmt(call())
    except Exception:
        return _error()


class TxGuardTxTool(BaseTool):
    name: str = "txguard_check_tx"
    description: str = ("Simulate an unsigned EVM transaction before signing. Input: from_addr, to, data (hex), value (wei), chain. "
                        "Returns ALLOW/WARN/BLOCK; never sign on BLOCK.")

    def _run(self, from_addr: str, to: str, data: str = "0x", value: str = "0", chain: str = "base") -> str:
        return _free(lambda: _client().check_tx(from_addr=from_addr, to=to, chain=chain, data=data, value=str(value)))


class TxGuardTokenTool(BaseTool):
    name: str = "txguard_check_token"
    description: str = "Honeypot / sell-tax / rug check for a token before buying. Input: token address, chain."

    def _run(self, token: str, chain: str = "base", amount_native: Optional[str] = None) -> str:
        return _free(lambda: _client().check_token(token=token, chain=chain, amount_native=amount_native))


class TxGuardTypedDataTool(BaseTool):
    name: str = "txguard_check_typed_data"
    description: str = ("EIP-712 signature firewall (Permit, Permit2, Seaport, ERC-7683 intents, Hyperliquid, Polymarket). "
                        "Input: typed_data (JSON object or string), chain, signer.")

    def _run(self, typed_data: Union[Dict[str, Any], str], chain: Optional[str] = None, signer: Optional[str] = None) -> str:
        def call() -> Dict[str, Any]:
            td = json.loads(typed_data) if isinstance(typed_data, str) else typed_data
            if not isinstance(td, dict):
                raise ValueError("typed_data must be a JSON object")
            return _client().check_typed_data(typed_data=td, chain=chain, signer=signer)
        return _free(call)


# ---- Paid x402 forensic reports ----
# Pass an x402 payment handler: TxGuardPaidTokenReportTool(paid_post=my_x402_paid_post)
# where paid_post(url, body, headers) -> dict (e.g. built on the "x402" Python package).
class _PaymentConfig:
    """Operator-only payment configuration; never exposed to the model or serialized."""

    def __init__(self, paid_post: Optional[Any], api_key: Optional[str], max_paid_calls: int) -> None:
        if isinstance(max_paid_calls, bool) or not isinstance(max_paid_calls, int) or max_paid_calls < 0:
            raise ValueError("max_paid_calls must be a non-negative integer")
        self.paid_post = paid_post
        self.api_key = api_key
        self.max_paid_calls = max_paid_calls
        self.used = 0


if HAS_CREWAI:
    from pydantic import PrivateAttr  # type: ignore

    class _PaidStorage(BaseTool):
        _payment_config: Any = PrivateAttr(default=None)
else:
    class _PaidStorage(BaseTool):  # type: ignore
        _payment_config: Any = None


class _PaidBase(_PaidStorage):  # type: ignore
    def __init__(self, paid_post: Optional[Any] = None, api_key: Optional[str] = None, max_paid_calls: int = 3, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._payment_config = _PaymentConfig(paid_post, api_key, max_paid_calls)

    @property
    def paid_post(self) -> Optional[Any]:
        return self._payment_config.paid_post

    def _paid(self, path: str, body: Dict[str, Any], price: str, call: Any) -> str:
        cfg = self._payment_config
        base = _base_url()
        key = cfg.api_key if cfg.api_key is not None else os.environ.get("TXGUARD_API_KEY")
        if cfg.paid_post is None and not key:
            return json.dumps({
                "paid": False,
                "status": 402,
                "verdict": "PAYMENT_REQUIRED",
                "endpoint": base + path,
                "method": "POST",
                "body": body,
                "priceUsdc": price,
                "network": "eip155:8453",
                "starterPass": {"endpoint": base + "/v1/starter-pass", "priceUsdc": "0.10", "credits": 12},
                "instruction": "No report purchased. Ask the agent operator to configure TXGUARD_API_KEY or an x402 paid_post callback.",
            })
        if cfg.used >= cfg.max_paid_calls:
            return json.dumps({"paid": False, "verdict": "LIMIT_REACHED", "instruction": "The operator's paid-call limit for this tool was reached. Do not sign based on this result."})
        cfg.used += 1
        client = TxGuardClient(base_url=base, paid_post=cfg.paid_post, api_key=None if cfg.paid_post is not None else key)
        try:
            result = call(client)
            if not isinstance(result, dict):
                raise ValueError("Unexpected paid response")
            return json.dumps(result)
        except Exception:
            # Do not retry automatically: a payment may already have settled.
            return json.dumps({"verdict": "ERROR", "instruction": "Paid report failed and was not retried. DO NOT SIGN OR BROADCAST based on this result."})


class TxGuardPaidGuardReportTool(_PaidBase):
    name: str = "txguard_paid_guard_report"
    description: str = ("Paid (0.01 USDC on Base via x402) full signed wallet-guard forensic report for an unsigned transaction. "
                        "Input: from_addr, to, data (hex), value (wei), chain.")

    def _run(self, from_addr: str, to: str, data: str = "0x", value: str = "0", chain: str = "base") -> str:
        body = {"chain": chain, "tx": {"from": from_addr, "to": to, "data": data, "value": str(value)}}
        return self._paid("/v1/guard-report", body, "0.01", lambda c: c.guard_report(body))


class TxGuardPaidTokenReportTool(_PaidBase):
    name: str = "txguard_paid_token_report"
    description: str = "Paid (0.01 USDC on Base via x402) full signed token forensic report: buy + sell-back, honeypot, hidden taxes. Input: token, chain."

    def _run(self, token: str, chain: str = "base") -> str:
        body = {"chain": chain, "token": token}
        return self._paid("/v1/token-verdict", body, "0.01", lambda c: c.token_verdict(token=token, chain=chain))


class TxGuardPaidBatchTokenReportTool(_PaidBase):
    name: str = "txguard_paid_batch_token_report"
    description: str = "Paid (0.03 USDC on Base via x402) batch forensic report for 1-5 tokens. Input: items = list of {chain, token}."

    def _run(self, items: Union[List[Dict[str, Any]], str]) -> str:
        try:
            parsed = json.loads(items) if isinstance(items, str) else items
        except ValueError:
            return _error()
        if not isinstance(parsed, list) or not 1 <= len(parsed) <= 5:
            return _error()
        return self._paid("/v1/batch-token-verdict", {"items": parsed}, "0.03", lambda c: c.batch_token_verdict(parsed))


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
