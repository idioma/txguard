"""Zero-dependency TxGuard Python 3 SDK (standard library only).

Docs: https://txguard.aiutino-sfida.workers.dev/llms.txt
Source: https://github.com/idioma/txguard
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Union

DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev"


class TxGuardBlockedError(RuntimeError):
    """Raised by guard_or_raise when TxGuard returns BLOCK (or WARN if configured)."""

    def __init__(self, result: Dict[str, Any]) -> None:
        codes = ", ".join(result.get("reasonCodes") or [])
        super().__init__(f"TxGuard {result.get('verdict', 'BLOCK')}: {codes}")
        self.verdict: str = str(result.get("verdict", "BLOCK"))
        self.reason_codes = list(result.get("reasonCodes") or [])
        self.result = result


class TxGuardClient:
    def __init__(self, base_url: str = DEFAULT_BASE_URL, timeout: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        req_headers = {"accept": "application/json", "user-agent": "txguard-py/1.7.3"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(self.base_url + path, headers=req_headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except Exception:
                data = {"error": raw or f"HTTP {exc.code}"}
            raise RuntimeError(f"TxGuard HTTP {exc.code}: {data.get('error', raw)}") from exc

    def _post(self, path: str, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        req_headers = {"content-type": "application/json", "user-agent": "txguard-py/1.7.3"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            self.base_url + path,
            data=json.dumps(body).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except Exception:
                data = {"error": raw or f"HTTP {exc.code}"}
            raise RuntimeError(f"TxGuard HTTP {exc.code}: {data.get('error', raw)}") from exc

    def get_health(self) -> Dict[str, Any]:
        return self._get("/health")

    def get_info(self) -> Dict[str, Any]:
        return self._get("/v1/info")

    def check_token(self, token: str, chain: str = "base", amount_native: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"chain": chain, "token": token}
        if amount_native is not None:
            payload["amountNative"] = str(amount_native)
        return self._post("/v1/token-check", payload)

    def check_tx(self, from_addr: str, to: str, chain: str = "base", data: str = "0x", value: str = "0") -> Dict[str, Any]:
        return self._post("/v1/verdict", {"chain": chain, "from": from_addr, "to": to, "data": data, "value": str(value)})

    def check_typed_data(
        self,
        typed_data: Dict[str, Any],
        chain: Optional[str] = None,
        signer: Optional[str] = None,
        expected_spender: Optional[str] = None,
        expected_amount: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"typedData": typed_data}
        if chain is not None:
            payload["chain"] = chain
        if signer is not None:
            payload["signer"] = signer
        if expected_spender is not None:
            payload["expectedSpender"] = expected_spender
        if expected_amount is not None:
            payload["expectedAmount"] = str(expected_amount)
        return self._post("/v1/typed-data-check", payload)

    def check_x402(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._post("/v1/x402-check", payload)

    def check_address(self, address: str, chain: str = "base") -> Dict[str, Any]:
        return self._post("/v1/address-check", {"chain": chain, "address": address})

    def guard_wallet(
        self,
        from_addr: str,
        to: str,
        chain: str = "base",
        data: str = "0x",
        value: str = "0",
        token: Optional[str] = None,
        preset: Optional[str] = None,
        policy: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"chain": chain, "tx": {"from": from_addr, "to": to, "data": data, "value": str(value)}}
        if token is not None:
            payload["token"] = token
        if preset is not None:
            payload["preset"] = preset
        if policy is not None:
            payload["policy"] = policy
        return self._post("/v1/guard", payload)

    def batch_guard_wallet(
        self,
        txs: List[Dict[str, Any]],
        preset: Optional[str] = None,
        policy: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"txs": txs}
        if preset is not None:
            payload["preset"] = preset
        if policy is not None:
            payload["policy"] = policy
        return self._post("/v1/batch-guard", payload)

    @staticmethod
    def guard_or_raise(result: Dict[str, Any], block_on_warn: bool = False) -> Dict[str, Any]:
        verdict = result.get("verdict")
        if verdict == "BLOCK" or (block_on_warn and verdict == "WARN"):
            raise TxGuardBlockedError(result)
        return result

    def escalate_report(self, free_result: Dict[str, Any], payload: Dict[str, Any], payment_signature: str) -> Dict[str, Any]:
        """Escalate a free verdict to its paid x402 forensic report using free_result['upgrade']['endpoint']."""
        ep = (free_result.get("upgrade") or {}).get("endpoint")
        if not ep:
            raise ValueError("No upgrade.endpoint present on TxGuard response")
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(ep, data=data, headers={"content-type": "application/json", "PAYMENT-SIGNATURE": payment_signature, "user-agent": "txguard-py/1.8"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
