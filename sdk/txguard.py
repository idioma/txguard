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
    def __init__(self, base_url: str = DEFAULT_BASE_URL, timeout: float = 20.0, paid_post: Optional[Any] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.paid_post = paid_post

    def _get(self, path: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        req_headers = {"accept": "application/json", "user-agent": "txguard-py/2.19.0"}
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
        req_headers = {"content-type": "application/json", "user-agent": "txguard-py/2.1.8"}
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

    def get_pricing(self) -> Dict[str, Any]:
        return self._get("/v1/pricing")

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


    def _post_paid(
        self,
        path: str,
        payload: Dict[str, Any],
        paid_post: Optional[Any] = None,
        payment: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        req_headers: Dict[str, str] = dict(headers or {})
        if payment is not None:
            req_headers["PAYMENT-SIGNATURE"] = payment(path, payload) if callable(payment) else str(payment)
        handler = paid_post or self.paid_post
        if handler is not None:
            return handler(f"{self.base_url}{path}", payload, req_headers)
        return self._post(path, payload, req_headers)

    def preflight_report(self, payload: Dict[str, Any], paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        return self._post_paid("/v1/preflight", payload, paid_post=paid_post, payment=payment)

    def token_verdict(self, token: str, chain: str = "base", amount_native: Optional[str] = None, paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"chain": chain, "token": token}
        if amount_native is not None:
            payload["amountNative"] = str(amount_native)
        return self._post_paid("/v1/token-verdict", payload, paid_post=paid_post, payment=payment)

    def batch_token_verdict(self, items: List[Dict[str, Any]], paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        return self._post_paid("/v1/batch-token-verdict", {"items": items}, paid_post=paid_post, payment=payment)

    def address_report(self, address: str, chain: str = "base", paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        return self._post_paid("/v1/address-report", {"chain": chain, "address": address}, paid_post=paid_post, payment=payment)

    def typed_data_report(self, payload: Dict[str, Any], paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        return self._post_paid("/v1/typed-data-report", payload, paid_post=paid_post, payment=payment)

    def guard_report(self, payload: Dict[str, Any], paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        return self._post_paid("/v1/guard-report", payload, paid_post=paid_post, payment=payment)

    def batch_guard_report(self, txs: List[Dict[str, Any]], preset: Optional[str] = None, policy: Optional[Dict[str, Any]] = None, paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"txs": txs}
        if preset is not None:
            payload["preset"] = preset
        if policy is not None:
            payload["policy"] = policy
        return self._post_paid("/v1/batch-guard-report", payload, paid_post=paid_post, payment=payment)

    def x402_report(self, payload: Dict[str, Any], paid_post: Optional[Any] = None, payment: Optional[Any] = None) -> Dict[str, Any]:
        return self._post_paid("/v1/x402-report", payload, paid_post=paid_post, payment=payment)

    def guard_and_escalate(
        self,
        input: Dict[str, Any],
        kind: str = "tx",
        escalate_threshold: int = 101,
        paid_post: Optional[Any] = None,
        payment: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Run the free check, then escalate to the paid x402 endpoint when verdict != ALLOW (or score >= threshold).

        paid_post(endpoint, body, headers) -> dict  is your x402-capable POST handler; or pass payment
        (a PAYMENT-SIGNATURE header string or callable(upgrade, input) -> str) to use the built-in POST.
        """
        if kind == "token":
            free = self._post("/v1/token-check", input)
        elif kind == "address":
            free = self._post("/v1/address-check", input)
        elif kind == "typed-data":
            free = self._post("/v1/typed-data-check", input)
        elif kind == "guard":
            free = self._post("/v1/guard", input)
        elif kind == "batch-guard":
            free = self._post("/v1/batch-guard", input)
        else:
            free = self._post("/v1/verdict", input)
        score = free.get("riskScore", free.get("score", 0)) or 0
        needs = free.get("verdict") != "ALLOW" or score >= escalate_threshold
        endpoint = (free.get("upgrade") or {}).get("endpoint")
        eff_paid = paid_post or self.paid_post
        if not needs or not endpoint or (eff_paid is None and payment is None):
            return {"escalated": False, "free": free, "result": free, "verdict": free.get("verdict"), "verdictHash": free.get("verdictHash")}
        headers: Dict[str, str] = {}
        if payment is not None:
            headers["PAYMENT-SIGNATURE"] = payment(free.get("upgrade"), input) if callable(payment) else str(payment)
        if eff_paid is not None:
            paid = eff_paid(endpoint, input, headers)
        else:
            path = endpoint[len(self.base_url):] if endpoint.startswith(self.base_url) else endpoint
            paid = self._post(path, input, headers)
        return {"escalated": True, "free": free, "paid": paid, "result": paid, "verdict": paid.get("verdict"), "verdictHash": paid.get("verdictHash")}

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
        req = urllib.request.Request(ep, data=data, headers={"content-type": "application/json", "PAYMENT-SIGNATURE": payment_signature, "user-agent": "txguard-py/2.1.8"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
