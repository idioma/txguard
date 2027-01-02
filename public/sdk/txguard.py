"""Zero-dependency TxGuard Python 3 SDK (standard library only).

Includes:
- guard_account(account, ...): 1-line pre-sign firewall wrapper for eth_account LocalAccount (web3.py / coinbase-agentkit)
- guard_x402_request(paid_request_fn, ...): 1-line x402 merchant firewall before signing EIP-3009 USDC transfers
- client.openai_tools() & client.handle_tool_call(name, raw_args): OpenAI / xAI / Anthropic function-calling adapters

Docs: https://txguard.app/llms.txt
Source: https://github.com/idioma/txguard
"""
from __future__ import annotations

import base64
import json
import math
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from decimal import Decimal
from urllib.parse import urlsplit
from typing import Any, Callable, Dict, List, Optional, Union

DEFAULT_BASE_URL = "https://txguard.app"
USER_AGENT = "txguard-py/2.52.10"

CHAIN_ID_MAP: Dict[int, str] = {
    1: "ethereum",
    10: "optimism",
    56: "bsc",
    100: "gnosis",
    130: "unichain",
    137: "polygon",
    8453: "base",
    42161: "arbitrum",
    43114: "avalanche",
    324: "zksync",
    59144: "linea",
    534352: "scroll",
}


class TxGuardBlockedError(RuntimeError):
    """Raised when TxGuard returns BLOCK (or WARN if configured)."""

    def __init__(self, result: Dict[str, Any]) -> None:
        codes = ", ".join(result.get("reasonCodes") or [])
        super().__init__(f"TxGuard {result.get('verdict', 'BLOCK')}: {codes}")
        self.verdict: str = str(result.get("verdict", "BLOCK"))
        self.reason_codes: List[str] = list(result.get("reasonCodes") or [])
        self.remediation: Optional[Dict[str, Any]] = result.get("remediation")
        self.result: Dict[str, Any] = result


TXGUARD_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
TXGUARD_HOSTED_PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60"
_PASS_PATHS = ("/v1/credit-pass", "/v1/starter-pass")
_PAID_PATHS = frozenset((
    "/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/address-report",
    "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report", "/v1/x402-report",
    "/v1/pump-check", "/v1/address-screen", "/v1/safe-swap", "/v1/wallet-audit",
) + _PASS_PATHS)


class TxGuardPaymentError(RuntimeError):
    """A payment was refused locally or could not be completed."""

    def __init__(self, message: str, code: str = "PAYMENT_REJECTED", status: Optional[int] = None, data: Optional[Any] = None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.data = data


def _usdc_units(value: Union[str, int, float, Decimal], name: str) -> int:
    if isinstance(value, bool):
        raise TxGuardPaymentError(f"{name} must be a non-negative USDC amount", "INVALID_PAYMENT_CONFIG")
    s = str(value).strip()
    if not re.fullmatch(r"(0|[1-9][0-9]*)(\.[0-9]{1,6})?", s):
        raise TxGuardPaymentError(f"{name} must be a non-negative USDC amount with at most 6 decimals", "INVALID_PAYMENT_CONFIG")
    return int(Decimal(s) * 1000000)


def _format_usdc(units: int) -> str:
    whole, frac = divmod(units, 1000000)
    return f"{whole}.{frac:06d}".rstrip("0").rstrip(".") if frac else str(whole)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _encode_payment(obj: Any) -> str:
    return base64.b64encode(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).decode("ascii")


class TxGuardX402:
    """Budget-limited Base USDC x402 v1/v2 payments using an eth_account LocalAccount.

    Only eth-account is required, and it is imported only when the account signs.
    Every signed authorization counts toward max_total_usdc, including requests
    whose settlement outcome is unknown. Signed requests are never retried.
    """

    def __init__(self, signer: Any, base_url: str = DEFAULT_BASE_URL, max_per_call_usdc: Union[str, int, float, Decimal] = "0.10",
                 max_total_usdc: Union[str, int, float, Decimal] = "1.00", pay_to: Optional[str] = None,
                 timeout: float = 30.0, x402_version: int = 2,
                 on_payment: Optional[Callable[[Dict[str, Any]], Any]] = None):
        base_url = base_url.rstrip("/")
        u = urlsplit(base_url)
        local = u.hostname in ("localhost", "127.0.0.1", "::1")
        if not u.hostname or not (u.scheme == "https" or (u.scheme == "http" and local)):
            raise TxGuardPaymentError("TxGuard payments require HTTPS (HTTP is allowed only for localhost)", "INSECURE_URL")
        if u.username or u.password or u.query or u.fragment:
            raise TxGuardPaymentError("Invalid TxGuard base URL", "INVALID_PAYMENT_CONFIG")
        hosted = u.netloc.lower() in ("txguard.app", "api.txguard.app", "txguard.aiutino-sfida.workers.dev")
        recipient = pay_to or (TXGUARD_HOSTED_PAY_TO if hosted else None)
        if not recipient or not re.fullmatch(r"0x[0-9a-fA-F]{40}", str(recipient)):
            raise TxGuardPaymentError("A self-hosted TxGuard instance requires an explicit pay_to address", "INVALID_PAYMENT_CONFIG")
        if hosted and str(recipient).lower() != TXGUARD_HOSTED_PAY_TO.lower():
            raise TxGuardPaymentError("The hosted TxGuard service has a pinned payment recipient", "INVALID_PAYMENT_CONFIG")
        address = getattr(signer, "address", None)
        if isinstance(signer, (str, bytes)) or not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
            raise TxGuardPaymentError("signer must be an eth_account account, for example Account.from_key(...)", "INVALID_PAYMENT_CONFIG")
        if x402_version not in (1, 2) or isinstance(x402_version, bool):
            raise TxGuardPaymentError("x402_version must be 1 or 2", "INVALID_PAYMENT_CONFIG")
        self.signer = signer
        self.address = address
        self.base_url = base_url
        self.pay_to = str(recipient)
        self.max_per_call = _usdc_units(max_per_call_usdc, "max_per_call_usdc")
        self.max_total = _usdc_units(max_total_usdc, "max_total_usdc")
        self.timeout = timeout
        self.x402_version = x402_version
        self.on_payment = on_payment
        self.authorized = 0
        self.signed_payments = 0
        self.last_settlement: Optional[Dict[str, Any]] = None
        self._lock = threading.RLock()
        self._opener = urllib.request.build_opener(_NoRedirect())

    def get_spending(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "authorizedUsdc": _format_usdc(self.authorized),
                "maxPerCallUsdc": _format_usdc(self.max_per_call),
                "maxTotalUsdc": _format_usdc(self.max_total),
                "remainingUsdc": _format_usdc(self.max_total - self.authorized),
                "signedPayments": self.signed_payments,
            }

    def create_payment(self, headers: Any, body: Any, path: str) -> Dict[str, str]:
        if path not in _PAID_PATHS:
            raise TxGuardPaymentError("Refusing to pay for an unknown TxGuard endpoint")
        expected = self.base_url + path
        resource = None
        extensions = None
        if self.x402_version == 2:
            raw_header = headers.get("PAYMENT-REQUIRED") if headers is not None else None
            required = None
            if raw_header:
                try:
                    h = str(raw_header)
                    required = json.loads(base64.b64decode(h + "=" * (-len(h) % 4), altchars=b"-_").decode("utf-8"))
                except Exception as exc:
                    raise TxGuardPaymentError("Invalid PAYMENT-REQUIRED header") from exc
            elif isinstance(body, dict):
                required = body.get("paymentRequired")
            if not isinstance(required, dict) or required.get("x402Version") != 2:
                raise TxGuardPaymentError("TxGuard returned no valid x402 v2 payment requirements")
            resource = required.get("resource")
            if not isinstance(resource, dict) or resource.get("url") != expected:
                raise TxGuardPaymentError("Payment requirements refer to a different resource")
            extensions = required.get("extensions")
            amount_key, network = "amount", "eip155:8453"
        else:
            required = body
            if not isinstance(required, dict) or required.get("x402Version") != 1:
                raise TxGuardPaymentError("TxGuard returned no valid x402 v1 payment requirements")
            amount_key, network = "maxAmountRequired", "base"
        accepts = required.get("accepts")
        if not isinstance(accepts, list):
            raise TxGuardPaymentError("TxGuard returned no payment options")
        a = next((x for x in accepts if isinstance(x, dict) and x.get("scheme") == "exact" and x.get("network") == network), None)
        if a is None:
            raise TxGuardPaymentError("No exact x402 payment option on Base")
        if self.x402_version == 1 and a.get("resource") != expected:
            raise TxGuardPaymentError("Payment requirements refer to a different resource")
        if str(a.get("asset") or "").lower() != TXGUARD_BASE_USDC.lower():
            raise TxGuardPaymentError("Refusing payment in an asset other than Base USDC")
        if str(a.get("payTo") or "").lower() != self.pay_to.lower():
            raise TxGuardPaymentError("Refusing payment: unexpected TxGuard payment recipient")
        if self.address.lower() == str(a["payTo"]).lower():
            raise TxGuardPaymentError("The payment wallet must differ from the TxGuard recipient; use a separate agent wallet", "SELF_SEND_NOT_ALLOWED")
        extra = a.get("extra")
        if not isinstance(extra, dict) or extra.get("name") != "USD Coin" or extra.get("version") != "2" or extra.get("assetTransferMethod") not in (None, "", "eip3009"):
            raise TxGuardPaymentError("Unsupported USDC payment domain")
        raw_amount = a.get(amount_key)
        if isinstance(raw_amount, bool) or not re.fullmatch(r"[0-9]{1,30}", str(raw_amount if raw_amount is not None else "")):
            raise TxGuardPaymentError("Invalid payment amount")
        amount = int(raw_amount)
        if amount <= 0:
            raise TxGuardPaymentError("Invalid payment amount")
        try:
            timeout = float(a.get("maxTimeoutSeconds"))
        except (TypeError, ValueError):
            timeout = 0
        if not math.isfinite(timeout) or timeout < 1:
            raise TxGuardPaymentError("Invalid payment timeout")
        with self._lock:
            if amount > self.max_per_call:
                raise TxGuardPaymentError(f"TxGuard payment of {_format_usdc(amount)} USDC exceeds max_per_call_usdc {_format_usdc(self.max_per_call)}", "PAYMENT_LIMIT_EXCEEDED")
            if self.authorized + amount > self.max_total:
                raise TxGuardPaymentError(f"TxGuard payment would exceed max_total_usdc {_format_usdc(self.max_total)}", "PAYMENT_LIMIT_EXCEEDED")
            try:
                from eth_account.messages import encode_typed_data
            except ImportError as exc:
                raise TxGuardPaymentError("Install eth-account to pay with this Python client: pip install eth-account", "MISSING_DEPENDENCY") from exc
            now = int(time.time())
            authorization = {
                "from": self.address,
                "to": a["payTo"],
                "value": str(amount),
                "validAfter": str(now - 60),
                "validBefore": str(now + int(min(timeout, 300))),
                "nonce": "0x" + secrets.token_hex(32),
            }
            typed = {
                "types": {
                    "EIP712Domain": [
                        {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                        {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"},
                    ],
                    "TransferWithAuthorization": [
                        {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
                        {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
                        {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"},
                    ],
                },
                "primaryType": "TransferWithAuthorization",
                "domain": {"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": TXGUARD_BASE_USDC},
                "message": {
                    **authorization,
                    "value": amount,
                    "validAfter": int(authorization["validAfter"]),
                    "validBefore": int(authorization["validBefore"]),
                },
            }
            signed = self.signer.sign_message(encode_typed_data(full_message=typed))
            signature = getattr(signed, "signature", None)
            if signature is None and isinstance(signed, dict):
                signature = signed.get("signature")
            if isinstance(signature, (bytes, bytearray)):
                signature = "0x" + bytes(signature).hex()
            if not isinstance(signature, str) or not re.fullmatch(r"0x[0-9a-fA-F]{130}", signature):
                raise TxGuardPaymentError("Signer did not return a 65-byte signature")
            if self.x402_version == 2:
                payload: Dict[str, Any] = {
                    "x402Version": 2, "resource": resource, "accepted": a,
                    "payload": {"signature": signature, "authorization": authorization},
                }
                if extensions:
                    payload["extensions"] = extensions
                header_name = "PAYMENT-SIGNATURE"
            else:
                payload = {
                    "x402Version": 1, "scheme": "exact", "network": "base",
                    "payload": {"signature": signature, "authorization": authorization},
                }
                header_name = "X-PAYMENT"
            self.authorized += amount
            self.signed_payments += 1
            event = {"path": path, "amountUsdc": _format_usdc(amount), "totalAuthorizedUsdc": _format_usdc(self.authorized), "x402Version": self.x402_version}
        if self.on_payment:
            try:
                self.on_payment(event)
            except Exception:
                pass
        return {header_name: _encode_payment(payload)}

    def _request(self, path: str, data: bytes, headers: Dict[str, str]):
        h = {"content-type": "application/json", "accept": "application/json", "user-agent": USER_AGENT}
        h.update(headers)
        req = urllib.request.Request(self.base_url + path, data=data, headers=h, method="POST")
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status, resp_headers, raw = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            status, resp_headers, raw = exc.code, exc.headers, exc.read()
        text = raw.decode("utf-8", errors="replace")
        try:
            decoded = json.loads(text)
        except Exception:
            decoded = {"error": text or f"HTTP {status}"}
        return status, resp_headers, decoded

    @staticmethod
    def _raise(status: int, data: Any) -> None:
        msg = data.get("error", data) if isinstance(data, dict) else data
        raise TxGuardPaymentError(f"TxGuard HTTP {status}: {msg}", "HTTP_ERROR", status, data)

    def credit_post(self, path: str, payload: Dict[str, Any], key: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if path not in _PAID_PATHS or path in _PASS_PATHS:
            raise TxGuardPaymentError("Refusing to send credit key to an unknown paid report endpoint")
        h = {**(headers or {}), "X-TxGuard-Key": key}
        status, _, data = self._request(path, json.dumps(payload).encode("utf-8"), h)
        if not 200 <= status < 300:
            self._raise(status, data)
        return data

    def __call__(self, url: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        if not isinstance(url, str) or not url.startswith(self.base_url + "/"):
            raise TxGuardPaymentError("Refusing to pay a different TxGuard service")
        path = url[len(self.base_url):]
        if path not in _PAID_PATHS:
            raise TxGuardPaymentError("Refusing to pay for an unknown TxGuard endpoint")
        data = json.dumps(payload).encode("utf-8")
        h = dict(headers or {})
        status, resp_headers, result = self._request(path, data, h)
        if 200 <= status < 300:
            return result
        if status != 402:
            self._raise(status, result)
        if any(k.lower() in ("payment-signature", "x-payment", "x-txguard-key", "authorization") for k in h):
            self._raise(status, result)
        h.update(self.create_payment(resp_headers, result, path))
        try:
            status, resp_headers, result = self._request(path, data, h)
        except Exception as exc:
            raise TxGuardPaymentError(
                "The signed payment request did not return a response. Its outcome is unknown; the payment was not retried and remains counted against the budget.",
                "PAYMENT_OUTCOME_UNKNOWN",
            ) from exc
        settlement = (resp_headers.get("PAYMENT-RESPONSE") or resp_headers.get("X-PAYMENT-RESPONSE")) if resp_headers is not None else None
        if settlement:
            try:
                self.last_settlement = json.loads(base64.b64decode(settlement + "=" * (-len(settlement) % 4), altchars=b"-_").decode("utf-8"))
            except Exception:
                pass
        if not 200 <= status < 300:
            self._raise(status, result)
        return result


class TxGuardClient:
    def __init__(self, base_url: str = DEFAULT_BASE_URL, timeout: float = 20.0, paid_post: Optional[Any] = None, api_key: Optional[str] = None,
                 *, signer: Optional[Any] = None, max_per_call_usdc: Union[str, int, float, Decimal] = "0.10",
                 max_total_usdc: Union[str, int, float, Decimal] = "1.00", pay_to: Optional[str] = None,
                 prepaid: Optional[str] = None, on_credit_pass: Optional[Callable[[Dict[str, Any]], Any]] = None,
                 on_payment: Optional[Callable[[Dict[str, Any]], Any]] = None, x402_version: int = 2) -> None:
        """Create a client. Pass signer (eth_account LocalAccount) to enable budgeted Base USDC payments.

        prepaid="starter" buys a 0.10 USDC Starter Pass on the first paid report and reuses its credits.
        """
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.paid_post = paid_post
        self.api_key = api_key
        self.x402: Optional[TxGuardX402] = None
        self.prepaid = prepaid or None
        self.on_credit_pass = on_credit_pass
        self._prepaid_lock = threading.RLock()
        self._prepaid_blocked = False
        if signer is not None:
            if paid_post is not None:
                raise ValueError("TxGuard: provide either signer or paid_post, not both")
            if type(signer).__name__ == "_GuardedAccount":
                signer = signer._account
            self.x402 = TxGuardX402(signer, base_url=self.base_url, max_per_call_usdc=max_per_call_usdc,
                                    max_total_usdc=max_total_usdc, pay_to=pay_to, timeout=timeout,
                                    x402_version=x402_version, on_payment=on_payment)
            self.paid_post = self.x402
        elif prepaid:
            raise ValueError("TxGuard: prepaid requires a signer")
        if self.prepaid not in (None, "starter"):
            raise ValueError('TxGuard: prepaid must be "starter"')

    def get_spending(self) -> Optional[Dict[str, Any]]:
        """Return the USDC budget authorized by this client, or None if no signer is configured."""
        return self.x402.get_spending() if self.x402 else None

    def _remember_pass(self, result: Dict[str, Any]) -> str:
        if not isinstance(result, dict) or not result.get("apiKey") or result.get("ok") is False:
            self._prepaid_blocked = True
            raise TxGuardPaymentError("Credit Pass purchase did not return a usable key; automatic purchases stopped.", "CREDIT_PURCHASE_FAILED")
        self.api_key = result["apiKey"]
        if self.on_credit_pass:
            try:
                self.on_credit_pass(result)
            except Exception as exc:
                self._prepaid_blocked = True
                raise TxGuardPaymentError("Credit Pass was purchased and is active on this client, but on_credit_pass failed. Save client.api_key; automatic purchases stopped.", "CREDIT_PERSISTENCE_FAILED") from exc
        return str(self.api_key)

    def _auto_pass(self, existing: Optional[str] = None) -> str:
        if self._prepaid_blocked:
            raise TxGuardPaymentError("Automatic Credit Pass purchases are stopped after a previous uncertain purchase.", "CREDIT_PURCHASE_FAILED")
        body: Dict[str, Any] = {"label": "txguard-python-sdk"}
        if existing:
            body["existingKey"] = existing
        assert self.x402 is not None
        before = self.x402.signed_payments
        try:
            result = self.x402(self.base_url + "/v1/starter-pass", body, {})
        except Exception as exc:
            if self.x402.signed_payments != before:
                status = getattr(exc, "status", None)
                data = getattr(exc, "data", None)
                definitely_unpaid = isinstance(data, dict) and data.get("charged") is False
                if not definitely_unpaid and not (status is not None and 400 <= status < 500):
                    self._prepaid_blocked = True
            raise
        return self._remember_pass(result)

    def _builtin_paid(self, path: str, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        assert self.x402 is not None
        h = dict(headers or {})
        if path not in _PAID_PATHS:
            raise TxGuardPaymentError("Unknown paid TxGuard endpoint")
        explicit = any(k.lower() in ("payment-signature", "x-payment", "x-txguard-key", "authorization") for k in h)
        if explicit:
            key = next((v for k, v in h.items() if k.lower() == "x-txguard-key"), None)
            if key and not any(k.lower() in ("payment-signature", "x-payment") for k in h):
                return self.x402.credit_post(path, payload, key, {k: v for k, v in h.items() if k.lower() != "x-txguard-key"})
            return self.x402(self.base_url + path, payload, h)
        if path in _PASS_PATHS:
            return self.x402(self.base_url + path, payload, h)
        if not self.prepaid:
            if self.api_key:
                return self.x402.credit_post(path, payload, self.api_key, h)
            return self.x402(self.base_url + path, payload, h)
        # Serialize prepaid calls within this client so only one pass is purchased.
        with self._prepaid_lock:
            key = self.api_key or self._auto_pass()
            try:
                return self.x402.credit_post(path, payload, key, h)
            except TxGuardPaymentError as exc:
                data = exc.data if isinstance(exc.data, dict) else {}
                msg = str(data.get("error", ""))
                if exc.status != 402 or not re.match(r"^(insufficient credits|invalid or expired TxGuard credit key)", msg, re.I):
                    raise
                key = self._auto_pass(existing=key if msg.lower().startswith("insufficient credits") else None)
                return self.x402.credit_post(path, payload, key, h)

    def _get(self, path: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        req_headers = {"accept": "application/json", "user-agent": USER_AGENT}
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
        req_headers = {"content-type": "application/json", "user-agent": USER_AGENT}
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

    def get_x402_quickstart(self) -> Dict[str, Any]:
        return self._get("/v1/x402-quickstart")

    def credit_balance(self, api_key: Optional[str] = None) -> Dict[str, Any]:
        key = api_key or self.api_key
        if not key:
            raise ValueError("credit_balance requires api_key (txg_...)")
        return self._get("/v1/credit-balance", headers={"X-TxGuard-Key": key})

    def wallet_audit(
        self,
        address: str,
        chain: str = "base",
        chains: Optional[List[str]] = None,
        tokens: Optional[List[str]] = None,
        spenders: Optional[List[str]] = None,
        nft_collections: Optional[List[str]] = None,
        api_key: Optional[str] = None,
        payment: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"address": address, "chain": chain}
        if chains is not None:
            payload["chains"] = chains
        if tokens is not None:
            payload["tokens"] = tokens
        if spenders is not None:
            payload["spenders"] = spenders
        if nft_collections is not None:
            payload["nftCollections"] = nft_collections
        headers: Dict[str, str] = {}
        key = api_key or self.api_key
        if self.x402 is not None:
            h = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key} if api_key else {})
            return self._builtin_paid("/v1/wallet-audit", payload, h)
        if payment:
            headers["PAYMENT-SIGNATURE"] = payment
        elif key:
            headers["X-TxGuard-Key"] = key
        if self.paid_post is not None and not key:
            return self.paid_post(self.base_url + "/v1/wallet-audit", payload)
        return self._post("/v1/wallet-audit", payload, headers=headers)

    def pump_check(self, token: str, chain: str = "base", payment: Optional[str] = None, api_key: Optional[str] = None) -> Dict[str, Any]:
        """Paid ($0.005 USDC / 1 credit): fast memecoin honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen."""
        if self.x402 is not None:
            h = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key} if api_key else {})
            return self._builtin_paid("/v1/pump-check", {"chain": chain, "token": token}, h)
        headers = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key or self.api_key} if (api_key or self.api_key) else {}); return self._post("/v1/pump-check", {"chain": chain, "token": token}, headers=headers) if (payment or api_key or self.api_key or self.paid_post is None) else self.paid_post(self.base_url + "/v1/pump-check", {"chain": chain, "token": token})

    def address_screen(self, address: str, chain: str = "base", payment: Optional[str] = None, api_key: Optional[str] = None) -> Dict[str, Any]:
        """Paid ($0.005 USDC / 1 credit): fast sanctions, phishing, drainer, mixer & protocol counterparty screen."""
        if self.x402 is not None:
            h = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key} if api_key else {})
            return self._builtin_paid("/v1/address-screen", {"chain": chain, "address": address}, h)
        headers = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key or self.api_key} if (api_key or self.api_key) else {}); return self._post("/v1/address-screen", {"chain": chain, "address": address}, headers=headers) if (payment or api_key or self.api_key or self.paid_post is None) else self.paid_post(self.base_url + "/v1/address-screen", {"chain": chain, "address": address})

    def safe_swap(
        self,
        token_in: str,
        token_out: str,
        amount_in: str,
        sender: str,
        chain: str = "base",
        recipient: Optional[str] = None,
        slippage_bps: int = 50,
        max_sell_tax_pct: float = 10.0,
        payment: Optional[str] = None,
        api_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Paid ($0.015 USDC / 2 credits + 0.15% SwapRail fee): atomic tokenOut safety + SwapRail calldata + eth_simulateV1 preflight (omits unsignedTx on BLOCK)."""
        payload: Dict[str, Any] = {
            "chain": chain,
            "tokenIn": token_in,
            "tokenOut": token_out,
            "amountIn": str(amount_in),
            "sender": sender,
            "slippageBps": slippage_bps,
            "maxSellTaxPct": max_sell_tax_pct,
        }
        if recipient is not None:
            payload["recipient"] = recipient
        if self.x402 is not None:
            h = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key} if api_key else {})
            return self._builtin_paid("/v1/safe-swap", payload, h)
        headers = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key or self.api_key} if (api_key or self.api_key) else {}); return self._post("/v1/safe-swap", payload, headers=headers) if (payment or api_key or self.api_key or self.paid_post is None) else self.paid_post(self.base_url + "/v1/safe-swap", payload)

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
        if self.x402 is not None and paid_post is None:
            return self._builtin_paid(path, payload, req_headers)
        has_payment = any(k.lower() in ("payment-signature", "x-payment", "x-txguard-key", "authorization") for k in req_headers)
        if self.api_key and not has_payment and paid_post is None and path not in ("/v1/credit-pass", "/v1/starter-pass"):
            req_headers["X-TxGuard-Key"] = self.api_key
            return self._post(path, payload, req_headers)
        handler = paid_post or self.paid_post
        if handler is not None:
            return handler(f"{self.base_url}{path}", payload, req_headers)
        return self._post(path, payload, req_headers)

    def buy_starter_pass(self, label: Optional[str] = None, existing_key: Optional[str] = None,
                         paid_post: Optional[Any] = None, payment: Optional[Any] = None, use: bool = True) -> Dict[str, Any]:
        '''Buy or top up 12 prepaid credits for 0.10 USDC (90-day TTL).'''
        return self._buy_pass("/v1/starter-pass", label, existing_key, paid_post, payment, use)

    def buy_credit_pass(self, label: Optional[str] = None, existing_key: Optional[str] = None,
                        paid_post: Optional[Any] = None, payment: Optional[Any] = None, use: bool = True) -> Dict[str, Any]:
        '''Buy or top up 150 prepaid credits for 1.00 USDC (90-day TTL).'''
        return self._buy_pass("/v1/credit-pass", label, existing_key, paid_post, payment, use)

    def _buy_pass(self, path, label, existing_key, paid_post, payment, use):
        payload: Dict[str, Any] = {}
        if label is not None:
            payload["label"] = label
        if existing_key is not None:
            payload["existingKey"] = existing_key
        result = self._post_paid(path, payload, paid_post=paid_post, payment=payment)
        if use and self.x402 is not None and isinstance(result, dict) and result.get("apiKey"):
            self._remember_pass(result)
        elif use and isinstance(result, dict) and result.get("apiKey"):
            self.api_key = result["apiKey"]
        return result

    def _credit_path(self, endpoint: str) -> str:
        allowed = {
            "/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/address-report",
            "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report", "/v1/x402-report",
            "/v1/pump-check", "/v1/address-screen", "/v1/safe-swap", "/v1/wallet-audit",
        }
        if not isinstance(endpoint, str) or not endpoint.startswith(self.base_url + "/"):
            raise ValueError("TxGuard: refusing to send credit key to a different endpoint")
        path = endpoint[len(self.base_url):]
        if path not in allowed:
            raise ValueError("TxGuard: unknown paid report endpoint")
        return path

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
        """Run the free check, then escalate to the paid x402 endpoint when verdict != ALLOW (or score >= threshold)."""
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
        if not needs or not endpoint or (eff_paid is None and payment is None and not self.api_key):
            return {"escalated": False, "free": free, "result": free, "verdict": free.get("verdict"), "verdictHash": free.get("verdictHash")}
        headers: Dict[str, str] = {}
        if payment is not None:
            headers["PAYMENT-SIGNATURE"] = payment(free.get("upgrade"), input) if callable(payment) else str(payment)
        if self.x402 is not None and paid_post is None:
            upgrade = free.get("upgrade") or {}
            paid_body = upgrade.get("body") if isinstance(upgrade.get("body"), dict) else input
            paid = self._builtin_paid(self._credit_path(endpoint), paid_body, headers)
            return {"escalated": True, "free": free, "paid": paid, "result": paid, "verdict": paid.get("verdict"), "verdictHash": paid.get("verdictHash")}
        if self.api_key and payment is None and paid_post is None:
            paid = self._post(self._credit_path(endpoint), input, {"X-TxGuard-Key": self.api_key})
        elif eff_paid is not None:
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

    def escalate_report(self, free_result: Dict[str, Any], payload: Dict[str, Any], payment_signature: Optional[str] = None) -> Dict[str, Any]:
        """Escalate a free verdict to its paid x402 forensic report using free_result['upgrade']['endpoint']."""
        ep = (free_result.get("upgrade") or {}).get("endpoint")
        if not ep:
            raise ValueError("No upgrade.endpoint present on TxGuard response")
        if payment_signature is None:
            if not self.api_key and self.paid_post is None:
                raise ValueError("escalate_report requires payment_signature, api_key, or paid_post")
            return self._post_paid(self._credit_path(ep), payload)
        if self.x402 is not None:
            return self._builtin_paid(self._credit_path(ep), payload, {"PAYMENT-SIGNATURE": payment_signature})
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(ep, data=data, headers={"content-type": "application/json", "PAYMENT-SIGNATURE": payment_signature, "user-agent": USER_AGENT}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def openai_tools(self, include_paid: bool = True) -> List[Dict[str, Any]]:
        """Return OpenAI / xAI / Anthropic-compatible function-calling tool definitions."""
        guard_params = {
            "type": "object",
            "properties": {
                "chain": {"type": "string", "description": "Chain name (base, ethereum, arbitrum, optimism, polygon, bsc, avalanche, gnosis, linea, unichain, solana)."},
                "from": {"type": "string"},
                "to": {"type": "string"},
                "data": {"type": "string"},
                "value": {"type": "string"},
                "preset": {"type": "string", "enum": ["strict", "balanced", "defi-trader"]},
                "policy": {"type": "object"},
            },
            "required": ["from", "to"],
        }
        token_params = {
            "type": "object",
            "properties": {"chain": {"type": "string"}, "token": {"type": "string"}},
            "required": ["token"],
        }
        typed_params = {
            "type": "object",
            "properties": {"chain": {"type": "string"}, "typedData": {"type": "object"}, "signer": {"type": "string"}},
            "required": ["typedData"],
        }
        free = [
            {"type": "function", "function": {"name": "txguard_guard", "description": "Free signed pre-sign Agent Wallet Policy Guard (12 EVM chains + Solana).", "parameters": guard_params}},
            {"type": "function", "function": {"name": "txguard_token_check", "description": "Free signed token honeypot & sell-tax check (12 EVM chains + Solana).", "parameters": token_params}},
            {"type": "function", "function": {"name": "txguard_typed_data_check", "description": "Free signed EIP-712 typed-data firewall (Permit, Permit2, Seaport, EIP-3009).", "parameters": typed_params}},
            {"type": "function", "function": {"name": "txguard_x402_check", "description": "Free signed x402 payment challenge & merchant firewall.", "parameters": {"type": "object", "properties": {"paymentRequired": {"type": "object"}, "paymentRequiredHeader": {"type": "string"}, "authorization": {"type": "object"}}}}},
        ]
        if not include_paid:
            return free
        paid = [
            {"type": "function", "function": {"name": "txguard_guard_report", "description": "$0.01 USDC (x402, Base). Full forensic Wallet Policy Guard report with USD telemetry, actionable revoke calldata, and EIP-191 signed receipt.", "parameters": guard_params}},
            {"type": "function", "function": {"name": "txguard_token_verdict", "description": "$0.01 USDC (x402, Base). Full forensic token report with GoPlus contract security audit and EIP-191 signed receipt.", "parameters": token_params}},
            {"type": "function", "function": {"name": "txguard_preflight", "description": "$0.01 USDC (x402, Base). Full pre-sign tx simulation report with USD telemetry and EIP-191 signed receipt.", "parameters": guard_params}},
            {"type": "function", "function": {"name": "txguard_typed_data_report", "description": "$0.01 USDC (x402, Base). Full forensic EIP-712 report with spender bytecode/proxy inspection and EIP-191 signed receipt.", "parameters": typed_params}},
            {"type": "function", "function": {"name": "txguard_address_report", "description": "$0.01 USDC (x402, Base). Full forensic address/contract report with bytecode/proxy/owner audit and EIP-191 signed receipt.", "parameters": {"type": "object", "properties": {"chain": {"type": "string"}, "address": {"type": "string"}}, "required": ["address"]}}},
            {"type": "function", "function": {"name": "txguard_x402_report", "description": "$0.01 USDC (x402, Base). Full forensic x402 merchant report with live on-chain payTo audit and EIP-191 signed receipt.", "parameters": {"type": "object", "properties": {"url": {"type": "string"}, "paymentRequired": {"type": "object"}, "paymentRequiredHeader": {"type": "string"}, "authorization": {"type": "object"}}}}},
        ]
        return free + paid

    def handle_tool_call(
        self,
        name: str,
        raw_args: Union[str, Dict[str, Any]],
        paid_post: Optional[Any] = None,
        payment: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Dispatch an OpenAI / xAI / Anthropic tool call by name."""
        args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args or {})
        if name == "txguard_guard":
            return self.guard_wallet(
                from_addr=args.get("from", ""),
                to=args.get("to", ""),
                chain=args.get("chain", "base"),
                data=args.get("data", "0x"),
                value=str(args.get("value", "0")),
                preset=args.get("preset"),
                policy=args.get("policy"),
            )
        if name == "txguard_token_check":
            return self.check_token(token=args["token"], chain=args.get("chain", "base"))
        if name == "txguard_typed_data_check":
            return self.check_typed_data(typed_data=args["typedData"], chain=args.get("chain"), signer=args.get("signer"))
        if name == "txguard_x402_check":
            return self.check_x402(args)
        if name == "txguard_guard_report":
            payload = args if "tx" in args else {
                "chain": args.get("chain", "base"),
                "tx": {"from": args.get("from", ""), "to": args.get("to", ""), "data": args.get("data", "0x"), "value": str(args.get("value", "0"))},
                **({"preset": args["preset"]} if args.get("preset") else {}),
                **({"policy": args["policy"]} if args.get("policy") is not None else {}),
            }
            return self.guard_report(payload, paid_post=paid_post, payment=payment)
        if name == "txguard_token_verdict":
            return self.token_verdict(token=args["token"], chain=args.get("chain", "base"), paid_post=paid_post, payment=payment)
        if name == "txguard_preflight":
            return self.preflight_report(args, paid_post=paid_post, payment=payment)
        if name == "txguard_typed_data_report":
            return self.typed_data_report(args, paid_post=paid_post, payment=payment)
        if name == "txguard_address_report":
            return self.address_report(address=args["address"], chain=args.get("chain", "base"), paid_post=paid_post, payment=payment)
        if name == "txguard_x402_report":
            return self.x402_report(args, paid_post=paid_post, payment=payment)
        if name == "txguard_wallet_audit":
            return self.wallet_audit(address=args["address"], chain=args.get("chain", "base"), chains=args.get("chains"), tokens=args.get("tokens"), spenders=args.get("spenders"), nft_collections=args.get("nftCollections"), payment=payment)
        if name == "txguard_pump_check":
            return self.pump_check(token=args["token"], chain=args.get("chain", "base"))
        if name == "txguard_address_screen":
            return self.address_screen(address=args["address"], chain=args.get("chain", "base"))
        raise ValueError(f"Unknown TxGuard tool: {name}")


class _GuardedAccount:
    """Proxy returned by guard_account() wrapping eth_account LocalAccount."""

    def __init__(
        self,
        account: Any,
        client: TxGuardClient,
        paid: str,
        chain: str,
        preset: Optional[str],
        policy: Optional[Dict[str, Any]],
        block_on_warn: bool,
        escalate_threshold: int,
        paid_post: Optional[Any],
        payment: Optional[Any],
        on_receipt: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Any]],
    ) -> None:
        self._account = account
        self._client = client
        self._paid = paid
        self._chain = chain
        self._preset = preset
        self._policy = policy
        self._block_on_warn = block_on_warn
        self._escalate_threshold = escalate_threshold
        self._paid_post = paid_post
        self._payment = payment
        self._on_receipt = on_receipt

    def __getattr__(self, item: str) -> Any:
        return getattr(self._account, item)

    def _enforce(self, result: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
        if self._on_receipt is not None:
            self._on_receipt(result, ctx)
        return TxGuardClient.guard_or_raise(result, block_on_warn=self._block_on_warn)

    def sign_transaction(self, transaction_dict: Dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        chain_id = transaction_dict.get("chainId")
        chain = CHAIN_ID_MAP.get(int(chain_id), self._chain) if chain_id is not None else self._chain
        from_addr = transaction_dict.get("from") or getattr(self._account, "address", "")
        raw_data = transaction_dict.get("data", "0x")
        data_hex = raw_data.hex() if isinstance(raw_data, (bytes, bytearray)) else str(raw_data)
        if data_hex and not data_hex.startswith("0x"):
            data_hex = "0x" + data_hex
        payload: Dict[str, Any] = {
            "chain": chain,
            "tx": {"from": from_addr, "to": transaction_dict.get("to", ""), "data": data_hex or "0x", "value": str(transaction_dict.get("value", 0))},
        }
        if self._preset:
            payload["preset"] = self._preset
        if self._policy is not None:
            payload["policy"] = self._policy
        if self._paid == "always":
            result = self._client.guard_report(payload, paid_post=self._paid_post, payment=self._payment)
        elif self._paid == "escalate":
            result = self._client.guard_and_escalate(payload, kind="guard", escalate_threshold=self._escalate_threshold, paid_post=self._paid_post, payment=self._payment)["result"]
        else:
            result = self._client.guard_wallet(from_addr=from_addr, to=transaction_dict.get("to", ""), chain=chain, data=data_hex or "0x", value=str(transaction_dict.get("value", 0)), preset=self._preset, policy=self._policy)
        self._enforce(result, {"method": "sign_transaction", "chain": chain, "tx": transaction_dict})
        return self._account.sign_transaction(transaction_dict, *args, **kwargs)

    def sign_typed_data(self, domain_data: Optional[Dict[str, Any]] = None, message_types: Optional[Dict[str, Any]] = None, message_data: Optional[Dict[str, Any]] = None, *args: Any, full_message: Optional[Dict[str, Any]] = None, **kwargs: Any) -> Any:
        if full_message is not None:
            typed_data = dict(full_message)
        else:
            typed_data = {"domain": domain_data or {}, "types": message_types or {}, "message": message_data or {}}
        dom_chain = (typed_data.get("domain") or {}).get("chainId")
        chain = CHAIN_ID_MAP.get(int(dom_chain), self._chain) if dom_chain is not None else self._chain
        signer = getattr(self._account, "address", None)
        payload: Dict[str, Any] = {"chain": chain, "typedData": typed_data}
        if signer:
            payload["signer"] = signer
        if self._paid == "always":
            result = self._client.typed_data_report(payload, paid_post=self._paid_post, payment=self._payment)
        elif self._paid == "escalate":
            result = self._client.guard_and_escalate(payload, kind="typed-data", escalate_threshold=self._escalate_threshold, paid_post=self._paid_post, payment=self._payment)["result"]
        else:
            result = self._client.check_typed_data(typed_data=typed_data, chain=chain, signer=signer)
        self._enforce(result, {"method": "sign_typed_data", "chain": chain, "typedData": typed_data})
        if full_message is not None:
            return self._account.sign_typed_data(full_message=full_message, *args, **kwargs)
        return self._account.sign_typed_data(domain_data, message_types, message_data, *args, **kwargs)


def guard_account(
    account: Any,
    client: Optional[TxGuardClient] = None,
    base_url: str = DEFAULT_BASE_URL,
    paid_post: Optional[Any] = None,
    payment: Optional[Any] = None,
    paid: Optional[str] = None,
    chain: str = "base",
    preset: Optional[str] = None,
    policy: Optional[Dict[str, Any]] = None,
    block_on_warn: bool = False,
    escalate_threshold: int = 40,
    on_receipt: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Any]] = None,
) -> _GuardedAccount:
    """1-line pre-sign firewall wrapper for any eth_account LocalAccount (web3.py / coinbase-agentkit)."""
    c = client or TxGuardClient(base_url=base_url, paid_post=paid_post)
    eff_paid_mode = paid or ("always" if (c.paid_post is not None or paid_post is not None or payment is not None) else "never")
    return _GuardedAccount(
        account=account,
        client=c,
        paid=eff_paid_mode,
        chain=chain,
        preset=preset,
        policy=policy,
        block_on_warn=block_on_warn,
        escalate_threshold=escalate_threshold,
        paid_post=paid_post,
        payment=payment,
        on_receipt=on_receipt,
    )


def guard_x402_request(
    paid_request_fn: Callable[..., Any],
    probe_request_fn: Callable[..., Any],
    client: Optional[TxGuardClient] = None,
    base_url: str = DEFAULT_BASE_URL,
    paid: Optional[bool] = None,
    paid_post: Optional[Any] = None,
    payment: Optional[Any] = None,
    block_on_warn: bool = False,
    on_receipt: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Any]] = None,
) -> Callable[..., Any]:
    """1-line x402 merchant firewall wrapper for Python x402 HTTP clients (requests/httpx).

    Probes the URL first with probe_request_fn; on HTTP 402, audits the challenge via TxGuard before
    calling paid_request_fn to sign an EIP-3009 USDC transfer. Skips self-calls to TxGuard.
    """
    c = client or TxGuardClient(base_url=base_url, paid_post=paid_post)
    use_paid = paid if paid is not None else (c.paid_post is not None or paid_post is not None or payment is not None)

    def wrapped(url: str, *args: Any, **kwargs: Any) -> Any:
        official = ("https://txguard.app", "https://api.txguard.app", "https://txguard.aiutino-sfida.workers.dev")
        if str(url).startswith(c.base_url) or (c.base_url in official and any(str(url).startswith(o + "/") for o in official)):
            return paid_request_fn(url, *args, **kwargs)
        probe_res = probe_request_fn(url, *args, **kwargs)
        status = getattr(probe_res, "status_code", getattr(probe_res, "status", 200))
        if status != 402:
            return probe_res
        hdrs = getattr(probe_res, "headers", {}) or {}
        header_val = hdrs.get("payment-required") or hdrs.get("PAYMENT-REQUIRED") or hdrs.get("x-payment-required") or hdrs.get("X-PAYMENT-REQUIRED")
        if header_val:
            audit_payload: Dict[str, Any] = {"paymentRequiredHeader": header_val}
        else:
            body_json = None
            try:
                body_json = probe_res.json()
            except Exception:
                body_json = None
            audit_payload = {"paymentRequired": body_json} if isinstance(body_json, dict) and "accepts" in body_json else {"url": str(url)}
        audit = c.x402_report(audit_payload, paid_post=paid_post, payment=payment) if use_paid else c.check_x402(audit_payload)
        if on_receipt is not None:
            on_receipt(audit, {"url": str(url), "status": 402})
        TxGuardClient.guard_or_raise(audit, block_on_warn=block_on_warn)
        return paid_request_fn(url, *args, **kwargs)

    return wrapped
