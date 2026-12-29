"""Zero-dependency TxGuard Python 3 SDK (standard library only).

Includes:
- guard_account(account, ...): 1-line pre-sign firewall wrapper for eth_account LocalAccount (web3.py / coinbase-agentkit)
- guard_x402_request(paid_request_fn, ...): 1-line x402 merchant firewall before signing EIP-3009 USDC transfers
- client.openai_tools() & client.handle_tool_call(name, raw_args): OpenAI / xAI / Anthropic function-calling adapters

Docs: https://txguard.aiutino-sfida.workers.dev/llms.txt
Source: https://github.com/idioma/txguard
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Union

DEFAULT_BASE_URL = "https://txguard.aiutino-sfida.workers.dev"
USER_AGENT = "txguard-py/2.35.0"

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


class TxGuardClient:
    def __init__(self, base_url: str = DEFAULT_BASE_URL, timeout: float = 20.0, paid_post: Optional[Any] = None, api_key: Optional[str] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.paid_post = paid_post
        self.api_key = api_key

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
        if payment:
            headers["PAYMENT-SIGNATURE"] = payment
        elif key:
            headers["X-TxGuard-Key"] = key
        if self.paid_post is not None and not key:
            return self.paid_post(self.base_url + "/v1/wallet-audit", payload)
        return self._post("/v1/wallet-audit", payload, headers=headers)

    def pump_check(self, token: str, chain: str = "base", payment: Optional[str] = None, api_key: Optional[str] = None) -> Dict[str, Any]:
        """Paid ($0.005 USDC / 1 credit): fast memecoin honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen."""
        headers = {"PAYMENT-SIGNATURE": payment} if payment else ({"X-TxGuard-Key": api_key or self.api_key} if (api_key or self.api_key) else {}); return self._post("/v1/pump-check", {"chain": chain, "token": token}, headers=headers) if (payment or api_key or self.api_key or self.paid_post is None) else self.paid_post(self.base_url + "/v1/pump-check", {"chain": chain, "token": token})

    def address_screen(self, address: str, chain: str = "base", payment: Optional[str] = None, api_key: Optional[str] = None) -> Dict[str, Any]:
        """Paid ($0.005 USDC / 1 credit): fast sanctions, phishing, drainer, mixer & protocol counterparty screen."""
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
        if use and isinstance(result, dict) and result.get("apiKey"):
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
            {"type": "function", "function": {"name": "txguard_guard", "description": "Free signed pre-sign Agent Wallet Policy Guard (10 EVM chains + Solana).", "parameters": guard_params}},
            {"type": "function", "function": {"name": "txguard_token_check", "description": "Free signed token honeypot & sell-tax check (10 EVM chains + Solana).", "parameters": token_params}},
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
        if str(url).startswith(c.base_url):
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
