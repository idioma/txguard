import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))

from txguard import (  # noqa: E402
    CHAIN_ID_MAP,
    TxGuardBlockedError,
    TxGuardClient,
    guard_account,
    guard_x402_request,
)


class FakeAccount:
    address = "0x1111111111111111111111111111111111111111"

    def __init__(self):
        self.tx_signed = 0
        self.typed_signed = 0

    def sign_transaction(self, tx):
        self.tx_signed += 1
        return {"rawTransaction": "0xsigned", "tx": tx}

    def sign_typed_data(self, domain_data=None, message_types=None, message_data=None, *, full_message=None):
        self.typed_signed += 1
        return {"signature": "0xsig"}


class FakeResp:
    def __init__(self, status_code, headers=None, body=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._body = body or {}

    def json(self):
        return self._body


class PythonSdkV227Tests(unittest.TestCase):
    def test_sdk_parity_with_public(self):
        self.assertEqual(
            (ROOT / "sdk" / "txguard.py").read_text(encoding="utf-8"),
            (ROOT / "public" / "sdk" / "txguard.py").read_text(encoding="utf-8"),
        )
        self.assertEqual(len(CHAIN_ID_MAP), 10)

    def test_guard_account_allows_and_uses_paid_guard_report(self):
        calls = []
        receipts = []

        def paid_post(url, payload, headers):
            calls.append((url, payload))
            return {"verdict": "ALLOW", "riskScore": 0, "reasonCodes": [], "remediation": {"action": "PROCEED"}}

        acct = FakeAccount()
        safe = guard_account(acct, paid_post=paid_post, preset="balanced", on_receipt=lambda r, c: receipts.append((r, c)))
        out = safe.sign_transaction({"to": "0x2222222222222222222222222222222222222222", "value": 1000, "chainId": 8453})
        self.assertEqual(out["rawTransaction"], "0xsigned")
        self.assertEqual(acct.tx_signed, 1)
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0][0].endswith("/v1/guard-report"))
        self.assertEqual(calls[0][1]["chain"], "base")
        self.assertEqual(len(receipts), 1)

    def test_guard_account_blocks_before_signing_with_remediation(self):
        def paid_post(url, payload, headers):
            return {
                "verdict": "BLOCK",
                "reasonCodes": ["UNLIMITED_APPROVAL_TO_EOA"],
                "remediation": {"action": "REVOKE_OR_CAP_APPROVAL", "summary": "Revoke approval"},
            }

        acct = FakeAccount()
        safe = guard_account(acct, paid_post=paid_post)
        with self.assertRaises(TxGuardBlockedError) as ctx:
            safe.sign_transaction({"to": "0x2222", "data": b"\x09\x5e\xa7\xb3", "chainId": 42161})
        self.assertEqual(acct.tx_signed, 0)
        self.assertEqual(ctx.exception.remediation["action"], "REVOKE_OR_CAP_APPROVAL")

    def test_guard_account_typed_data_block_on_warn(self):
        client = TxGuardClient()
        client._post = lambda path, body, headers=None: {"verdict": "WARN", "reasonCodes": ["PERMIT_HIGH_ALLOWANCE"]}
        acct = FakeAccount()
        safe = guard_account(acct, client=client, block_on_warn=True)
        with self.assertRaises(TxGuardBlockedError):
            safe.sign_typed_data(full_message={"domain": {"chainId": 8453}, "types": {}, "message": {}})
        self.assertEqual(acct.typed_signed, 0)

    def test_guard_x402_request_blocks_malicious_and_skips_self(self):
        client = TxGuardClient()
        client._post = lambda path, body, headers=None: {"verdict": "BLOCK", "reasonCodes": ["X402_UNKNOWN_ASSET"]}
        paid_calls = []

        def paid_req(url):
            paid_calls.append(url)
            return FakeResp(200)

        def probe_req(url):
            return FakeResp(402, headers={"PAYMENT-REQUIRED": "eyJ4NDAyVmVyc2lvbiI6Mn0="})

        wrapped = guard_x402_request(paid_req, probe_req, client=client)
        with self.assertRaises(TxGuardBlockedError):
            wrapped("https://evil-merchant.example/api")
        self.assertEqual(len(paid_calls), 0)

        res = wrapped("https://txguard.aiutino-sfida.workers.dev/v1/guard-report")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(len(paid_calls), 1)

    def test_openai_tools_and_dispatch(self):
        seen = []
        client = TxGuardClient(paid_post=lambda url, payload, headers: (seen.append(("paid", url, payload)) or {"verdict": "ALLOW"}))
        client._post = lambda path, body, headers=None: (seen.append(("free", path, body)) or {"verdict": "ALLOW"})
        self.assertEqual(len(client.openai_tools()), 10)
        self.assertEqual(len(client.openai_tools(include_paid=False)), 4)
        client.handle_tool_call("txguard_token_check", json.dumps({"chain": "base", "token": "0xabc"}))
        client.handle_tool_call("txguard_guard_report", {"chain": "base", "from": "0x1", "to": "0x2"})
        self.assertEqual(seen[0][0], "free")
        self.assertEqual(seen[1][0], "paid")
        self.assertTrue(seen[1][1].endswith("/v1/guard-report"))
        with self.assertRaises(ValueError):
            client.handle_tool_call("unknown_tool", {})



    def test_v236_new_paid_endpoints(self):
        calls = []
        class FakeClient(TxGuardClient):
            def _post(self, path, payload, headers=None):
                calls.append((path, payload, headers or {}))
                return {"verdict": "ALLOW", "kind": path.split("/")[-1]}
        c = FakeClient(api_key="txg_" + "9" * 32)
        c.pump_check("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")
        c.address_screen("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")
        c.safe_swap("native", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "10000000000000000", "0x1111111111111111111111111111111111111111")
        self.assertEqual([x[0] for x in calls], ["/v1/pump-check", "/v1/address-screen", "/v1/safe-swap"])
        for _, _, hdrs in calls:
            self.assertEqual(hdrs.get("X-TxGuard-Key"), "txg_" + "9" * 32)


if __name__ == "__main__":
    unittest.main()
