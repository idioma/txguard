import base64
import copy
import json
import pathlib
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))
import txguard

try:
    from eth_account import Account
    from eth_account.messages import encode_typed_data
except ImportError:
    Account = None

USDC = txguard.TXGUARD_BASE_USDC
RECIPIENT = "0x2222222222222222222222222222222222222222"
KEY = "txg_" + "a" * 32


def enc(o):
    return base64.b64encode(json.dumps(o).encode()).decode()


def dec(s):
    return json.loads(base64.b64decode(s))


@unittest.skipIf(Account is None, "eth-account is optional")
class PythonX402Tests(unittest.TestCase):
    def setUp(self):
        self.account = Account.create()
        self.calls = []
        self.mutate = lambda pr: None
        self.paid_status = 200
        self.redirect = False
        self.credits = 0
        self.purchases = 0
        test = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
                headers = {k.lower(): v for k, v in self.headers.items()}
                test.calls.append((self.path, body, headers))
                if test.redirect:
                    self.send_response(307)
                    self.send_header("Location", test.base + "/redirected")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                url = test.base + self.path
                amount = "100000" if self.path == "/v1/starter-pass" else "10000"
                extra = {"name": "USD Coin", "version": "2"}
                pr = {
                    "x402Version": 2,
                    "resource": {"url": url, "description": "Test", "mimeType": "application/json"},
                    "accepts": [{"scheme": "exact", "network": "eip155:8453", "amount": amount, "asset": USDC,
                                 "payTo": RECIPIENT, "maxTimeoutSeconds": 120, "extra": extra}],
                    "extensions": {"bazaar": {"info": {"input": {"type": "http", "method": "POST"}}}},
                }
                test.mutate(pr)
                v1 = {"x402Version": 1, "error": "PAYMENT-SIGNATURE header is required",
                      "accepts": [{"scheme": "exact", "network": "base", "maxAmountRequired": amount, "asset": USDC,
                                   "payTo": RECIPIENT, "resource": url, "maxTimeoutSeconds": 120, "extra": extra}],
                      "paymentRequired": pr}
                status, out = 402, v1
                if headers.get("x-txguard-key"):
                    if headers["x-txguard-key"] != KEY:
                        v1["error"] = "invalid or expired TxGuard credit key"
                    elif test.credits <= 0:
                        v1["error"] = "insufficient credits (have 0, need 1)"
                    else:
                        test.credits -= 1
                        status, out = 200, {"verdict": "ALLOW", "billing": {"method": "credit-pass"}}
                elif headers.get("payment-signature") or headers.get("x-payment"):
                    pay = dec(headers.get("payment-signature") or headers.get("x-payment"))
                    try:
                        a = pay["payload"]["authorization"]
                        typed = {
                            "types": {
                                "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                                                 {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
                                "TransferWithAuthorization": [
                                    {"name": "from", "type": "address"}, {"name": "to", "type": "address"},
                                    {"name": "value", "type": "uint256"}, {"name": "validAfter", "type": "uint256"},
                                    {"name": "validBefore", "type": "uint256"}, {"name": "nonce", "type": "bytes32"}],
                            },
                            "primaryType": "TransferWithAuthorization",
                            "domain": {"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": USDC},
                            "message": {"from": a["from"], "to": a["to"], "value": int(a["value"]),
                                        "validAfter": int(a["validAfter"]), "validBefore": int(a["validBefore"]), "nonce": a["nonce"]},
                        }
                        recovered = Account.recover_message(encode_typed_data(full_message=typed), signature=pay["payload"]["signature"])
                        assert recovered.lower() == a["from"].lower() == test.account.address.lower()
                        assert a["to"] == RECIPIENT and a["value"] == amount
                    except Exception:
                        status, out = 402, {**v1, "error": "bad signature"}
                    else:
                        status = test.paid_status
                        if status != 200:
                            out = {**v1, "error": "payment failed"}
                        elif self.path == "/v1/starter-pass":
                            test.purchases += 1
                            test.credits += 12
                            out = {"ok": True, "apiKey": KEY, "credits": test.credits}
                        else:
                            out = {"verdict": "ALLOW", "billing": {"method": "x402"}}
                if self.path == "/v1/token-check":
                    status, out = 200, {"verdict": "WARN", "upgrade": {
                        "endpoint": test.base + "/v1/token-verdict", "body": {"chain": "base", "token": body.get("token")}}}
                raw = json.dumps(out).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                if status == 402:
                    self.send_header("PAYMENT-REQUIRED", enc(pr))
                elif headers.get("payment-signature") or headers.get("x-payment"):
                    self.send_header("PAYMENT-RESPONSE", enc({"success": True, "transaction": "0xtest"}))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def client(self, **kw):
        return txguard.TxGuardClient(base_url=self.base, signer=self.account, pay_to=RECIPIENT, **kw)

    def signed(self):
        return [c for c in self.calls if "payment-signature" in c[2] or "x-payment" in c[2]]

    def test_v2_all_report_methods(self):
        c = self.client()
        t = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        results = [
            c.preflight_report({"chain": "base"}), c.token_verdict(t), c.batch_token_verdict([{"token": t}]),
            c.address_report(t), c.typed_data_report({}), c.guard_report({}), c.batch_guard_report([]),
            c.x402_report({}), c.wallet_audit(t), c.pump_check(t), c.address_screen(t),
            c.safe_swap("native", t, "1", t),
        ]
        self.assertTrue(all(r["billing"]["method"] == "x402" for r in results))
        self.assertEqual(len({c[0] for c in self.signed()}), 12)
        self.assertEqual(c.get_spending()["authorizedUsdc"], "0.12")
        self.assertTrue(c.x402.last_settlement["success"])
        self.assertIn("bazaar", dec(self.signed()[0][2]["payment-signature"])["extensions"])

    def test_v1_and_escalation(self):
        c = self.client(x402_version=1)
        free = c.check_token(USDC)
        c.escalate_report(free, {"chain": "base", "token": USDC})
        out = c.guard_and_escalate({"chain": "base", "token": USDC}, kind="token")
        self.assertTrue(out["escalated"])
        self.assertEqual(len(self.signed()), 2)
        for _, _, h in self.signed():
            self.assertEqual(dec(h["x-payment"])["x402Version"], 1)

    def test_rejects_unsafe_requirements_before_signing(self):
        changes = [
            lambda p: p["accepts"][0].update(payTo="0x3333333333333333333333333333333333333333"),
            lambda p: p["accepts"][0].update(asset="0x3333333333333333333333333333333333333333"),
            lambda p: p["accepts"][0].update(network="eip155:1"),
            lambda p: p["accepts"][0].update(amount="100001"),
            lambda p: p["accepts"][0].update(amount="-1"),
            lambda p: p["accepts"][0]["extra"].update(name="Other"),
            lambda p: p["resource"].update(url=self.base + "/v1/preflight"),
        ]
        c = self.client()
        for change in changes:
            self.mutate = change
            with self.assertRaises(txguard.TxGuardPaymentError):
                c.token_verdict(USDC)
        self.assertEqual(self.signed(), [])
        self.assertEqual(c.get_spending()["signedPayments"], 0)
        with self.assertRaises(txguard.TxGuardPaymentError):
            c.x402("https://example.com/v1/token-verdict", {})

    def test_failure_is_not_retried_and_consumes_budget(self):
        c = self.client(max_total_usdc="0.01")
        self.paid_status = 402
        with self.assertRaises(txguard.TxGuardPaymentError):
            c.token_verdict(USDC)
        self.assertEqual(len(self.signed()), 1)
        with self.assertRaises(txguard.TxGuardPaymentError) as e:
            c.token_verdict(USDC)
        self.assertEqual(e.exception.code, "PAYMENT_LIMIT_EXCEEDED")
        self.assertEqual(len(self.signed()), 1)

    def test_concurrent_budget(self):
        c = self.client(max_total_usdc="0.03")
        ok = []
        def run():
            try:
                c.pump_check(USDC)
                ok.append(1)
            except txguard.TxGuardPaymentError:
                pass
        ts = [threading.Thread(target=run) for _ in range(8)]
        for t in ts: t.start()
        for t in ts: t.join()
        self.assertEqual(len(ok), 3)
        self.assertEqual(c.get_spending()["authorizedUsdc"], "0.03")

    def test_prepaid_purchase_reuse_and_renewal(self):
        saved = []
        c = self.client(prepaid="starter", on_credit_pass=lambda p: saved.append(p["apiKey"]))
        self.assertEqual(c.pump_check(USDC)["billing"]["method"], "credit-pass")
        self.assertEqual(c.token_verdict(USDC)["billing"]["method"], "credit-pass")
        self.assertEqual(self.purchases, 1)
        self.credits = 0
        c.wallet_audit(USDC)
        self.assertEqual(self.purchases, 2)
        topup = [body for path, body, h in self.signed() if path == "/v1/starter-pass"][1]
        self.assertEqual(topup["existingKey"], KEY)
        self.assertEqual(saved, [KEY, KEY])
        self.assertEqual(c.get_spending()["authorizedUsdc"], "0.2")

    def test_existing_credits_never_fall_back_to_wallet(self):
        c = self.client(api_key=KEY)
        with self.assertRaises(txguard.TxGuardPaymentError):
            c.pump_check(USDC)
        self.assertEqual(self.signed(), [])
        c2 = self.client()
        r = c2.buy_starter_pass(label="agent")
        self.assertEqual(r["apiKey"], c2.api_key)

    def test_uncertain_prepaid_purchase_stops(self):
        c = self.client(prepaid="starter")
        self.paid_status = 500
        with self.assertRaises(txguard.TxGuardPaymentError):
            c.pump_check(USDC)
        self.paid_status = 200
        with self.assertRaises(txguard.TxGuardPaymentError) as e:
            c.pump_check(USDC)
        self.assertEqual(e.exception.code, "CREDIT_PURCHASE_FAILED")
        self.assertEqual(len(self.signed()), 1)

    def test_redirects_not_followed(self):
        c = self.client()
        self.redirect = True
        with self.assertRaises(txguard.TxGuardPaymentError):
            c.token_verdict(USDC)
        self.assertEqual([p for p, _, _ in self.calls], ["/v1/token-verdict"])


class PythonX402ConfigTests(unittest.TestCase):
    def test_configuration(self):
        signer = type("S", (), {"address": "0x1111111111111111111111111111111111111111"})()
        c = txguard.TxGuardClient(signer=signer)
        self.assertEqual(c.x402.pay_to, txguard.TXGUARD_HOSTED_PAY_TO)
        for kw in [
            {"base_url": "http://example.com"},
            {"base_url": "https://example.com"},
            {"max_total_usdc": "-1"},
            {"max_per_call_usdc": "NaN"},
            {"pay_to": RECIPIENT},
        ]:
            with self.assertRaises(txguard.TxGuardPaymentError):
                txguard.TxGuardClient(signer=signer, **kw)
        with self.assertRaises(ValueError):
            txguard.TxGuardClient(prepaid="starter")
        with self.assertRaises(ValueError):
            txguard.TxGuardClient(signer=signer, paid_post=lambda *a: {})
        self.assertIsNone(txguard.TxGuardClient().get_spending())


if __name__ == "__main__":
    unittest.main()
