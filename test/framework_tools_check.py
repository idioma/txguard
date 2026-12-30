"""Offline checks for the CrewAI and LangChain integrations; no payments."""
import importlib.util
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

os.environ.update({"CREWAI_DISABLE_TELEMETRY": "true", "OTEL_SDK_DISABLED": "true", "CREWAI_TRACING_ENABLED": "false"})
os.environ.pop("TXGUARD_API_KEY", None)
ROOT = Path(__file__).resolve().parent.parent
calls = []

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        calls.append((self.path, body, self.headers.get("X-TxGuard-Key")))
        if body.get("token") == "fail":
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"error":"unavailable"}')
            return
        data = {"verdict": "BLOCK", "reasonCodes": ["TEST"], "upgrade": {
            "endpoint": BASE + "/v1/token-verdict", "priceUsdc": "0.01", "body": body}}
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

server = HTTPServer(("127.0.0.1", 0), Handler)
BASE = "http://127.0.0.1:%d" % server.server_port
os.environ["TXGUARD_BASE_URL"] = BASE
threading.Thread(target=server.serve_forever, daemon=True).start()

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "examples" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

try:
    crew = load("crewai-tool")
    lc = load("langchain-tool")
    T, A, B = "0x" + "3" * 40, "0x" + "1" * 40, "0x" + "2" * 40

    r = json.loads(crew.TxGuardTokenTool().run(token=T))
    assert r["verdict"] == "BLOCK" and r["upgrade"]["priceUsdc"] == "0.01"
    assert json.loads(crew.TxGuardTokenTool().run(token="fail"))["verdict"] == "ERROR"

    paid = []
    def callback(url, body, headers):
        paid.append((url, body))
        return {"verdict": "ALLOW"}

    cases = [
        (crew.TxGuardPaidGuardReportTool, dict(from_addr=A, to=B), "/v1/guard-report"),
        (crew.TxGuardPaidTokenReportTool, dict(token=T), "/v1/token-verdict"),
        (crew.TxGuardPaidBatchTokenReportTool, dict(items=[{"chain": "base", "token": T}]), "/v1/batch-token-verdict"),
    ]
    for cls, args, path in cases:
        before = len(calls)
        assert json.loads(cls().run(**args))["verdict"] == "PAYMENT_REQUIRED"
        assert len(calls) == before
        tool = cls(paid_post=callback, max_paid_calls=1)
        assert json.loads(tool.run(**args))["verdict"] == "ALLOW"
        assert paid[-1][0] == BASE + path
        assert json.loads(tool.run(**args))["verdict"] == "LIMIT_REACHED"
        credit = cls(api_key="dummy-credit")
        assert json.loads(credit.run(**args))["verdict"] == "BLOCK"
        assert calls[-1][2] == "dummy-credit"
        if crew.HAS_CREWAI:
            assert "dummy-credit" not in credit.model_dump_json()
            assert not {"api_key", "paid_post", "max_paid_calls"} & set(credit.args_schema.model_fields)

    lc.client._post = lambda path, body, headers=None: {"verdict": "ALLOW", "upgrade": {"endpoint": BASE + "/v1/token-verdict"}}
    captured = {}
    def escalate(free, payload, payment_signature=None):
        captured["payment"] = payment_signature
        return {"verdict": "ALLOW"}
    lc.client.escalate_report = escalate
    lc.txguard_escalate_report({}, {}, "signed")
    assert captured["payment"] == "signed"

    if importlib.util.find_spec("langchain_core"):
        assert len(lc.create_txguard_tools()) == 4
        unpaid = {t.name: t for t in lc.create_txguard_tools(include_paid=True)}
        assert json.loads(unpaid["txguard_paid_pump_check"].invoke({"token": T}))["verdict"] == "PAYMENT_REQUIRED"
        ts = {t.name: t for t in lc.create_txguard_tools(include_paid=True, api_key="dummy-credit", max_paid_calls=6)}
        args = {
            "txguard_paid_guard_report": dict(from_addr=A, to=B),
            "txguard_paid_token_report": dict(token=T),
            "txguard_paid_pump_check": dict(token=T),
            "txguard_paid_address_report": dict(address=A),
            "txguard_paid_typed_data_report": dict(typed_data={"primaryType": "X"}),
            "txguard_paid_batch_token_report": dict(items=[{"chain": "base", "token": T}]),
        }
        for name, arg in args.items():
            assert json.loads(ts[name].invoke(arg))["verdict"] == "BLOCK"
            assert calls[-1][2] == "dummy-credit"
            assert "api_key" not in ts[name].args
        assert json.loads(ts["txguard_paid_token_report"].invoke({"token": T}))["verdict"] == "LIMIT_REACHED"
        assert json.loads(ts["txguard_check_token"].invoke({"token": T}))["verdict"] == "BLOCK"

    # Validate every unpaid quote against no network side effects is covered above.
    print("framework tools OK")
finally:
    server.shutdown()
