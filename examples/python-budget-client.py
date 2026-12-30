#!/usr/bin/env python3
"""Buy TxGuard reports from Python using only eth-account for x402 payments.

Free preview (default):
  python3 examples/python-budget-client.py --token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913

Pay per report:
  pip install eth-account
  export EVM_PRIVATE_KEY=0x...   # dedicated agent wallet with Base USDC
  python3 examples/python-budget-client.py --tokens 0x... 0x... --pay

Or buy/reuse a 0.10 USDC Starter Pass (12 credits):
  python3 examples/python-budget-client.py --tokens 0x... 0x... --pay --prepaid

The prepaid key is saved with owner-only permissions and reused by later runs.
TXGUARD_API_KEY can be used instead of a wallet. Exit code 2 means at least one
token was blocked or could not be checked.
"""
import argparse
import json
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))
from txguard import DEFAULT_BASE_URL, TxGuardClient  # noqa: E402


def save_credit(path, data, mode="x"):
    if mode == "x":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    else:
        fd, tmp = tempfile.mkstemp(prefix=".txguard-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        if mode != "x":
            os.unlink(tmp)
        raise
    if mode != "x":
        os.replace(tmp, str(path))


@contextmanager
def credit_lock(path):
    lock = Path(str(path) + ".lock")
    try:
        fd = os.open(str(lock), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise RuntimeError(f"Another run may be using {path}. If no run is active, remove {lock}.")
    try:
        os.close(fd)
        yield
    finally:
        lock.unlink()


def run(args):
    base = (os.environ.get("TXGUARD_URL") or DEFAULT_BASE_URL).rstrip("/")
    tokens = args.tokens or [args.token]
    free = TxGuardClient(base_url=base)
    if not args.pay:
        checks = []
        for token in tokens:
            r = free.check_token(token, chain=args.chain)
            up = r.get("upgrade") or {}
            checks.append({"token": token, "verdict": r.get("verdict"), "reasons": r.get("reasonCodes"),
                           "paidReport": {"url": up.get("endpoint"), "priceUsdc": up.get("priceUsdc")},
                           "lowerCostCheck": up.get("lowerCostAlternative")})
        print(json.dumps({"dryRun": True, "paid": False, "checks": checks,
                          "next": "Add --pay to buy detailed reports, or --pay --prepaid to use a saved Starter Pass."}, indent=2))
        return 0

    credit_path = Path(args.credit_file).expanduser().absolute()

    def execute(api_key=None):
        signer = None
        private_key = os.environ.get("EVM_PRIVATE_KEY")
        self_hosted = {"pay_to": os.environ.get("TXGUARD_PAY_TO")}
        if private_key and not api_key:
            from eth_account import Account
            signer = Account.from_key(private_key)

        def persist(p):
            save_credit(credit_path,
                        {"apiKey": p["apiKey"], "baseUrl": base, "mcpUrl": base + "/mcp", "expiresAt": p.get("expiresAt")},
                        mode="replace" if credit_path.exists() else "x")

        if args.prepaid and not api_key:
            if not signer:
                raise RuntimeError("Set EVM_PRIVATE_KEY or TXGUARD_API_KEY.")
            buyer = TxGuardClient(base_url=base, signer=signer, max_per_call_usdc=args.max_per_call,
                                  max_total_usdc=args.max_total, x402_version=args.x402_version, **self_hosted)
            # Reserve the file before purchasing so a filesystem error cannot lose a paid key.
            save_credit(credit_path, {"pending": True, "baseUrl": base,
                        "note": "If this remains after the run, check the wallet before retrying a purchase."})
            before = buyer.get_spending()["signedPayments"]
            try:
                p = buyer.buy_starter_pass(label="python-agent")
            except Exception as exc:
                if buyer.get_spending()["signedPayments"] == before:
                    credit_path.unlink()
                elif isinstance(getattr(exc, "data", None), dict) and getattr(exc, "status", None) == 402:
                    credit_path.unlink()
                raise
            if not p.get("apiKey"):
                raise RuntimeError(f"No credit key returned. Check the wallet; details marker: {credit_path}")
            persist(p)
            api_key = p["apiKey"]
            client = buyer  # buyer.api_key is already set; keeps the purchase in the spending report
            spending_client = buyer
        elif api_key:
            client = TxGuardClient(base_url=base, api_key=api_key)
            spending_client = client
        else:
            if not signer:
                raise RuntimeError("Set EVM_PRIVATE_KEY or TXGUARD_API_KEY, or use --prepaid.")
            client = TxGuardClient(base_url=base, signer=signer, max_per_call_usdc=args.max_per_call,
                                   max_total_usdc=args.max_total, x402_version=args.x402_version, **self_hosted)
            spending_client = client

        code = 0
        for token in tokens:
            try:
                if args.check == "pump":
                    report = client.pump_check(token, chain=args.chain)
                else:
                    report = client.token_verdict(token, chain=args.chain)
                verdict = report.get("verdict")
                print(json.dumps({"token": token, "verdict": verdict, "riskScore": report.get("riskScore"),
                                  "reasonCodes": report.get("reasonCodes"), "reasons": report.get("reasons"),
                                  "billing": report.get("billing")}, ensure_ascii=False))
                if verdict not in ("ALLOW", "SAFE"):
                    code = 2
            except Exception as exc:
                print(json.dumps({"token": token, "error": str(exc), "action": "Do not sign. Check spending before retrying."}))
                code = 2
                break  # Never continue spending after an uncertain or failed payment.
        spending = spending_client.get_spending()
        if spending is not None:
            print(json.dumps({"spending": spending}))
        if credit_path.exists() and args.prepaid:
            print(f"Prepaid key saved in {credit_path}", file=sys.stderr)
        return code

    env_key = os.environ.get("TXGUARD_API_KEY")
    if env_key:
        return execute(env_key)
    if args.prepaid or credit_path.exists():
        credit_path.parent.mkdir(parents=True, exist_ok=True)
        with credit_lock(credit_path):
            if credit_path.exists():
                saved = json.loads(credit_path.read_text(encoding="utf-8"))
                if saved.get("baseUrl") != base:
                    raise RuntimeError(f"{credit_path} belongs to a different TxGuard service.")
                if not saved.get("apiKey"):
                    raise RuntimeError(f"{credit_path} records an unresolved purchase. Check the wallet before removing it.")
                return execute(saved["apiKey"])
            return execute()
    return execute()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--token", default="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")
    p.add_argument("--tokens", nargs="+", help="Check several tokens with one shared spending budget")
    p.add_argument("--chain", default="base")
    p.add_argument("--check", choices=["token", "pump"], default="token", help="Full token report (0.01 USDC) or quick pump check (0.005 USDC)")
    p.add_argument("--pay", action="store_true", help="Authorize payment; otherwise only run free checks")
    p.add_argument("--prepaid", action="store_true", help="Buy or reuse a 0.10 USDC Starter Pass")
    p.add_argument("--credit-file", default=os.environ.get("TXGUARD_CREDIT_OUTPUT", str(Path.home() / ".txguard" / "credits.json")))
    p.add_argument("--max-per-call", default="0.10")
    p.add_argument("--max-total", default="0.10")
    p.add_argument("--x402-version", type=int, choices=[1, 2], default=2)
    args = p.parse_args()
    try:
        return run(args)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
