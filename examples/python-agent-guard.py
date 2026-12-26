"""Runnable example: 1-line Python eth_account firewall + x402 merchant firewall + OpenAI tools."""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "sdk"))
from txguard import TxGuardClient, guard_account, guard_x402_request  # noqa: E402


def main() -> None:
    client = TxGuardClient()
    tools = client.openai_tools(include_paid=True)
    print(f"Loaded {len(tools)} TxGuard OpenAI/LLM tools:", [t["function"]["name"] for t in tools])


if __name__ == "__main__":
    main()
