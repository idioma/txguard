"""Ready-to-use Python agent tool calling TxGuard before signing transactions or permits."""
from typing import Any, Dict
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk"))
from txguard import TxGuardClient

client = TxGuardClient()


def txguard_check_token(token: str, chain: str = "base") -> Dict[str, Any]:
    """Check an EVM or Solana token for honeypots, sell tax, and dangerous admin powers."""
    return client.check_token(token=token, chain=chain)


def txguard_check_typed_data(typed_data: Dict[str, Any], chain: str = "base") -> Dict[str, Any]:
    """Check an EIP-712 Permit / Permit2 / Seaport signature for phishing & EOA drains."""
    return client.check_typed_data(typed_data=typed_data, chain=chain)


def txguard_escalate_report(free_receipt: Dict[str, Any], payload: Dict[str, Any], payment_header: str = "") -> Dict[str, Any]:
    """Escalate a free TxGuard verdict to its paid x402 forensic report on Base USDC."""
    return client.escalate_report(free_receipt, payload, payment_header=payment_header or None)


if __name__ == "__main__":
    print(txguard_check_token("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", chain="base")["verdict"])
