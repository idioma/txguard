# Use TxGuard with LangChain, LangGraph, CrewAI and ElizaOS

Clone https://github.com/idioma/txguard. Free checks need no wallet or account.
Paid reports are enabled only by the agent operator. Set `TXGUARD_API_KEY` to a
prepaid credit key purchased through `POST /v1/starter-pass` (0.10 USDC for
12 credits on Base), or supply an x402 payment callback in Python.
See the [payment guide](https://txguard.aiutino-sfida.workers.dev/x402-guide).

## LangChain and LangGraph

```bash
pip install langchain-core
```

Save the following as a script at the repository root:

```python
import importlib.util

spec = importlib.util.spec_from_file_location("txguard_langchain", "examples/langchain-tool.py")
txguard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(txguard)

tools = txguard.create_txguard_tools()  # four free checks
# Enable six paid report tools, with a shared limit across this tool set:
# tools = txguard.create_txguard_tools(include_paid=True, max_paid_calls=3)

by_name = {tool.name: tool for tool in tools}
print(by_name["txguard_check_token"].invoke({
    "token": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "chain": "base",
}))
```

The returned tools are standard LangChain `StructuredTool` objects and can be
passed to LangChain or LangGraph agents.

## CrewAI

```bash
pip install crewai
```

```python
import importlib.util

spec = importlib.util.spec_from_file_location("txguard_crewai", "examples/crewai-tool.py")
txguard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(txguard)

tools = [txguard.TxGuardTxTool(), txguard.TxGuardTokenTool(), txguard.TxGuardTypedDataTool()]
# Add paid reports only with operator authorization:
# tools.append(txguard.TxGuardPaidTokenReportTool(max_paid_calls=3))

# Pass tools to crewai.Agent(..., tools=tools).
```

For per-call x402 payments, pass `paid_post=callback` to a paid CrewAI tool or
to `create_txguard_tools(include_paid=True, ...)`. The callback receives
`(url, body, headers)` and must return the decoded report as a dictionary.
Payment credentials are configured by the operator and are never tool arguments.
If payment is not configured, paid tools return the price without buying anything.

## ElizaOS

Copy `adapters/elizaos-plugin-txguard.ts` into an ElizaOS project and register it:

```typescript
import txguardPlugin from "./elizaos-plugin-txguard";

// Add txguardPlugin to your existing character or project plugin list.
export const txguardPlugins = [txguardPlugin];
```

The plugin supports native ElizaOS action parameters, structured messages,
JSON in message text, and unambiguous single-token addresses in plain text.
Free actions check tokens, transactions, addresses and EIP-712 typed data.

To enable `TXGUARD_PAID_REPORT`, configure these runtime settings or environment variables:

- `TXGUARD_API_KEY`: prepaid TxGuard credit key.
- `TXGUARD_ALLOW_PAID=true`: explicitly allow paid reports.
- `TXGUARD_MAX_PAID_CALLS=3`: maximum paid attempts per plugin instance.

`createTxGuardElizaPlugin({ baseUrl, apiKey, allowPaid, maxPaidCalls })` creates
an independent instance with separate configuration.

## Direct Base USDC payments from LangChain and CrewAI

```python
import os
from eth_account import Account
from txguard import TxGuardX402

pay = TxGuardX402(
    Account.from_key(os.environ["EVM_PRIVATE_KEY"]),
    max_per_call_usdc="0.03",
    max_total_usdc="0.10",
)
# tools = create_txguard_tools(include_paid=True, paid_post=pay, max_paid_calls=3)
```

Download txguard.py from https://txguard.aiutino-sfida.workers.dev/sdk/txguard.py and install eth-account. The same callable works with paid CrewAI tools.

## Tests

```bash
node --test test/v251-frameworks.test.mjs
```

Install optional framework packages to test with the actual libraries. These
offline tests do not make payments.
