# TxGuard — pre-sign transaction firewall for AI agents

Agents now hold wallets and sign calldata they did not write: from dApps, aggregators, other agents, or a prompt. **TxGuard simulates the exact unsigned EVM transaction on the live chain state before it is signed** and answers **ALLOW / WARN / BLOCK** with reasons.

- **Real asset changes** for the signing wallet (native, ERC-20, NFTs) from an `eth_simulateV1` transfer trace — not calldata guessing.
- **Approvals granted**: unlimited allowances, `setApprovalForAll`, approvals to plain wallets (drainer pattern) → BLOCK.
- **Same-block sell-back test**: for every token the wallet would receive, TxGuard routes and simulates selling it back *right after your tx, in the same simulated block*. Revert = honeypot (BLOCK); loss vs quote = hidden sell tax (WARN/BLOCK). Measured, not looked up in a blacklist.
- **Reverting transactions** are caught before they burn gas.

Chains: Base, Ethereum, Arbitrum, Optimism, Polygon, BNB Chain. No account, no API key.

## Endpoints

Hosted at https://txguard.aiutino-sfida.workers.dev

| | |
|---|---|
| `POST /v1/verdict` | **free** — verdict only |
| `POST /v1/preflight` | **0.01 USDC on Base via [x402](https://x402.org)** (v1 `X-PAYMENT` or v2 `PAYMENT-SIGNATURE`) — full report; charged only after the report is produced |
| `POST /mcp` | MCP (Streamable HTTP): `tx_verdict` (free), `tx_preflight` (paid; pass `x402_payment` or the header) |
| `GET /v1/info` | metadata, example body |

Body: `{"chain":"base","from":"0xSigner","to":"0x…","data":"0x…","value":"0"}`

```js
import { wrapFetchWithPayment } from "x402-fetch";
const fetchPaid = wrapFetchWithPayment(fetch, walletClient);
const r = await fetchPaid("https://txguard.aiutino-sfida.workers.dev/v1/preflight", {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ chain: "base", from: me, to: tx.to, data: tx.data, value: String(tx.value ?? 0) }) });
const { verdict, reasons } = await r.json();
if (verdict === "BLOCK") throw new Error("TxGuard: " + reasons.join("; "));
```

MCP client config:
```json
{ "mcpServers": { "txguard": { "url": "https://txguard.aiutino-sfida.workers.dev/mcp" } } }
```

## Source

`src/index.js` is the whole server (a Cloudflare Worker). Deploy your own with `npx wrangler deploy` (set `PAY_TO` in `wrangler.toml`).

## Limits

Simulation of current state; state can change before inclusion. Off-chain signatures (permit / Permit2 typed data) are not covered — submit the transaction that would use them. Not financial advice.

License: MIT
