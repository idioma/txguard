// TxGuard tools for Vercel AI SDK (works with generateText / streamText tools)
// Zero runtime dependencies required; pass `paidFetch` (e.g. wrapFetchWithPayment) to auto-escalate via `result.upgrade`.
const DEFAULT_URL = process.env.TXGUARD_URL || 'https://txguard.aiutino-sfida.workers.dev';

async function postJson(fetchImpl, url, body) {
  const r = await fetchImpl(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error('TxGuard HTTP ' + r.status + ': ' + (await r.text()).slice(0, 200));
  return r.json();
}

export async function escalateToPaidReport(freeResult, body, paidFetch) {
  if (!paidFetch) throw new Error('paidFetch (x402-fetch / @x402/fetch) is required for paid escalation');
  const ep = freeResult?.upgrade?.endpoint;
  if (!ep) throw new Error('No upgrade.endpoint present on TxGuard response');
  return postJson(paidFetch, ep, body);
}

export function createTxGuardTools({ baseUrl = DEFAULT_URL, fetchImpl = fetch, paidFetch = null, autoEscalateOnWarn = false } = {}) {
  const call = async (path, body) => {
    const res = await postJson(fetchImpl, baseUrl + path, body);
    if (autoEscalateOnWarn && paidFetch && res.verdict !== 'ALLOW' && res.upgrade?.endpoint) {
      return escalateToPaidReport(res, body, paidFetch);
    }
    return res;
  };
  return {
    txguard_guard_wallet: {
      description: 'Pre-sign wallet policy guard: simulates an unsigned EVM or Solana transaction on live state and enforces policy limits before signing.',
      parameters: {
        type: 'object',
        properties: {
          chain: { type: 'string', default: 'base' },
          preset: { type: 'string', enum: ['strict', 'balanced', 'defi-trader'], default: 'strict' },
          tx: { type: 'object', properties: { from: { type: 'string' }, to: { type: 'string' }, data: { type: 'string' }, value: { type: 'string' }, transaction: { type: 'string' } } },
          token: { type: 'string' },
        },
        required: ['tx'],
      },
      execute: (args) => call('/v1/guard', args),
    },
    txguard_check_token: {
      description: 'Simulate a same-block buy + sell-back round trip to detect honeypots, sell restrictions, hidden taxes, and admin proxy risk across 6 EVM chains + Solana.',
      parameters: {
        type: 'object',
        properties: { chain: { type: 'string', default: 'base' }, token: { type: 'string' } },
        required: ['token'],
      },
      execute: (args) => call('/v1/token-check', args),
    },
    txguard_check_signature: {
      description: 'Inspect EIP-712 typed data (Permit, Permit2, Seaport, SafeTx, ForwardRequest, CoW Order, EIP-3009) for drainers before signing.',
      parameters: {
        type: 'object',
        properties: { chain: { type: 'string', default: 'base' }, typedData: { type: 'object' } },
        required: ['typedData'],
      },
      execute: (args) => call('/v1/typed-data-check', args),
    },
    txguard_check_address: {
      description: 'Inspect an EVM or Solana address for burn-address risk, SELFDESTRUCT, unknown upgradeable proxies, or known protocol identity.',
      parameters: {
        type: 'object',
        properties: { chain: { type: 'string', default: 'base' }, address: { type: 'string' } },
        required: ['address'],
      },
      execute: (args) => call('/v1/address-check', args),
    },
  };
}
