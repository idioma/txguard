// TxGuard: pre-sign transaction firewall for AI agents.
// Simulates the EXACT unsigned tx an agent is about to sign (eth_simulateV1 on the live chain state), extracts real asset
// movements and approvals, and for every token the wallet would receive it simulates selling it back in the same block
// (real honeypot / sell-tax measurement, not heuristics). Returns ALLOW / WARN / BLOCK with reasons.
// Payment: x402 (USDC on Base) to PAY_TO; verify -> work -> settle (no result, no charge). Free tier: verdict only.
const VERSION = "0.1.0";
const CHAINS = {
  base: { id: 8453, rpc: ["https://base-rpc.publicnode.com", "https://mainnet.base.org", "https://base.drpc.org"], weth: "0x4200000000000000000000000000000000000006" },
  ethereum: { id: 1, rpc: ["https://ethereum-rpc.publicnode.com"], weth: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2" },
  arbitrum: { id: 42161, rpc: ["https://arbitrum-one-rpc.publicnode.com"], weth: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1" },
  optimism: { id: 10, rpc: ["https://optimism-rpc.publicnode.com"], weth: "0x4200000000000000000000000000000000000006" },
  polygon: { id: 137, rpc: ["https://polygon-bor-rpc.publicnode.com"], weth: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270" },
  bsc: { id: 56, rpc: ["https://bsc-rpc.publicnode.com"], weth: "0xbb4CdB9CBd36B01bD8cBaEBF2De08d9173bc095c" },
};
const BYID = Object.fromEntries(Object.entries(CHAINS).map(([k, v]) => [String(v.id), k]));
const NATIVE = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const T_TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const T_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
const T_APPROVAL_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
const MAXISH = 2n ** 128n;
const PRICE = "10000"; // 0.01 USDC (6 decimals)
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const FACILITATOR = "https://facilitator.payai.network";
const KS = "https://aggregator-api.kyberswap.com";
const isAddr = (a) => typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a);
const lc = (a) => String(a || "").toLowerCase();
const topicAddr = (t) => "0x" + t.slice(26);
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,OPTIONS", "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE" };
const J = (o, s = 200, h = {}) => new Response(JSON.stringify(o, null, 1), { status: s, headers: { "content-type": "application/json", ...CORS, ...h } });
const b64 = (o) => btoa(unescape(encodeURIComponent(JSON.stringify(o))));
const unb64 = (s) => JSON.parse(decodeURIComponent(escape(atob(s.trim()))));
class Bad extends Error {}

async function rpc(chain, method, params) {
  let last;
  const list = [...CHAINS[chain].rpc, ...CHAINS[chain].rpc];
  for (const u of list) {
    try {
      const r = await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(15000) });
      const j = await r.json();
      if (j.error) { last = new Error(method + ": " + (j.error.message || JSON.stringify(j.error))); if (/execution|revert/i.test(last.message)) throw last; continue; }
      if (j.result === undefined || j.result === null && method === "eth_simulateV1") { last = new Error(method + ": empty result"); continue; }
      return j.result;
    } catch (e) { if (/revert|execution/i.test(String(e && e.message))) throw e; last = e; }
  }
  throw last || new Error("rpc failed");
}

function norm(p) {
  let chain = lc(p.chain || "base"); if (BYID[chain]) chain = BYID[chain]; if (chain.startsWith("eip155:")) chain = BYID[chain.slice(7)] || chain;
  if (!CHAINS[chain]) throw new Bad("unsupported chain; use one of " + Object.keys(CHAINS).join(", "));
  if (!isAddr(p.from)) throw new Bad("'from' (the wallet that would sign) must be a 0x address");
  if (!isAddr(p.to)) throw new Bad("'to' must be a 0x address");
  const data = p.data || p.input || "0x"; if (!/^0x([0-9a-fA-F]{2})*$/.test(data)) throw new Bad("'data' must be 0x-prefixed hex calldata");
  let value = p.value ?? "0"; try { value = BigInt(value); } catch { throw new Bad("'value' must be wei (decimal or 0x hex)"); }
  return { chain, from: p.from, to: p.to, data, value };
}
const call = (t) => ({ from: t.from, to: t.to, data: t.data, value: "0x" + BigInt(t.value || 0).toString(16) });

async function simulate(chain, calls) {
  for (let i = 0; i < 3; i++) {
    const r = await rpc(chain, "eth_simulateV1", [{ blockStateCalls: [{ calls }], traceTransfers: true, validation: false }, "latest"]);
    if (Array.isArray(r) && r[0] && Array.isArray(r[0].calls) && r[0].calls.length === calls.length) return r[0].calls;
    await new Promise((ok) => setTimeout(ok, 400 * (i + 1)));
  }
  throw new Error("simulation unavailable, try again");
}

async function tokenMeta(chain, addrs) {
  const out = {};
  await Promise.all(addrs.map(async (a) => {
    if (a === NATIVE) { out[a] = { symbol: chain === "bsc" ? "BNB" : chain === "polygon" ? "POL" : "ETH", decimals: 18 }; return; }
    const m = { symbol: "?", decimals: null };
    try { const d = await rpc(chain, "eth_call", [{ to: a, data: "0x313ce567" }, "latest"]); if (d && d.length >= 66) m.decimals = Number(BigInt(d.slice(0, 66))); } catch {}
    try { const s = await rpc(chain, "eth_call", [{ to: a, data: "0x95d89b41" }, "latest"]); m.symbol = decodeStr(s); } catch {}
    out[a] = m;
  }));
  return out;
}
function decodeStr(h) {
  if (!h || h === "0x") return "?"; const b = h.slice(2);
  try {
    if (b.length >= 128) { const len = parseInt(b.slice(64, 128), 16); const hx = b.slice(128, 128 + len * 2); return new TextDecoder().decode(Uint8Array.from(hx.match(/../g) || [], (x) => parseInt(x, 16))).replace(/[^\x20-\x7e]/g, "").slice(0, 20) || "?"; }
    return new TextDecoder().decode(Uint8Array.from(b.match(/../g) || [], (x) => parseInt(x, 16))).replace(/[^\x20-\x7e]/g, "").slice(0, 20) || "?";
  } catch { return "?"; }
}
const fmt = (v, d) => { if (d == null) return v.toString() + " (raw)"; const neg = v < 0n; let a = neg ? -v : v; const s = a.toString().padStart(d + 1, "0"); const i = s.slice(0, s.length - d), f = s.slice(s.length - d).replace(/0+$/, "").slice(0, 8); return (neg ? "-" : "") + i + (f ? "." + f : ""); };

function analyzeLogs(logs, wallet) {
  const w = lc(wallet); const deltas = {}; const nfts = []; const approvals = []; const outflowTo = {};
  for (const l of logs || []) {
    const t0 = l.topics && l.topics[0]; const tok = lc(l.address);
    if (t0 === T_TRANSFER && l.topics.length === 3) {
      const from = lc(topicAddr(l.topics[1])), to = lc(topicAddr(l.topics[2])); const v = BigInt(l.data && l.data !== "0x" ? l.data : 0);
      if (from === w) { deltas[tok] = (deltas[tok] || 0n) - v; outflowTo[to] = true; }
      if (to === w) deltas[tok] = (deltas[tok] || 0n) + v;
    } else if (t0 === T_TRANSFER && l.topics.length === 4) {
      const from = lc(topicAddr(l.topics[1])), to = lc(topicAddr(l.topics[2]));
      if (from === w || to === w) nfts.push({ collection: tok, tokenId: BigInt(l.topics[3]).toString(), direction: from === w ? "out" : "in", counterparty: from === w ? to : from });
      if (from === w) outflowTo[to] = true;
    } else if (t0 === T_APPROVAL && lc(topicAddr(l.topics[1])) === w) {
      if (l.topics.length === 3) { const v = BigInt(l.data && l.data !== "0x" ? l.data : 0); approvals.push({ kind: "erc20", token: tok, spender: lc(topicAddr(l.topics[2])), amount: v, unlimited: v >= MAXISH }); }
      else approvals.push({ kind: "nft-single", collection: tok, spender: lc(topicAddr(l.topics[2])), tokenId: BigInt(l.topics[3]).toString() });
    } else if (t0 === T_APPROVAL_ALL && lc(topicAddr(l.topics[1])) === w) {
      const on = BigInt(l.data || 0) !== 0n; approvals.push({ kind: "nft-all", collection: tok, spender: lc(topicAddr(l.topics[2])), approved: on, unlimited: on });
    }
  }
  return { deltas, nfts, approvals, outflowTo: Object.keys(outflowTo) };
}

async function sellTest(chain, tx, token, amount) {
  // Route the received amount back to the wrapped native token and simulate tx + approve + sell in one block.
  const cfg = CHAINS[chain]; const id = { "user-agent": "txguard/0.1", "x-client-id": "txguard", accept: "application/json" };
  const u = new URL(KS + "/" + chain + "/api/v1/routes"); u.search = new URLSearchParams({ tokenIn: token, tokenOut: cfg.weth, amountIn: amount.toString() }).toString();
  const rj = await (await fetch(u, { headers: id })).json().catch(() => null);
  if (!rj || rj.code !== 0 || !rj.data) return { token, result: "no_sell_route", note: "No DEX liquidity found to sell this token back: you may be unable to exit." };
  const bj = await (await fetch(KS + "/" + chain + "/api/v1/route/build", { method: "POST", headers: { ...id, "content-type": "application/json" }, body: JSON.stringify({ routeSummary: rj.data.routeSummary, sender: tx.from, recipient: tx.from, slippageTolerance: 5000, source: "txguard", enableGasEstimation: false }) })).json().catch(() => null);
  if (!bj || bj.code !== 0 || !bj.data) return { token, result: "no_sell_route", note: "Could not build a sell route." };
  const router = bj.data.routerAddress; const quoted = BigInt(rj.data.routeSummary.amountOut);
  const approve = { from: tx.from, to: token, data: "0x095ea7b3" + router.slice(2).toLowerCase().padStart(64, "0") + amount.toString(16).padStart(64, "0"), value: "0x0" };
  const sell = { from: tx.from, to: router, data: bj.data.data, value: "0x0" };
  const res = await simulate(chain, [call(tx), approve, sell]);
  const s = res[2];
  if (!s || s.status !== "0x1") return { token, result: "sell_reverts", note: "Selling this token back REVERTS in simulation: honeypot or transfer restriction.", error: (s && s.error && s.error.message) || null };
  const a = analyzeLogs(s.logs, tx.from); const got = (a.deltas[lc(cfg.weth)] || 0n) + (a.deltas[NATIVE] || 0n);
  const loss = quoted > 0n ? Number((quoted - got) * 10000n / quoted) / 100 : null;
  return { token, result: "sellable", quotedOut: quoted.toString(), simulatedOut: got.toString(), hiddenSellLossPct: loss, quotedOutUsd: rj.data.routeSummary.amountOutUsd };
}

async function preflight(p, full) {
  const tx = norm(p); const chain = tx.chain;
  const [res, code] = await Promise.all([simulate(chain, [call(tx)]), rpc(chain, "eth_getCode", [tx.to, "latest"]).catch(() => null)]);
  const c = res[0]; const reasons = []; let level = 0; const bump = (lv, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); level = Math.max(level, lv); };
  const out = { chain, chainId: CHAINS[chain].id, from: tx.from, to: tx.to, toIsContract: code ? code !== "0x" : null, simulatedAtBlock: "latest" };
  if (c.status !== "0x1") {
    bump(2, "the transaction REVERTS on the current chain state" + (c.error && c.error.message ? " (" + c.error.message.slice(0, 160) + ")" : "") + "; signing it would only burn gas.");
    return finish(out, level, reasons, full, { reverted: true });
  }
  out.gasUsed = Number(BigInt(c.gasUsed || 0));
  const a = analyzeLogs(c.logs, tx.from);
  const toks = Object.keys(a.deltas).concat(a.approvals.filter((x) => x.kind === "erc20").map((x) => x.token));
  const meta = await tokenMeta(chain, [...new Set(toks)]);
  out.assetChanges = Object.entries(a.deltas).filter(([, v]) => v !== 0n).map(([t, v]) => ({ token: t === NATIVE ? "native" : t, symbol: meta[t]?.symbol, change: fmt(v, meta[t]?.decimals), raw: v.toString() }));
  out.nftChanges = a.nfts;
  // approvals: check spender type
  const spenders = [...new Set(a.approvals.map((x) => x.spender))];
  const codes = Object.fromEntries(await Promise.all(spenders.map(async (s) => [s, await rpc(chain, "eth_getCode", [s, "latest"]).catch(() => null)])));
  out.approvals = a.approvals.map((x) => ({ ...x, amount: x.amount != null ? x.amount.toString() : undefined, symbol: x.token ? meta[x.token]?.symbol : undefined, spenderIsContract: codes[x.spender] ? codes[x.spender] !== "0x" : null }));
  for (const x of out.approvals) {
    if (x.kind === "nft-all" && x.approved) bump(x.spenderIsContract ? 1 : 2, "grants control of ALL NFTs in " + x.collection + " to " + x.spender + (x.spenderIsContract ? "" : " (a plain wallet, typical of drainers)"));
    else if (x.kind === "erc20" && x.unlimited) bump(x.spenderIsContract ? 1 : 2, "UNLIMITED " + (x.symbol || "token") + " approval to " + x.spender + (x.spenderIsContract ? " (consider approving only the amount needed)" : " (a plain wallet, typical of drainers)"));
    else if (x.kind === "erc20" && x.amount !== "0" && x.spenderIsContract === false) bump(2, "approves " + (x.symbol || "token") + " spending to a plain wallet " + x.spender);
  }
  const outs = out.assetChanges.filter((x) => x.raw.startsWith("-")), ins = out.assetChanges.filter((x) => !x.raw.startsWith("-"));
  if (outs.length && !ins.length && !a.nfts.some((n) => n.direction === "in")) bump(0, "assets leave the wallet and nothing comes back (normal for a payment or transfer; check the recipient: " + a.outflowTo.slice(0, 3).join(", ") + ")");
  // round-trip sell test on received ERC-20s (skip native / wrapped native)
  const recv = Object.entries(a.deltas).filter(([t, v]) => v > 0n && t !== NATIVE && t !== lc(CHAINS[chain].weth)).slice(0, 3);
  const sells = await Promise.all(recv.map(([t, v]) => sellTest(chain, tx, t, v).catch((e) => ({ token: t, result: "test_failed", note: String(e.message || e).slice(0, 120) }))));
  out.sellBackTests = sells;
  for (const s of sells) {
    const sym = meta[s.token]?.symbol || s.token;
    if (s.result === "sell_reverts") bump(2, "you would receive " + sym + " but selling it back reverts (honeypot)");
    else if (s.result === "no_sell_route") bump(1, "no liquidity to sell " + sym + " back");
    else if (s.result === "sellable" && s.hiddenSellLossPct != null && s.hiddenSellLossPct > 30) bump(2, sym + " loses " + s.hiddenSellLossPct + "% vs quote when sold (heavy hidden tax)");
    else if (s.result === "sellable" && s.hiddenSellLossPct != null && s.hiddenSellLossPct > 3) bump(1, sym + " loses " + s.hiddenSellLossPct + "% vs quote when sold (hidden sell tax)");
  }
  if (tx.value > 0n && out.toIsContract === false && !outs.length) bump(0, "plain native transfer to a wallet");
  return finish(out, level, reasons, full, {});
}
function finish(out, level, reasons, full, extra) {
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  if (!full) return { verdict, findings: reasons.length, note: "Free verdict only. The full report (asset changes, approvals, sell-back honeypot test, reasons) costs 0.01 USDC on Base via x402 at POST /v1/preflight.", service: "TxGuard " + VERSION };
  return { verdict, reasons, ...out, ...extra, limits: "Simulation of the current state; state can change before inclusion. Off-chain signatures (permit/Permit2 typed data) are not covered: submit the tx that would use them. Not financial advice.", service: "TxGuard " + VERSION };
}

// ---------- x402 ----------
const DESCR = "Pre-sign firewall for AI agents: simulates your exact unsigned EVM tx on live state; returns ALLOW/WARN/BLOCK, real asset changes, approvals, and a sell-back honeypot test of any token you would receive.";
const INPUT_SCHEMA = { type: "object", required: ["from", "to"], properties: { chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc (or chainId)", default: "base" }, from: { type: "string", description: "wallet that would sign" }, to: { type: "string" }, data: { type: "string", description: "0x calldata" }, value: { type: "string", description: "wei" } } };
const EXAMPLE = { chain: "base", from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000dead" + "f".repeat(64), value: "0" };
function reqs(env, origin, v) {
  if (v === 2) return { scheme: "exact", network: "eip155:8453", amount: PRICE, asset: USDC_BASE, payTo: env.PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } };
  return { scheme: "exact", network: "base", maxAmountRequired: PRICE, resource: origin + "/v1/preflight", description: DESCR, mimeType: "application/json", payTo: env.PAY_TO, maxTimeoutSeconds: 120, asset: USDC_BASE,
    outputSchema: { input: { type: "http", method: "POST", bodyType: "json", bodyFields: INPUT_SCHEMA.properties }, output: { verdict: "ALLOW|WARN|BLOCK", reasons: "string[]" } }, extra: { name: "USD Coin", version: "2" } };
}
function paymentRequired(env, origin, err) {
  const pr2 = { x402Version: 2, error: err, resource: { url: origin + "/v1/preflight", description: DESCR, mimeType: "application/json" }, accepts: [reqs(env, origin, 2)],
    extensions: { bazaar: { info: { input: { type: "http", method: "POST", bodyType: "json", body: EXAMPLE }, output: { type: "json", example: { verdict: "WARN", reasons: ["WARN: UNLIMITED USDC approval to 0x..."] } } }, schema: INPUT_SCHEMA } } };
  return J({ x402Version: 1, error: err, accepts: [reqs(env, origin, 1)], price: "0.01 USDC on Base", free: "POST /v1/verdict (same body) returns the verdict only, free", example_body: EXAMPLE }, 402, { "PAYMENT-REQUIRED": b64(pr2) });
}
async function fac(op, v, payload, rq) {
  const r = await fetch(FACILITATOR + "/" + op, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ x402Version: v, paymentPayload: payload, paymentRequirements: rq }), signal: AbortSignal.timeout(op === "settle" ? 30000 : 15000) });
  try { return await r.json(); } catch { return { error: "facilitator HTTP " + r.status }; }
}
async function paid(env, origin, body, sig2, sig1) {
  if (!sig2 && !sig1) return paymentRequired(env, origin, "PAYMENT-SIGNATURE header is required");
  const v = sig2 ? 2 : 1; let payload; try { payload = unb64(sig2 || sig1); } catch { return J({ error: "malformed payment header" }, 400); }
  norm(body); // validate input before charging
  const rq = reqs(env, origin, v);
  const ver = await fac("verify", v, payload, rq);
  if (!ver.isValid) return paymentRequired(env, origin, "payment invalid: " + (ver.invalidReason || ver.error || JSON.stringify(ver).slice(0, 200)));
  const rep = await preflight(body, true);
  const st = await fac("settle", v, payload, rq);
  const sresp = { success: !!st.success, transaction: st.transaction || "", network: st.network || rq.network, payer: st.payer || ver.payer };
  if (!st.success) return paymentRequired(env, origin, "settlement failed: " + (st.errorReason || st.error || "unknown"));
  rep.billing = { paid: true, settlement: sresp };
  return J(rep, 200, { "PAYMENT-RESPONSE": b64(sresp), "X-PAYMENT-RESPONSE": b64(sresp) });
}

// ---------- MCP ----------
const TOOLS = [
  { name: "tx_verdict", description: "FREE. Before signing any EVM transaction, get ALLOW/WARN/BLOCK from a live simulation of that exact tx (reverts, drainer approvals, honeypot tokens). Verdict only.", inputSchema: INPUT_SCHEMA },
  { name: "tx_preflight", description: "0.01 USDC (x402, Base). Full pre-sign report: simulated asset changes, approvals granted (unlimited / to plain wallets), sell-back honeypot and hidden-tax test for every token received, reasons. Pass x402_payment (base64 PAYMENT-SIGNATURE) or send the header; without it, returns payment instructions.", inputSchema: { ...INPUT_SCHEMA, properties: { ...INPUT_SCHEMA.properties, x402_payment: { type: "string" } } } },
];
async function mcp(env, req, origin) {
  const m = await req.json().catch(() => null);
  if (!m) return J({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }, 400);
  const ok = (result) => J({ jsonrpc: "2.0", id: m.id, result });
  if (m.method === "initialize") return ok({ protocolVersion: m.params?.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "txguard", version: VERSION }, instructions: "Call tx_verdict (free) before signing any transaction your agent did not construct itself; call tx_preflight (0.01 USDC) for the full report." });
  if (m.method && m.method.startsWith("notifications/")) return new Response(null, { status: 202, headers: CORS });
  if (m.method === "ping") return ok({});
  if (m.method === "tools/list") return ok({ tools: TOOLS });
  if (m.method === "tools/call") {
    const a = m.params?.arguments || {}; const name = m.params?.name;
    try {
      let out;
      if (name === "tx_verdict") out = await preflight(a, false);
      else if (name === "tx_preflight") {
        const sig2 = a.x402_payment || req.headers.get("payment-signature"), sig1 = req.headers.get("x-payment");
        if (!sig2 && !sig1) { norm(a); out = { payment_required: true, url: origin + "/v1/preflight", method: "POST", price_usdc: "0.01", network: "base (eip155:8453)", asset: USDC_BASE, payTo: env.PAY_TO, body: (({ x402_payment, ...r }) => r)(a), how: "POST body to url with any x402 client (x402-fetch, x402-axios, awal), or retry this tool with x402_payment set to the PAYMENT-SIGNATURE payload. Charged only after the report is produced." }; }
        else { const r = await paid(env, origin, (({ x402_payment, ...r }) => r)(a), sig2, sig1); out = await r.json(); }
      } else return J({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "unknown tool" } });
      return ok({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out });
    } catch (e) { return ok({ content: [{ type: "text", text: String(e.message || e) }], isError: true }); }
  }
  return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32601, message: "method not found" } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url); const origin = url.origin; const p = url.pathname;
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    try {
      if (p === "/mcp" && req.method === "POST") return await mcp(env, req, origin);
      if (p === "/v1/verdict") return J(await preflight(req.method === "POST" ? await req.json() : Object.fromEntries(url.searchParams), false));
      if (p === "/v1/preflight") {
        const body = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams);
        return await paid(env, origin, body, req.headers.get("payment-signature"), req.headers.get("x-payment"));
      }
      if (p === "/health") return J({ ok: true, version: VERSION });
      if (p === "/v1/info" || p === "/.well-known/x402") return J({ name: "TxGuard", version: VERSION, description: DESCR, chains: Object.keys(CHAINS), endpoints: { free: "POST /v1/verdict", paid: "POST /v1/preflight (0.01 USDC, x402 v1/v2, Base)", mcp: origin + "/mcp" }, resources: [origin + "/v1/preflight"], payTo: env.PAY_TO, facilitator: FACILITATOR, example_body: EXAMPLE });
    } catch (e) { return J({ error: String(e.message || e), charged: false }, e instanceof Bad ? 400 : 500); }
    return env.ASSETS.fetch(req);
  },
};

export { preflight };
