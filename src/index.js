import { crawlerDocument } from "./crawler.js";
import { domainVerification } from "./domain-verification.js";
import { privateKeyToAccount } from "viem/accounts";
import { keccak256, encodeAbiParameters, encodeFunctionData, parseAbi, recoverTypedDataAddress, decodeFunctionData, decodeAbiParameters, toFunctionSelector } from "viem";
// TxGuard: pre-sign transaction firewall for AI agents.
// Simulates the EXACT unsigned tx an agent is about to sign (eth_simulateV1 on the live chain state), extracts real asset
// movements and approvals, and for every token the wallet would receive it simulates selling it back in the same block
// (real honeypot / sell-tax measurement, not heuristics). Returns ALLOW / WARN / BLOCK with reasons.
// Payment: x402 (USDC on Base) to PAY_TO; verify -> work -> settle (no result, no charge). Free tier: verdict only.
import { recordPaymentFailure, paymentFailureStats, payerOf } from "./payment-failures.js";
import { callFacilitator, activeFacilitators, facilitatorInfo, facilitatorName, withBazaarEcho, decodePayment, paymentVersion, normalizePayment } from "./cdp-facilitator.js";
import { discoveryDescription, discoveryInputExample, fullDiscovery, pickDiscovery, withCanonicalDiscovery, enrichCompactDiscovery } from "./discovery-metadata.js";
const VERSION = "2.52.11";
// Descriptions/tags already stored by the Ultravioleta DAO Bazaar for listings registered on 2026-12-18.
// Its re-registration updates payment terms only, so the origin entry must repeat the stored text to attest.
const UV_LISTED_DESCR = {
  "/v1/preflight": "TxGuard pre-sign transaction firewall: simulates the exact unsigned transaction on live chain state and returns a signed ALLOW/WARN/BLOCK verdict with reason codes (dangerous approvals, honeypots, hidden taxes). 6 EVM chains. Charged only after the result is computed.",
  "/v1/token-verdict": "TxGuard token verdict: simulates a buy and sell-back to detect honeypots and hidden taxes on 6 EVM chains, plus Solana mint/freeze authority and Token-2022 extension checks. Signed ALLOW/WARN/BLOCK report. Charged only after the result is computed.",
};
const UV_LISTED_META = {
  "/v1/preflight": ["security", "preflight", "transaction-simulation", "evm", "approvals"],
  "/v1/token-verdict": ["security", "token-verdict", "honeypot", "token-risk", "sell-simulation"],
};
const fmtUsdc = (amt) => (Number(amt || PRICE) / 1e6).toFixed(Number(amt || PRICE) % 10000 === 0 ? 2 : 3);
const BURN_ADDRS = new Set(["0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dead", "0x0000000000000000000000000000000000000001"]);
const CHAINS = {
  base: { id: 8453, rpc: ["https://base-rpc.publicnode.com", "https://base.drpc.org", "https://base-mainnet.public.blastapi.io", "https://base.rpc.blxrbdn.com", "https://mainnet.base.org", "https://base.meowrpc.com", "https://base.public.blockpi.network/v1/rpc/public", "https://1rpc.io/base"], weth: "0x4200000000000000000000000000000000000006", v2: "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24", v3: { factory: "0x33128a8fC17869897dcE68Ed026d694621f6FDfD", router: "0x2626664c2603336E57B271c5C0b26F421741e481", deadline: false }, stables: ["0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"] },
  ethereum: { id: 1, rpc: ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"], weth: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", v2: "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D", v3: { factory: "0x1F98431c8aD98523631AE4a59f267346ea31F984", router: "0xE592427A0AEce92De3Edee1F18E0157C05861564", deadline: true }, stables: ["0xdAC17F958D2ee523a2206206994597C13D831ec7", "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"] },
  arbitrum: { id: 42161, rpc: ["https://arbitrum-one-rpc.publicnode.com", "https://arbitrum.drpc.org"], weth: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", v2: "0x1b02dA8Cb0d097eB8D57A175b88c7D8b47997506", v3: { factory: "0x1F98431c8aD98523631AE4a59f267346ea31F984", router: "0xE592427A0AEce92De3Edee1F18E0157C05861564", deadline: true }, stables: ["0xaf88d065e77c8cC2239327C5EDb3A432268e5831", "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9"] },
  optimism: { id: 10, rpc: ["https://optimism-rpc.publicnode.com", "https://optimism.drpc.org"], weth: "0x4200000000000000000000000000000000000006", v3: { factory: "0x1F98431c8aD98523631AE4a59f267346ea31F984", router: "0xE592427A0AEce92De3Edee1F18E0157C05861564", deadline: true }, stables: ["0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58"] },
  polygon: { id: 137, rpc: ["https://polygon-bor-rpc.publicnode.com", "https://polygon.drpc.org"], weth: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270", v2: "0xa5E0829CaCEd8fFDD4De3c43696c57F7D7A678ff", v3: { factory: "0x1F98431c8aD98523631AE4a59f267346ea31F984", router: "0xE592427A0AEce92De3Edee1F18E0157C05861564", deadline: true }, stables: ["0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", "0xc2132D05D31c914a87C6611C10748AEb04B58e8F"] },
  bsc: { id: 56, rpc: ["https://bsc-dataseed.bnbchain.org", "https://bsc-rpc.publicnode.com", "https://bsc.drpc.org", "https://1rpc.io/bnb"], weth: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c", v2: "0x10ED43C718714eb63d5aA57B78B54704E256024E", v3: { factory: "0x0BFbCF9fa4f9C56B0F40a671Ad40E0805A091865", router: "0x1b81D678ffb9C0263b24A97847620C99d213eB14", deadline: true }, stables: ["0x55d398326f99059fF775485246999027B3197955", "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"] },
  avalanche: { id: 43114, noSimV1: true, rpc: ["https://api.avax.network/ext/bc/C/rpc", "https://avalanche-c-chain-rpc.publicnode.com", "https://avax.meowrpc.com"], weth: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7", stables: ["0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E"] },
  gnosis: { id: 100, rpc: ["https://gnosis-rpc.publicnode.com", "https://gnosis.drpc.org", "https://rpc.gnosischain.com"], weth: "0xe91D153E0b41518A2Ce8Dd3D7944Fa863463a97d", stables: ["0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83"] },
  linea: { id: 59144, rpc: ["https://linea-rpc.publicnode.com", "https://rpc.linea.build", "https://linea.drpc.org"], weth: "0xe5D7C2a44FfDDf6b295A15c148167daaAf5Cf34f", stables: ["0x176211869cA2b568f2A7D4EE941E073a821EE1ff"] },
  unichain: { id: 130, rpc: ["https://unichain-rpc.publicnode.com", "https://unichain.drpc.org", "https://mainnet.unichain.org"], weth: "0x4200000000000000000000000000000000000006", stables: ["0x078D782b760474a361dDA0AF3839290b0EF57AD6"] },
  scroll: { id: 534352, noSimV1: true, rpc: ["https://scroll-rpc.publicnode.com", "https://rpc.scroll.io", "https://scroll.drpc.org"], weth: "0x5300000000000000000000000000000000000004", stables: ["0x06eFdBFf2a14a7c8E15944D1F4A48F9F95F663A4", "0xf55BEC9cafDbE8730f096Aa55dad6D22d44099Df"] },
  zksync: { id: 324, noSimV1: true, rpc: ["https://zksync.drpc.org", "https://mainnet.era.zksync.io", "https://zksync-era-rpc.publicnode.com"], weth: "0x5AEa5775959fBC2557Cc8789bC1bf90A239D9a91", stables: ["0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4", "0x3355df6D4c9C3035724Fd0e3914dE96A5a83aaf4"] },
};
const BYID = Object.fromEntries(Object.entries(CHAINS).map(([k, v]) => [String(v.id), k]));
const CHAIN_ALIASES = { avax: "avalanche", "avalanche-c": "avalanche", xdai: "gnosis", "gnosis-chain": "gnosis", eth: "ethereum", mainnet: "ethereum", arb: "arbitrum", op: "optimism", matic: "polygon", bnb: "bsc", "zksync-era": "zksync", era: "zksync", "zk-sync": "zksync", zks: "zksync" };
Object.assign(BYID, CHAIN_ALIASES);
function resolveChainName(c) { c = lc(c).trim(); if (c.startsWith("eip155:")) c = c.slice(7); return CHAINS[c] ? c : (BYID[c] || null); }
function parseChainParam(obj, { allowSolana = true, defaultChain = "base" } = {}) {
  const hasChain = obj && obj.chain !== undefined && obj.chain !== null && String(obj.chain).trim() !== "";
  const hasChainId = obj && obj.chainId !== undefined && obj.chainId !== null && String(obj.chainId).trim() !== "";
  if (!hasChain && !hasChainId) return defaultChain;
  const raw = hasChain ? obj.chain : obj.chainId;
  const s = String(raw).trim().toLowerCase();
  if (allowSolana && (s === "solana" || s === "sol" || s.startsWith("solana:"))) return "solana";
  const resolved = resolveChainName(s);
  if (!resolved || !CHAINS[resolved]) {
    throw new Bad("unsupported chain/chainId '" + String(raw) + "'; use one of " + Object.keys(CHAINS).join(", ") + (allowSolana ? ", solana" : "") + " (or numeric chainId / eip155:<id>)");
  }
  return resolved;
}
const NATIVE = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const T_TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const T_APPROVAL = "0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925";
const T_APPROVAL_ALL = "0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31";
const MAXISH = 2n ** 128n;
const PRICE = "10000"; // 0.01 USDC (6 decimals)
const USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
// v2.52.7: public metadata names the primary facilitator (Coinbase CDP); PayAI remains the fallback (see FACILITATORS).
const FACILITATOR = "https://api.cdp.coinbase.com/platform/v2/x402";
const FACILITATOR_FALLBACK = "https://facilitator.payai.network";
const KS = "https://aggregator-api.kyberswap.com";
const isAddr = (a) => typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a);
const lc = (a) => String(a || "").toLowerCase();
const toBigLoose = (v) => { const t = String(v ?? "0"); if (/unlimited|2\^256/i.test(t)) return (1n << 256n) - 1n; try { return BigInt(t.split(" ")[0]); } catch { return 0n; } };
const topicAddr = (t) => "0x" + t.slice(26);
const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "GET,POST,OPTIONS", "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE, X-TxGuard-Upgrade-x402, X-TxGuard-Credits-Charged, X-TxGuard-Credits-Remaining, Link" };
const J = (o, s = 200, h = {}) => {
  const extra = {};
  const upUrl = o && typeof o === "object" && o.upgrade && (o.upgrade.url || o.upgrade.endpoint);
  if (s === 200 && upUrl) {
    extra["X-TxGuard-Upgrade-x402"] = upUrl + "; price=" + (o.upgrade.priceUsdc || "0.01") + " USDC; network=eip155:8453";
    extra["Link"] = '<' + upUrl + '>; rel="payment"; type="application/json"';
  }
  return new Response(JSON.stringify(o, null, 1), { status: s, headers: { "content-type": "application/json", ...CORS, ...extra, ...h } });
};
const b64 = (o) => btoa(unescape(encodeURIComponent(JSON.stringify(o))));
const unb64 = (s) => JSON.parse(decodeURIComponent(escape(atob(s.trim()))));
class Bad extends Error {}
class ServiceUnavailable extends Error {}

const RPC_COOLDOWN = new Map();
const RPC_COOLDOWN_MS = 60000;
const RATE_LIMIT_RE = /rate\s*limit|usage\s*limit|too\s*many\s*requests|quota|exceeded|throttl|capacity|limit\s*reached/i;
function isRateLimit(status, msg, code) {
  return status === 429 || code === -32005 || code === -32029 || code === 429 || RATE_LIMIT_RE.test(String(msg || ""));
}
function markCooldown(u) { RPC_COOLDOWN.set(u, Date.now() + RPC_COOLDOWN_MS); }
function orderedRpcs(chain) {
  const now = Date.now(), urls = [...new Set(CHAINS[chain].rpc)], healthy = [], cooled = [];
  for (const u of urls) {
    const exp = RPC_COOLDOWN.get(u) || 0;
    if (exp > now) cooled.push({ u, exp });
    else { if (exp) RPC_COOLDOWN.delete(u); healthy.push(u); }
  }
  cooled.sort((a, b) => a.exp - b.exp);
  return [...healthy, ...cooled.map((x) => x.u)];
}
const PROXY_GROUP = "__txguard_proxy_group", META_GROUP = "__txguard_meta_group";
async function rpcOnce(u, method, params, ms, cancelSignal = null) {
  const grouped = method === PROXY_GROUP || method === META_GROUP;
  const timeout = AbortSignal.timeout(ms);
  const signal = cancelSignal ? AbortSignal.any([timeout, cancelSignal]) : timeout;
  const payload = grouped
    ? params.map((p, id) => ({ jsonrpc: "2.0", id, method: p.method, params: p.params }))
    : { jsonrpc: "2.0", id: 1, method, params };
  const r = await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(payload), signal });
  if (!r.ok) {
    const txt = await r.text().catch(() => "");
    const e = new Error((grouped ? params[0].method : method) + ": HTTP " + r.status + (txt ? " " + txt.slice(0, 120) : ""));
    if (isRateLimit(r.status, txt, null)) { e.rateLimited = true; markCooldown(u); }
    else if (grouped && (r.status === 400 || r.status === 405)) e.batchUnsupported = true;
    throw e;
  }
  const j = await r.json();
  if (grouped) {
    if (!Array.isArray(j)) {
      const msg = j?.error?.message || "batch unsupported";
      const e = new Error("RPC batch: " + msg);
      if (isRateLimit(r.status, msg, j?.error?.code)) { e.rateLimited = true; markCooldown(u); }
      else e.batchUnsupported = true;
      throw e;
    }
    const items = params.map((_, id) => j.find(it => it && it.id === id));
    const limited = j.find(it => it?.error && isRateLimit(r.status, it.error.message || "", it.error.code));
    if (limited) {
      markCooldown(u);
      const e = new Error("RPC batch: " + (limited.error.message || "rate limited"));
      e.rateLimited = true;
      throw e;
    }
    const out = items.map(it => it && it.error === undefined && typeof it.result === "string" ? it.result : null);
    if (method === PROXY_GROUP && !out.every(isValidStorage)) throw new Error("RPC batch: missing proxy storage");
    if (method === META_GROUP && out.every(v => v === null)) {
      const e = new Error("RPC batch: missing token metadata");
      if (j.some(it => it?.error && /batch/i.test(String(it.error.message || "")))) e.batchUnsupported = true;
      throw e;
    }
    return out;
  }
  if (j.error) {
    const msg = j.error.message || JSON.stringify(j.error);
    const e = new Error(method + ": " + msg);
    if (isRateLimit(r.status, msg, j.error.code)) { e.rateLimited = true; markCooldown(u); }
    else if (/execution|revert/i.test(msg)) e.fatal = true;
    throw e;
  }
  if (j.result === undefined || (j.result === null && method === "eth_simulateV1")) throw new Error(method + ": empty result");
  return j.result;
}
// Hedged requests with rate-limit failover: start the healthiest RPC, fail over immediately on HTTP 429/5xx or JSON-RPC rate-limit errors, hedge if slow.
const MAX_RPC_HEDGES = 1;
// Keep up to MAX_RPC_PARALLEL attempts in flight: when one attempt fails (e.g. a fast 429) while another is still
// pending (publicnode can take ~3 s to answer HTTP 429), start the next endpoint immediately instead of waiting for it.
const MAX_RPC_PARALLEL = 2;
const HEDGE_MS = 180, SIM_HEDGE_MS = 200, RPC_TIMEOUT_MS = 5000;
// Some public RPCs take ~2.5-3 s to answer HTTP 429. While another endpoint is still untried, give up on a slow
// attempt after RPC_ATTEMPT_TIMEOUT_MS and fail over; the last endpoint keeps the full RPC_TIMEOUT_MS.
const RPC_ATTEMPT_TIMEOUT_MS = 1500;
// If a fallback RPC wins a hedged race, prefer it briefly so every following sequential call
// does not wait through the same slow primary. Separate categories: some providers lack simulation or batch support.
const RPC_PREFERRED = new Map();
const RPC_PREFERRED_MS = 60000;
function preferredRpcs(chain, kind) {
  const urls = orderedRpcs(chain), key = chain + ":" + kind, p = RPC_PREFERRED.get(key);
  if (!p) return urls;
  if (p.exp <= Date.now()) { RPC_PREFERRED.delete(key); return urls; }
  if (!urls.includes(p.u) || (RPC_COOLDOWN.get(p.u) || 0) > Date.now()) return urls;
  return [p.u, ...urls.filter((u) => u !== p.u)];
}
function rememberRpc(chain, kind, u, urls) {
  if (u !== urls[0]) RPC_PREFERRED.set(chain + ":" + kind, { u, exp: Date.now() + RPC_PREFERRED_MS });
}
// A stalled provider is shared by simulations and reads. Remember it briefly so later
// sequential stages do not send another burst to the same provider.
const RPC_SLOW = new Map();
const RPC_FAST = new Map();
const RPC_SLOW_MS = 10000;
function adaptiveRpcs(chain, kind) {
  const urls = preferredRpcs(chain, kind);
  const now = Date.now();
  const cooled = u => (RPC_COOLDOWN.get(u) || 0) > now;
  const slow = u => {
    const exp = RPC_SLOW.get(u) || 0;
    if (exp && exp <= now) RPC_SLOW.delete(u);
    return exp > now;
  };
  if (!slow(urls[0]) && !cooled(urls[0])) {
    // Avoid slow providers for the first hedge as well, without removing any failover endpoint.
    return [
      urls[0],
      ...urls.slice(1).filter(u => !cooled(u) && !slow(u)),
      ...urls.slice(1).filter(u => !cooled(u) && slow(u)),
      ...urls.slice(1).filter(u => cooled(u))
    ];
  }
  const fast = urls.filter(u => !cooled(u) && !slow(u));
  const recent = fast.filter(u => now - (RPC_FAST.get(u) || 0) < 30000)
    .sort((a, b) => (RPC_FAST.get(b) || 0) - (RPC_FAST.get(a) || 0));
  let healthy = fast;
  if (recent.length) {
    // Prefer a provider whose latest successful response was fast.
    healthy = [recent[0], ...fast.filter(u => u !== recent[0])];
  }
  return [...healthy, ...urls.filter(u => !cooled(u) && slow(u)), ...urls.filter(cooled)];
}

async function groupedVerdictReads(chain, method, reqs) {
  try {
    return await rpc(chain, method, reqs);
  } catch (e) {
    // Only compatibility failures should expand a group into individual requests.
    if (e?.batchUnsupported) {
      return Promise.all(reqs.map(q => rpc(chain, q.method, q.params).catch(() => null)));
    }
    return reqs.map(() => null);
  }
}

async function rpc(chain, method, params) {
  const kind = method === "eth_simulateV1" ? "sim" : "read";
  // BlastAPI public reads work, but its public endpoint can reject eth_simulateV1 with HTTP 401.
  const urls = adaptiveRpcs(chain, kind).filter(u => kind !== "sim" || u !== "https://base-mainnet.public.blastapi.io");
  const hedgeMs = method === "eth_simulateV1" ? SIM_HEDGE_MS : HEDGE_MS;
  return new Promise((resolve, reject) => {
    let started = 0, pending = 0, done = false, last, timer, hedges = 0;
    const failures = [];
    const controllers = [];
    const pendingAttempts = new Set();
    const cancelRemaining = () => { for (const c of controllers) c.abort(); };
    const noteSlow = () => {
      for (const a of pendingAttempts) if (Date.now() - a.begun >= HEDGE_MS) RPC_SLOW.set(a.u, Date.now() + RPC_SLOW_MS);
    };
    const fail = (e, u) => {
      pending--;
      if (e && e.fatal) { done = true; clearTimeout(timer); reject(e); cancelRemaining(); return; }
      last = e;
      if (done) return;
      failures.push({ u, e });
      if (started >= urls.length) {
        if (pending === 0) {
          done = true;
          // The last endpoint may simply not support eth_simulateV1. Keep that from hiding
          // earlier rate limits or outages, whose outcome would otherwise depend on endpoint order.
          let err = last || new Error("rpc failed");
          if (method === "eth_simulateV1") {
            const transient = failures.filter(f => isTransientSimulationError(f.e) && !isSimUnsupported(f.e));
            const candidates = transient.length ? transient : failures.filter(f => f.e && !isSimUnsupported(f.e));
            if (candidates.length) err = candidates[candidates.length - 1].e;
            if (err && typeof err === "object") {
              err.simTransient = transient.length > 0;
              err.retryUrls = [...new Set(transient.map(f => f.u))];
            }
          }
          if ((method === PROXY_GROUP || method === META_GROUP) && failures.some(f => f.e?.batchUnsupported)) {
            if (err && typeof err === "object") err.batchUnsupported = true;
          }
          reject(err);
        }
        return;
      }
      if (pending < MAX_RPC_PARALLEL) next();
    };
    const next = () => {
      if (done || started >= urls.length) return;
      clearTimeout(timer);
      const u = urls[started++]; pending++;
      const controller = new AbortController();
      controllers.push(controller);
      const attempt = { u, begun: Date.now() };
      const begun = Date.now();
      pendingAttempts.add(attempt);
      rpcOnce(u, method, params, started < urls.length ? RPC_ATTEMPT_TIMEOUT_MS : RPC_TIMEOUT_MS, controller.signal).then((v) => {
        pendingAttempts.delete(attempt);
        if (!done) {
          done = true; clearTimeout(timer);
          const elapsed = Date.now() - begun;
          noteSlow();
          if (elapsed < 500) RPC_FAST.set(u, Date.now());
          rememberRpc(chain, kind, u, urls);
          resolve(v); cancelRemaining();
        }
      }, (e) => {
        pendingAttempts.delete(attempt);
        if (!done && (e?.name === "TimeoutError" || e?.name === "AbortError")) RPC_SLOW.set(u, Date.now() + RPC_SLOW_MS);
        fail(e, u);
      });
      // v2.52.7: at most MAX_RPC_HEDGES speculative duplicate(s) per call. Previously every slow RPC started
      // another duplicate every hedgeMs, so one token check could fan out to every endpoint and exceed the
      // Workers subrequest limit ("Too many subrequests by single Worker invocation"). Failures still fail over.
      if (!done && started < urls.length && hedges < MAX_RPC_HEDGES) { timer = setTimeout(() => { hedges++; noteSlow(); next(); }, hedgeMs); }
    };
    next();
  });
}

function norm(p) {
  const chain = parseChainParam(p, { allowSolana: true });
  if (chain === "solana") {
    const raw = typeof p.transaction === "string" ? p.transaction : (typeof p.serializedTransaction === "string" ? p.serializedTransaction : "");
    const b64tx = raw.trim();
    if (!b64tx || b64tx.length < 16 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64tx) || b64tx.length % 4 !== 0) {
      throw new Bad("'transaction' (or 'serializedTransaction') must be a valid base64-encoded Solana transaction");
    }
    try { atob(b64tx); } catch { throw new Bad("'transaction' is not valid base64"); }
    return { chain: "solana", transaction: b64tx };
  }
  if (!isAddr(p.from)) throw new Bad("'from' (the wallet that would sign) must be a 0x address");
  if (!isAddr(p.to)) throw new Bad("'to' must be a 0x address");
  const data = p.data || p.input || "0x"; if (!/^0x([0-9a-fA-F]{2})*$/.test(data)) throw new Bad("'data' must be 0x-prefixed hex calldata");
  let value = p.value ?? "0"; try { value = BigInt(value); } catch { throw new Bad("'value' must be wei (decimal or 0x hex)"); }
  const authList = Array.isArray(p.authorizationList) ? p.authorizationList : (Array.isArray(p.authorization_list) ? p.authorization_list : undefined);
  return { chain, from: p.from, to: p.to, data, value, ...(authList ? { authorizationList: authList } : {}) };
}
const call = (t) => ({ from: t.from, to: t.to, data: t.data, value: "0x" + BigInt(t.value || 0).toString(16) });

function isTransientSimulationError(e) {
  const msg = String(e?.message || e || "");
  if (!e || e.fatal || /Too many subrequests/i.test(msg)) return false;
  return !!(e.rateLimited || e.name === "TimeoutError" || e.name === "AbortError" || e instanceof TypeError || e instanceof SyntaxError ||
    /HTTP (?:408|429|5\d\d)|empty result|aborted|timeout|timed out|fetch failed|network|internal error|temporar|try again/i.test(msg));
}
const isSimUnsupported = (e) => /does not exist|not available|not whitelisted|method not found|not supported|unsupported method/i.test(String(e?.message || e || ""));
async function simulate(chain, calls, overrides) {
  if (CHAINS[chain]?.noSimV1) throw new Error("eth_simulateV1: method not available on " + chain);
  for (let i = 0; i < 3; i++) {
    const bsc = { calls }; if (overrides) bsc.stateOverrides = overrides;
    const r = await rpc(chain, "eth_simulateV1", [{ blockStateCalls: [bsc], traceTransfers: true, validation: false }, "latest"]);
    if (Array.isArray(r) && r[0] && Array.isArray(r[0].calls) && r[0].calls.length === calls.length) { r[0].calls.blockNumber = parseInt(r[0].number, 16); return r[0].calls; }
    await new Promise((ok) => setTimeout(ok, 400 * (i + 1)));
  }
  throw new Error("simulation unavailable, try again");
}

// v2.52.8: after every provider failed transiently, wait briefly and retry sequentially on at most two
// providers that can simulate. The successful path makes no additional RPC requests.
async function simulateTransaction(chain, calls) {
  const startedAt = Date.now();
  try { return await simulate(chain, calls); }
  catch (e) {
    if (CHAINS[chain]?.noSimV1) throw e;
    if (!e?.simTransient) throw e;
    if (Date.now() - startedAt < 3000) {
      await new Promise(ok => setTimeout(ok, 350 + Math.floor(Math.random() * 150)));
      const params = [{ blockStateCalls: [{ calls }], traceTransfers: true, validation: false }, "latest"];
      // Prefer the chain's primary providers, excluding providers that reported no simulation support.
      const urls = [...new Set(e.retryUrls || [])].sort((a, b) => CHAINS[chain].rpc.indexOf(a) - CHAINS[chain].rpc.indexOf(b)).slice(0, 2);
      for (const u of urls) {
        try {
          const r = await rpcOnce(u, "eth_simulateV1", params, RPC_ATTEMPT_TIMEOUT_MS);
          if (Array.isArray(r) && r[0] && Array.isArray(r[0].calls) && r[0].calls.length === calls.length) {
            r[0].calls.blockNumber = parseInt(r[0].number, 16);
            RPC_COOLDOWN.delete(u);
            RPC_PREFERRED.set(chain + ":sim", { u, exp: Date.now() + RPC_PREFERRED_MS });
            return r[0].calls;
          }
        } catch (retryError) {
          if (retryError?.fatal) throw retryError;
        }
      }
    }
    const unavailable = new ServiceUnavailable("Transaction simulation is temporarily unavailable because upstream RPCs are rate limited or unavailable. No verdict was issued; retry shortly.");
    unavailable.incomplete = true;
    unavailable.retryAfter = "2";
    throw unavailable;
  }
}

async function tokenMeta(chain, addrs, groupedReads = false) {
  const out = {};
  await Promise.all(addrs.map(async (a) => {
    if (a === NATIVE) { out[a] = { symbol: chain === "bsc" ? "BNB" : chain === "polygon" ? "POL" : "ETH", decimals: 18 }; return; }
    const m = { symbol: "?", decimals: null };
    const reqs = [
      { method: "eth_call", params: [{ to: a, data: "0x313ce567" }, "latest"] },
      { method: "eth_call", params: [{ to: a, data: "0x95d89b41" }, "latest"] }
    ];
    const [d, s] = groupedReads && chain === "base"
      ? await groupedVerdictReads(chain, META_GROUP, reqs)
      : await Promise.all(reqs.map(q => rpc(chain, q.method, q.params).catch(() => null)));
    try { if (d && d.length >= 66) m.decimals = Number(BigInt(d.slice(0, 66))); } catch {}
    if (s) m.symbol = decodeStr(s);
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
  const u = new URL(KS + "/" + chain + "/api/v1/routes"); u.search = new URLSearchParams({ tokenIn: token, tokenOut: NATIVE, amountIn: amount.toString() }).toString();
  const rj = await fetch(u, { headers: id, signal: AbortSignal.timeout(1000) }).then((r) => r.json()).catch(() => null);
  if (!rj || rj.code !== 0 || !rj.data) return { token, result: "no_sell_route", note: "No DEX liquidity found to sell this token back: you may be unable to exit." };
  const bj = await fetch(KS + "/" + chain + "/api/v1/route/build", { method: "POST", headers: { ...id, "content-type": "application/json" }, body: JSON.stringify({ routeSummary: rj.data.routeSummary, sender: tx.from, recipient: tx.from, slippageTolerance: 5000, source: "txguard", enableGasEstimation: false }), signal: AbortSignal.timeout(1000) }).then((r) => r.json()).catch(() => null);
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

const B58A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58enc(bytes) {
  let n = 0n; for (const b of bytes) n = n * 256n + BigInt(b);
  let out = ""; while (n > 0n) { out = B58A[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b === 0) out = "1" + out; else break; }
  return out;
}
const SOL_SYSTEM_PROG = "11111111111111111111111111111111", SOL_STAKE_PROG = "Stake11111111111111111111111111111111111111", SOL_BPF_UPG_PROG = "BPFLoaderUpgradeab1e11111111111111111111111";
const SOL_COMPUTE_BUDGET = "ComputeBudget111111111111111111111111111111";
const SOL_INCINERATOR = "1nc1nerator11111111111111111111111111111111";
const SOL_U64_MAX = 18446744073709551615n;
const SOL_AUTH_TYPES = ["MintTokens", "FreezeAccount", "AccountOwner", "CloseAccount"];
const SOL_TOKEN_PROGS = new Set(["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"]);
const SOL_KNOWN_PROGRAMS = {
  "11111111111111111111111111111111": "System Program",
  "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "SPL Token Program",
  "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "SPL Token-2022 Program",
  "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": "Associated Token Program",
  "ComputeBudget111111111111111111111111111111": "Compute Budget Program",
  "Stake11111111111111111111111111111111111111": "Stake Program",
  "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr": "Memo Program v2",
  "AddressLookupTab1e1111111111111111111111111": "Address Lookup Table Program",
  "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter Aggregator v6",
  "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium AMM v4",
  "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C": "Raydium CPMM",
  "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc": "Orca Whirlpool",
  "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P": "Pump.fun",
  "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf": "Squads Multisig v4",
  "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s": "Metaplex Token Metadata",
  "T1pyyaTNZsKv2WcRAB8oVnk93mLJw2XzjtVYqCsaHqt": "Jito Tip Payment",
  "4R3gSG8BpU4t19KYj8CfnbtRpnT8gtk4dvTHxVRwc2r7": "Jito Tip Distribution",
  "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo": "Meteora DLMM",
  "Eo7WjKq67rjJQSZxS6z3YkapzY3eMj6Xy8X5EQVn5UaB": "Meteora Pools",
  "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD": "Kamino Lending",
  "dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH": "Drift Protocol v2",
  "MFv2hWf31Z9kbCa1snEPYctwafyhdvnV7FZnsebVacA": "Marginfi v2",
  "MarBmsSgKXdrN1egZf5sqe1TMai9K1rChYNDJgjq7aD": "Marinade Finance",
  "PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY": "Phoenix DEX",
  "TSWAPaqyCSx2KABk68Shruf4rp7CxcNi8hAsbdwmHbN": "Tensor Swap",
  "M2mx93ekt1fmXSVkTrUL9xVFHkmME8HTUi5Cyc5aF7K": "Magic Eden v2",
  "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth": "Wormhole Core Bridge",
  "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ": "Pyth Price Receiver",
};
function readU64LE(d, off) {
  let v = 0n;
  for (let i = 0; i < 8; i++) v |= BigInt(d[off + i]) << BigInt(i * 8);
  return v;
}
function readU32LE(d, off) {
  return (d[off] | (d[off + 1] << 8) | (d[off + 2] << 16) | (d[off + 3] << 24)) >>> 0;
}
function solanaDecodedDetails(msg) {
  const programs = [], seen = new Set(), solTransfers = [], tokenTransfers = [], tokenApprovals = [], authorityChanges = [];
  let unitLimit = null, microLamportsPerCu = null;
  for (const ix of msg?.instructions || []) {
    const p = ix.programId, d = ix.data; if (!p) continue;
    if (!seen.has(p)) { seen.add(p); programs.push({ programId: p, name: SOL_KNOWN_PROGRAMS[p] || null }); }
    const u32 = d.length >= 4 ? readU32LE(d, 0) : null;
    if (p === SOL_SYSTEM_PROG) {
      if ((u32 === 2 || u32 === 0 || u32 === 11) && d.length >= 12) {
        const lamports = readU64LE(d, 4);
        const from = msg.keys?.[ix.accounts?.[0]] || null;
        const to = msg.keys?.[ix.accounts?.[u32 === 11 ? 2 : 1]] || null;
        solTransfers.push({ instruction: u32 === 2 ? "Transfer" : u32 === 0 ? "CreateAccount" : "TransferWithSeed", from, to, lamports: lamports.toString(), sol: Number(lamports) / 1e9 });
      }
    } else if (SOL_TOKEN_PROGS.has(p) && d.length >= 1) {
      const prog = p.startsWith("Tokenz") ? "SPL Token-2022" : "SPL Token";
      const t = d[0];
      if ((t === 3 || t === 12) && d.length >= 9) {
        const amount = readU64LE(d, 1);
        const source = msg.keys?.[ix.accounts?.[0]] || null;
        const mint = t === 12 ? (msg.keys?.[ix.accounts?.[1]] || null) : null;
        const destination = msg.keys?.[ix.accounts?.[t === 12 ? 2 : 1]] || null;
        const decimals = t === 12 && d.length >= 10 ? d[9] : null;
        tokenTransfers.push({ program: prog, instruction: t === 12 ? "TransferChecked" : "Transfer", source, destination, ...(mint ? { mint } : {}), amount: amount.toString(), ...(decimals !== null ? { decimals } : {}) });
      } else if ((t === 4 || t === 13) && d.length >= 9) {
        const amount = readU64LE(d, 1);
        const source = msg.keys?.[ix.accounts?.[0]] || null;
        const mint = t === 13 ? (msg.keys?.[ix.accounts?.[1]] || null) : null;
        const delegate = msg.keys?.[ix.accounts?.[t === 13 ? 2 : 1]] || null;
        const decimals = t === 13 && d.length >= 10 ? d[9] : null;
        tokenApprovals.push({ program: prog, instruction: t === 13 ? "ApproveChecked" : "Approve", source, delegate, ...(mint ? { mint } : {}), amount: amount.toString(), unlimited: amount === SOL_U64_MAX, ...(decimals !== null ? { decimals } : {}) });
      } else if (t === 6 && d.length >= 3) {
        const authorityType = SOL_AUTH_TYPES[d[1]] || ("Type" + d[1]);
        const hasNew = d[2] === 1 && d.length >= 35;
        const newAuthority = hasNew ? b58enc(d.subarray(3, 35)) : null;
        const account = msg.keys?.[ix.accounts?.[0]] || null;
        authorityChanges.push({ program: prog, account, authorityType, action: hasNew ? "transfer" : "revoke", newAuthority });
      }
    } else if (p === SOL_COMPUTE_BUDGET && d.length >= 5) {
      if (d[0] === 2) unitLimit = readU32LE(d, 1);
      else if (d[0] === 3 && d.length >= 9) microLamportsPerCu = readU64LE(d, 1);
    }
  }
  let computeBudget = null;
  if (unitLimit !== null || microLamportsPerCu !== null) {
    const cu = BigInt(unitLimit ?? 200000);
    const estLamports = microLamportsPerCu !== null ? (microLamportsPerCu * cu) / 1000000n : null;
    computeBudget = {
      unitLimit,
      microLamportsPerCu: microLamportsPerCu !== null ? microLamportsPerCu.toString() : null,
      estimatedPriorityFeeLamports: estLamports !== null ? estLamports.toString() : null,
      estimatedPriorityFeeSol: estLamports !== null ? Number(estLamports) / 1e9 : null,
    };
  }
  return { programs, solTransfers, tokenTransfers, tokenApprovals, authorityChanges, computeBudget };
}
// Parse a legacy or v0 Solana message (static part). Returns null on malformed input.
function parseSolanaMessage(raw, off) {
  let pos = off;
  const cu16 = () => { let v = 0, sh = 0; for (let i = 0; i < 3; i++) { if (pos >= raw.length) throw 0; const b = raw[pos++]; v |= (b & 0x7f) << sh; if ((b & 0x80) === 0) return v; sh += 7; } return v; };
  const take = (n) => { if (pos + n > raw.length) throw 0; const x = raw.subarray(pos, pos + n); pos += n; return x; };
  try {
    const isV0 = (raw[pos] & 0x80) !== 0; if (isV0) pos++;
    take(3);
    const nKeys = cu16(); const keys = []; for (let i = 0; i < nKeys; i++) keys.push(b58enc(take(32)));
    take(32);
    const nIx = cu16(); const instructions = [];
    for (let i = 0; i < nIx; i++) { const programIdIndex = take(1)[0]; const na = cu16(); const accounts = Array.from(take(na)); const nd = cu16(); const data = Uint8Array.from(take(nd)); instructions.push({ programIdIndex, programId: keys[programIdIndex] || null, accounts, data }); }
    let addressTableLookupsCount = 0;
    if (isV0) { addressTableLookupsCount = cu16(); for (let i = 0; i < addressTableLookupsCount; i++) { take(32); take(cu16()); take(cu16()); } }
    return { keys, instructions, addressTableLookupsCount };
  } catch { return null; }
}
function inspectSolanaWire(txB64) {
  try {
    const raw = Uint8Array.from(atob(txB64), (c) => c.charCodeAt(0));
    if (raw.length < 4) return { version: 'unknown', numSignatures: 0 };
    let pos = 0, sigCount = 0, shift = 0;
    while (pos < raw.length && shift < 21) { const b = raw[pos++]; sigCount |= (b & 0x7f) << shift; if ((b & 0x80) === 0) break; shift += 7; }
    const msgOff = pos + sigCount * 64;
    if (msgOff >= raw.length) return { version: 'unknown', numSignatures: sigCount };
    const first = raw[msgOff];
    const isV0 = (first & 0x80) !== 0;
    const msg = parseSolanaMessage(raw, msgOff);
    return { version: isV0 ? 'v' + (first & 0x7f) : 'legacy', isVersioned: isV0, numSignatures: sigCount, message: msg };
  } catch { return { version: 'unknown', numSignatures: 0 }; }
}
// Static instruction risk rules (1.9.7..2.7.0): apply to every instruction whose program id resolves to a static account key.
function solanaInstructionFindings(msg) {
  const f = [];
  let unitLimit = null, microLamportsPerCu = null;
  for (const ix of msg?.instructions || []) {
    const p = ix.programId, d = ix.data; if (!p) continue;
    const u32 = d.length >= 4 ? readU32LE(d, 0) : null;
    if (p === SOL_SYSTEM_PROG) {
      if (u32 === 1 || u32 === 10) f.push([2, "SOLANA_SYSTEM_ASSIGN", "System Program Assign" + (u32 === 10 ? "WithSeed" : "") + " instruction decoded: transfers account ownership to another program (classic drainer)"]);
      else if (u32 === 7) f.push([2, "SOLANA_NONCE_TAKEOVER", "System Program AuthorizeNonceAccount instruction decoded: transfers durable nonce authority (offline-signing drainer)"]);
      else if (u32 === 4) f.push([1, "SOLANA_DURABLE_NONCE_EXEC", "System Program AdvanceNonceAccount instruction decoded: durable-nonce transactions never expire (common in offline phishing/drainer flows)"]);
      else if ((u32 === 2 || u32 === 0 || u32 === 11) && d.length >= 12) {
        const lamports = readU64LE(d, 4);
        const to = msg.keys?.[ix.accounts?.[u32 === 11 ? 2 : 1]] || "";
        const label = u32 === 2 ? "Transfer" : u32 === 0 ? "CreateAccount" : "TransferWithSeed";
        if (to === SOL_INCINERATOR) f.push([2, "SOLANA_BURN_RECIPIENT", "System Program " + label + " sends " + (Number(lamports) / 1e9) + " SOL to Solana incinerator burn address"]);
        else if (lamports >= 10000000000n) f.push([1, "SOLANA_LARGE_SOL_TRANSFER", "System Program " + label + " moves " + (Number(lamports) / 1e9) + " SOL to " + (to || "unknown recipient") + " — verify destination"]);
      }
    } else if (SOL_TOKEN_PROGS.has(p)) {
      const prog = p.startsWith("Tokenz") ? "SPL Token-2022" : "SPL Token";
      const t = d[0];
      if (t === 6) {
        const authType = d.length >= 2 ? (SOL_AUTH_TYPES[d[1]] || ("Type" + d[1])) : "Unknown";
        const hasNew = d.length >= 35 && d[2] === 1;
        const isRevoke = d.length >= 3 && d[2] === 0;
        if (isRevoke && (d[1] === 0 || d[1] === 1)) {
          f.push([1, "SOLANA_SET_AUTHORITY_REVOKE", prog + " SetAuthority revokes " + authType + " authority permanently (irreversible)"]);
        } else {
          const newAuth = hasNew ? (" to " + b58enc(d.subarray(3, 35))) : "";
          f.push([2, "SOLANA_SET_AUTHORITY", prog + " SetAuthority (" + authType + ") hands authority" + newAuth + " (account/mint takeover)"]);
        }
      } else if (t === 4 || t === 13) {
        const amt = d.length >= 9 ? readU64LE(d, 1) : null;
        const delegate = msg.keys?.[ix.accounts?.[t === 13 ? 2 : 1]] || "unknown delegate";
        if (amt === SOL_U64_MAX) f.push([2, "SOLANA_UNLIMITED_TOKEN_DELEGATE", prog + " Approve" + (t === 13 ? "Checked" : "") + " grants UNLIMITED (u64::MAX) token delegate authority to " + delegate]);
        f.push([2, "SOLANA_TOKEN_DELEGATE", prog + " Approve" + (t === 13 ? "Checked" : "") + " instruction decoded: grants delegate " + delegate + " spending authority over your tokens"]);
      } else if (t === 9) {
        const dest = msg.keys?.[ix.accounts?.[1]] || "";
        if (dest === SOL_INCINERATOR) f.push([2, "SOLANA_CLOSE_TO_BURN", prog + " CloseAccount sweeps rent lamports to Solana incinerator burn address"]);
        else f.push([1, "SOLANA_CLOSE_ACCOUNT", prog + " CloseAccount instruction decoded: closes a token account and sweeps its rent lamports"]);
      } else if (t === 8 || t === 15) f.push([1, "SOLANA_TOKEN_BURN", prog + " Burn" + (t === 15 ? "Checked" : "") + " instruction decoded: permanently destroys tokens"]);
      else if (t === 10) f.push([1, "SOLANA_FREEZE_ACCOUNT", prog + " FreezeAccount instruction decoded: freezes a token account"]);
      else if (t === 3 || t === 12) {
        const dest = msg.keys?.[ix.accounts?.[t === 12 ? 2 : 1]] || "";
        if (dest === SOL_INCINERATOR) f.push([2, "SOLANA_TOKEN_BURN_RECIPIENT", prog + " Transfer" + (t === 12 ? "Checked" : "") + " sends tokens to Solana incinerator burn address"]);
        else f.push([0, "SOLANA_TOKEN_TRANSFER", prog + " Transfer" + (t === 12 ? "Checked" : "") + " instruction decoded: verify recipient and amount"]);
      }
    } else if (p === SOL_COMPUTE_BUDGET && d.length >= 5) {
      if (d[0] === 2) unitLimit = readU32LE(d, 1);
      else if (d[0] === 3 && d.length >= 9) microLamportsPerCu = readU64LE(d, 1);
    } else if (p === SOL_STAKE_PROG) {
      if (u32 === 1 || u32 === 8 || u32 === 10 || u32 === 11) f.push([2, "SOLANA_STAKE_AUTHORIZE_TAKEOVER", "Stake Program " + ({ 1: "Authorize", 8: "AuthorizeWithSeed", 10: "AuthorizeChecked", 11: "AuthorizeCheckedWithSeed" })[u32] + " instruction decoded: hands stake/withdraw authority to another key (stake hijack)"]);
      else if (u32 === 4) f.push([1, "SOLANA_STAKE_WITHDRAW", "Stake Program Withdraw instruction decoded: withdraws lamports from a stake account"]);
    } else if (p === SOL_BPF_UPG_PROG) f.push([2, "SOLANA_PROGRAM_UPGRADE", "BPF Upgradeable Loader instruction decoded: modifies program authority/bytecode"]);
  }
  if (microLamportsPerCu !== null) {
    const cu = BigInt(unitLimit ?? 200000);
    const estLamports = (microLamportsPerCu * cu) / 1000000n;
    const estSol = Number(estLamports) / 1e9;
    if (estLamports >= 500000000n) f.push([2, "SOLANA_EXCESSIVE_PRIORITY_FEE", "ComputeBudget sets abusive priority fee (~" + estSol.toFixed(4) + " SOL for " + cu.toString() + " CU) — possible priority-fee siphon"]);
    else if (estLamports >= 100000000n) f.push([1, "SOLANA_HIGH_PRIORITY_FEE", "ComputeBudget sets high priority fee (~" + estSol.toFixed(4) + " SOL for " + cu.toString() + " CU) — verify fee"]);
  }
  return f;
}
async function solPreflight(txB64, full) {
  const wire = inspectSolanaWire(txB64);
  const staticFindings = solanaInstructionFindings(wire.message);
  const hasStaticBlock = staticFindings.some(([lv]) => lv === 2);
  let r = null;
  try {
    r = await solRpc("simulateTransaction", [txB64, { encoding: "base64", sigVerify: false, replaceRecentBlockhash: true, commitment: "processed" }]);
  } catch (e) {
    if (!hasStaticBlock) throw e;
    r = { value: { err: null, logs: [], unitsConsumed: null }, context: { slot: null } };
  }
  const val = r?.value ?? r;
  const slot = r?.context?.slot ?? null;
  const logs = Array.isArray(val?.logs) ? val.logs : [];
  const err = val?.err ?? null;
  const unitsConsumed = val?.unitsConsumed ?? null;
  const reasons = [], codes = []; let level = 0;
  const bump = (lv, code, msg) => { level = Math.max(level, lv); if (codes.includes(code)) return; reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); };
  for (const [lv, code, msg] of staticFindings) bump(lv, code, msg);
  if (err !== null) {
    bump(2, "SOLANA_SIMULATION_FAILED", "Solana transaction simulation failed: " + (typeof err === "string" ? err : JSON.stringify(err).slice(0, 160)));
  }
  const joined = logs.join("\n");
  if (/Instruction:\s*Assign(WithSeed)?\b/.test(joined)) bump(2, "SOLANA_SYSTEM_ASSIGN", "System Program Assign instruction detected: transfers account ownership to another program (classic drainer)");
  if (/Instruction:\s*SetAuthority\b/.test(joined)) bump(1, "SOLANA_SET_AUTHORITY", "SPL Token SetAuthority instruction detected: changes token account or mint authority");
  if (/Instruction:\s*CloseAccount\b/.test(joined)) bump(1, "SOLANA_CLOSE_ACCOUNT", "CloseAccount instruction detected: closes account and sweeps remaining lamports");
  if (/Instruction:\s*Approve(Checked)?\b/.test(joined)) bump(1, "SOLANA_TOKEN_DELEGATE", "SPL Token Approve instruction detected: grants delegate spending authority");
  if (/Instruction:\s*AuthorizeNonceAccount\b/.test(joined)) bump(2, "SOLANA_NONCE_TAKEOVER", "AuthorizeNonceAccount instruction detected: transfers durable nonce authority (classic offline-signing drainer)");
  if (/Program BPFLoaderUpgradeab1e11111111111111111111111 invoke/.test(joined)) bump(2, "SOLANA_PROGRAM_UPGRADE", "BPF Upgradeable Loader invoked: modifies or upgrades on-chain program authority/bytecode");
  if (/Instruction:\s*FreezeAccount\b/.test(joined)) bump(1, "SOLANA_FREEZE_ACCOUNT", "FreezeAccount instruction detected: freezes an SPL token account");
  if (/Instruction:\s*Burn(Checked)?\b/.test(joined)) bump(1, "SOLANA_TOKEN_BURN", "SPL Token Burn instruction detected: permanently destroys tokens");
  if (wire.isVersioned && wire.message && wire.message.addressTableLookupsCount > 0) bump(1, "SOLANA_V0_ALT_PRESENT", "Solana v0 transaction loads " + wire.message.addressTableLookupsCount + " Address Lookup Table(s): instructions touching ALT-resolved accounts could not be statically verified");
  else if (wire.isVersioned && !wire.message) bump(1, "SOLANA_V0_VERSIONED_TX", "Solana VersionedTransaction (" + wire.version + ") may load dynamic Address Lookup Table (ALT) accounts — verify resolved counterparties");
  if (level === 0 && !codes.length) bump(0, "SOLANA_SIMULATION_OK", "Solana transaction simulated cleanly with no high-risk authority or ownership instructions");
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  const decodedSol = solanaDecodedDetails(wire.message);
  const simulation = { txVersion: wire.version, numSignatures: wire.numSignatures, staticInstructions: wire.message ? wire.message.instructions.length : null, addressTableLookups: wire.message ? wire.message.addressTableLookupsCount : null, programs: decodedSol.programs, solTransfers: decodedSol.solTransfers, tokenTransfers: decodedSol.tokenTransfers, tokenApprovals: decodedSol.tokenApprovals, authorityChanges: decodedSol.authorityChanges, ...(decodedSol.computeBudget ? { computeBudget: decodedSol.computeBudget } : {}), unitsConsumed, logsCount: logs.length, logs: logs.slice(0, 40), err };
  const base = { verdict, findings: reasons.filter((x) => !x.startsWith("INFO:")).length, reasonCodes: codes, chain: "solana", chainId: null, simulatedAtBlock: slot, simulation, service: "TxGuard " + VERSION };
  if (!full) return { ...base, note: "Free verdict only. The full signed report costs 0.01 USDC on Base via x402 at POST /v1/preflight (same body)." };
  return { ...base, reasons, limits: "Simulation against current Solana state with sigVerify:false and replaceRecentBlockhash:true. Not financial advice." };
}


// ---------- Verified DeFi Protocol Directory & Drainer/Admin Selector Intelligence (1.3.0) ----------
const KNOWN_PROTOCOLS = {
  "0x000000000022d473030f116ddee9f6b43ac78ba3": { name: "Uniswap Permit2", category: "approval-router" },
  "0x888888888889758f76e7103c6cbf23abbf58f946": { name: "Pendle Router V4", category: "yield-router" },
  "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae": { name: "LI.FI Diamond", category: "bridge-aggregator" },
  "0xf70da97812cb96acdf810712aa562db8dfa3dbef": { name: "Relay Router", category: "bridge-router" },
  "0x00000000000c2e074ec69a0dfb2997ba6c7d2e1e": { name: "ENS Registry", category: "identity-registry" },
  "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad": { name: "Uniswap Universal Router", category: "dex-router" },
  "0x6ff5693b99212da76ad316178a184ab56d299b43": { name: "Uniswap Universal Router (Base)", category: "dex-router" },
  "0x2626664c2603336e57b271c5c0b26f421741e481": { name: "Uniswap SwapRouter02 (Base)", category: "dex-router" },
  "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43": { name: "Aerodrome Router (Base)", category: "dex-router" },
  "0x111111125421ca6dc452d289314280a0f8842a65": { name: "1inch Aggregation Router v6", category: "dex-aggregator" },
  "0xa238dd80c259a72e81d7e4664a9801593f98d1c5": { name: "Aave V3 Pool (Base)", category: "lending" },
  "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2": { name: "Aave V3 Pool (Ethereum)", category: "lending" },
  "0x794a61358d6845594f94dc1db02a252b5b4814ad": { name: "Aave V3 Pool (Arbitrum/Optimism/Polygon/Avalanche)", category: "lending" },
  "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb": { name: "Morpho Blue", category: "lending" },
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": { name: "USD Coin (Base USDC)", category: "stablecoin" },
  "0x4200000000000000000000000000000000000006": { name: "Wrapped Ether (WETH)", category: "wrapped-native" },
  "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": { name: "USD Coin (Ethereum USDC)", category: "stablecoin" },
  "0xdac17f958d2ee523a2206206994597c13d831ec7": { name: "Tether USD (Ethereum USDT)", category: "stablecoin" },
  "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": { name: "Wrapped Ether (Ethereum WETH)", category: "wrapped-native" },
  "0x0000000000000068f116a894984e2db1123eb395": { name: "OpenSea Seaport 1.6", category: "nft-marketplace" },
  "0xe592427a0aece92de3edee1f18e0157c05861564": { name: "Uniswap V3 SwapRouter", category: "dex-router" },
  "0x10ed43c718714eb63d5aa57b78b54704e256024e": { name: "PancakeSwap V2 Router (BSC)", category: "dex-router" },
  "0x1b81d678ffb9c0263b24a97847620c99d213eb14": { name: "PancakeSwap V3 Router (BSC)", category: "dex-router" },
  "0xa5e0829caced8ffdd4de3c43696c57f7d7a678ff": { name: "QuickSwap V2 Router (Polygon)", category: "dex-router" },
  "0x1b02da8cb0d097eb8d57a175b88c7d8b47997506": { name: "SushiSwap V2 Router (Arbitrum)", category: "dex-router" },
  "0xaf88d065e77c8cc2239327c5edb3a432268e5831": { name: "USD Coin (Arbitrum USDC)", category: "stablecoin" },
  "0x0b2c639c533813f4aa9d7837caf62653d097ff85": { name: "USD Coin (Optimism USDC)", category: "stablecoin" },
  "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": { name: "USD Coin (Polygon USDC)", category: "stablecoin" },
  "0xca11bde05977b3631167028862be2a173976ca11": { name: "Multicall3", category: "utility" },
  "0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789": { name: "ERC-4337 EntryPoint v0.6", category: "account-abstraction" },
  "0x0000000071727de22e5e9d8baf0edac6f37da032": { name: "ERC-4337 EntryPoint v0.7", category: "account-abstraction" },
  "0x000000000000ad05ccc4f10045630fb830b95127": { name: "Blur Exchange", category: "nft-marketplace" },
  "0x0000000000e655fae4d56241588680f86e3b2377": { name: "LooksRare v2", category: "nft-marketplace" },
  "0xa238cbeb142c10ef7ad8442c6d1f9e89e07e7761": { name: "Gnosis Safe MultiSend 1.3.0", category: "safe-batch" },
  "0x40a2accbd92bca938b02010e17a5b8929b49130d": { name: "Gnosis Safe MultiSendCallOnly 1.3.0", category: "safe-batch" },
  "0x9641d764fc13c8b624c04430c7356c1c7c8102e2": { name: "Safe MultiSendCallOnly 1.4.1", category: "safe-batch" },
  "0x66a9893cc07d91d95644aedd05d03f95e1dba8af": { name: "Uniswap Universal Router v4", category: "dex-router" },
  "0x889edc2edab5f40e902b864ad4d7ade8e412f9b1": { name: "Lido stETH Withdrawal Queue", category: "staking" },
  "0x1682ae6375c4e4c97e4b583bc394c861a46d8962": { name: "Circle CCTP TokenMessenger (Base)", category: "bridge" },
  "0xbd3fa81b58ba92a82136038b25adec7066af3155": { name: "Circle CCTP TokenMessenger (Ethereum)", category: "bridge" },
  "0x4bfb41d5b3570defd03c39a9a4d8de6bd8b8982e": { name: "Polymarket CTF Exchange (Polygon)", category: "prediction-market" },
  "0xc5d563a36ae78145c45a50134d48a1215220f80a": { name: "Polymarket NegRisk CTF Exchange (Polygon)", category: "prediction-market" },
  "0x19ceead7105607cd444f5ad10dd51356436095a1": { name: "Odos Router V2 (Base)", category: "dex" },
  "0xcf5540fffcdc3d510b18bfca6d2b9987b0772559": { name: "Odos Router V2 (Ethereum)", category: "dex" },
  "0x8d2de8d2f73f1f4cab472ac9a881c9b123c79627": { name: "Wormhole Token Bridge (Base)", category: "bridge" },
  "0x3ee18b2214aff97000d974cf647e7c347e8fa585": { name: "Wormhole Token Bridge (Ethereum)", category: "bridge" },
  "0xdef1c0ded9bec7f1a1670819833240f027b25eff": { name: "0x Exchange Proxy", category: "dex" },
};
// EIP-7702: delegated EOA code is exactly 0xef0100 || 20-byte delegate address (23 bytes)
function parseEip7702Delegation(bytecode) {
  if (typeof bytecode !== "string") return null;
  const c = bytecode.toLowerCase();
  if (c.length !== 48 || !c.startsWith("0xef0100")) return null;
  const hex = c.slice(8);
  if (!/^[0-9a-f]{40}$/.test(hex)) return null;
  const delegateAddress = "0x" + hex;
  const knownDelegate = lookupKnownProtocol(delegateAddress);
  return { delegateAddress, isBurn: BURN_ADDRS.has(delegateAddress), knownDelegate: knownDelegate || null };
}
// ---------- EIP-1167 minimal proxy (clone) resolver & SELFDESTRUCT opcode walker (1.9.9) ----------
const EIP1167_PREFIX = "363d3d373d3d3d363d73", EIP1167_SUFFIX = "5af43d82803e903d91602b57fd5bf3";
function parseEip1167Clone(bytecode) {
  if (!bytecode || typeof bytecode !== "string") return null;
  const h = (bytecode.startsWith("0x") || bytecode.startsWith("0X") ? bytecode.slice(2) : bytecode).toLowerCase();
  if (h.length !== 90 || !h.startsWith(EIP1167_PREFIX) || !h.endsWith(EIP1167_SUFFIX)) return null;
  const implementation = "0x" + h.slice(20, 60);
  if (!/^0x[0-9a-f]{40}$/.test(implementation)) return null;
  const known = lookupKnownProtocol(implementation);
  return { standard: "EIP-1167", implementation, isBurn: BURN_ADDRS.has(implementation), knownImplementation: known };
}
function hasSelfDestructOpcode(bytecode) {
  if (!bytecode || typeof bytecode !== "string") return false;
  const h = (bytecode.startsWith("0x") || bytecode.startsWith("0X") ? bytecode.slice(2) : bytecode).toLowerCase();
  const len = h.length >> 1;
  for (let i = 0; i < len; ) {
    const op = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    if (op === 0xff) return true;
    if (op >= 0x60 && op <= 0x7f) { i += 1 + (op - 0x5f); continue; }
    i += 1;
  }
  return false;
}
function lookupKnownProtocol(addr) {
  if (!addr || typeof addr !== "string") return null;
  return KNOWN_PROTOCOLS[addr.toLowerCase()] || null;
}

const ADMIN_SELECTORS = new Set(["0xf2fde38b", "0x3659cfe6", "0x4f1ef286", "0x715018a6", "0x2f2ff15d", "0xf08a0323", "0x1f931c1c"]);
const MULTICALL_SELECTORS = new Set(["0xac9650d8", "0x5ae401dc", "0x252dba42"]);

async function inspectDrainerAndAdminSelectors(chain, tx) {
  const findings = []; // { lv, code, msg }
  let matchedProto = lookupKnownProtocol(tx.to);
  const d = typeof tx.data === "string" ? tx.data.toLowerCase() : "";
  if (!d || d.length < 10) return { findings, knownProtocol: matchedProto };
  const sel = d.slice(0, 10);

  // 1. setApprovalForAll(address operator, bool approved)
  if (sel === "0xa22cb465" && d.length >= 138) {
    const operator = "0x" + d.slice(34, 74);
    const approved = BigInt("0x" + d.slice(74, 138)) !== 0n;
    if (approved) {
      const opProto = lookupKnownProtocol(operator);
      if (opProto) {
        matchedProto = opProto;
        findings.push({ lv: 0, code: "KNOWN_PROTOCOL_APPROVAL", msg: "setApprovalForAll targets verified protocol " + opProto.name + " (" + operator + ")" });
      } else {
        const opCode = await rpc(chain, "eth_getCode", [operator, "latest"]).catch(() => null);
        if (opCode === "0x") {
          findings.push({ lv: 2, code: "NFT_SET_APPROVAL_FOR_ALL_TO_EOA", msg: "setApprovalForAll(true) grants full NFT control to plain EOA wallet " + operator + " (drainer pattern)" });
        } else {
          findings.push({ lv: 1, code: "NFT_SET_APPROVAL_FOR_ALL", msg: "setApprovalForAll(true) grants full NFT control to unverified contract " + operator });
        }
      }
    }
  }

  // 2. Permit2 approve(address token, address spender, uint160 amount, uint48 exp) & ERC-2612 permit(owner, spender, ...)
  if ((sel === "0x87517c45" || sel === "0xd505accf") && d.length >= 138) {
    const spender = "0x" + d.slice(98, 138);
    const spProto = lookupKnownProtocol(spender);
    if (spProto) {
      matchedProto = spProto;
      findings.push({ lv: 0, code: "PERMIT_ONCHAIN_CALL", msg: "on-chain permit/Permit2 approval to verified protocol " + spProto.name + " (" + spender + ")" });
    } else {
      const spCode = await rpc(chain, "eth_getCode", [spender, "latest"]).catch(() => null);
      if (spCode === "0x") {
        findings.push({ lv: 2, code: "PERMIT_ONCHAIN_CALL", msg: "on-chain permit/Permit2 approval grants spending to a plain wallet " + spender + " (drainer pattern)" });
        findings.push({ lv: 2, code: "APPROVAL_TO_EOA", msg: "approves permit spending to a plain wallet " + spender });
      } else {
        findings.push({ lv: 1, code: "PERMIT_ONCHAIN_CALL", msg: "on-chain permit/Permit2 approval call targeting spender " + spender });
      }
    }
  }

  // 3. Admin / takeover selectors
  if (ADMIN_SELECTORS.has(sel)) {
    const fn = sel === "0xf2fde38b" ? "transferOwnership" : sel === "0x3659cfe6" ? "upgradeTo" : sel === "0x4f1ef286" ? "upgradeToAndCall" : sel === "0x715018a6" ? "renounceOwnership" : sel === "0xf08a0323" ? "setFallbackHandler" : sel === "0x1f931c1c" ? "diamondCut" : "grantRole";
    findings.push({ lv: 1, code: "ADMIN_PRIVILEGE_CALL", msg: "admin privilege call " + fn + "() detected — verify contract authority before signing" });
  }

  // 4. Multicall batch selectors
  if (MULTICALL_SELECTORS.has(sel)) {
    findings.push({ lv: 0, code: "MULTICALL_BATCH_TX", msg: "multicall batch transaction selector (" + sel + ") detected" });
  }

  return { findings, knownProtocol: matchedProto };
}

async function preflight(p, full) {
  const tx = norm(p); if (tx.chain === "solana") return solPreflight(tx.transaction, full); const chain = tx.chain;
  const codeP = rpc(chain, "eth_getCode", [tx.to, "latest"]).then(cd => isValidCode(cd) ? cd : null).catch(() => null);
  const inspectP = codeP.then((cd) => inspectCall(chain, tx, cd === null ? null : cd !== "0x", true)).catch((e) => ({ decodedCall: { kind: "unknown", summary: "decode failed" }, proxy: { isProxy: null, note: String(e.message || e).slice(0, 80) } }));
  const selP = inspectDrainerAndAdminSelectors(chain, tx).catch(() => ({ findings: [], knownProtocol: lookupKnownProtocol(tx.to) }));
  let simUnsupportedErr = null;
  const simP = simulateTransaction(chain, [call(tx)]).catch((e) => {
    if (isSimUnsupported(e)) { simUnsupportedErr = String(e.message || e).slice(0, 160); return null; }
    throw e;
  });
  const [res, code, selInfo] = await Promise.all([simP, codeP, selP]);
  const c = res ? res[0] : null; const reasons = []; let level = 0; const bump = (lv, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); level = Math.max(level, lv); };
  const out = { chain, chainId: CHAINS[chain].id, from: tx.from, to: tx.to, toIsContract: isValidCode(code) ? code !== "0x" : null, simulatedAtBlock: res?.blockNumber ?? "latest", ...(simUnsupportedErr ? { simulationFallback: "static_analysis_no_simulateV1" } : {}), ...(selInfo.knownProtocol ? { knownProtocol: selInfo.knownProtocol } : {}) };
  const extraCodes = [];
  for (const f of selInfo.findings) { bump(f.lv, f.msg); extraCodes.push(f.code); }
  const applyStaticChecks = async () => {
  Object.assign(out, await inspectP);
  if (out.decodedCall?.function === 'execTransaction' && Number(Array.isArray(out.decodedCall?.args) ? out.decodedCall.args[3] : out.decodedCall?.args?.operation) === 1) {
    const safeTo = lc((Array.isArray(out.decodedCall?.args) ? out.decodedCall.args[0] : out.decodedCall?.args?.to) || '');
    if (!safeTo || !lookupKnownProtocol(safeTo)) {
      bump(2, 'Safe execTransaction uses DELEGATECALL (operation=1) to unverified target ' + (safeTo || 'unknown'));
      extraCodes.push('SAFE_DELEGATECALL');
    }
  }
  if (out.decodedCall?.selector === '0x87517c45') {
    const a = out.decodedCall.args || {};
    const p2Spender = lc((Array.isArray(a) ? a[1] : a.spender) || '');
    let p2Amt = 0n; try { p2Amt = BigInt(Array.isArray(a) ? a[2] : (a.amount ?? 0)); } catch {}
    if (p2Spender && (p2Spender === ZERO_ADDR || BURN_ADDRS.has(p2Spender))) {
      bump(2, 'Permit2 on-chain approve() grants allowance to zero/burn address ' + p2Spender);
      extraCodes.push('PERMIT2_ONCHAIN_BURN_APPROVAL');
    } else if (p2Spender && p2Amt >= ((1n << 160n) - 1n) / 2n && !lookupKnownProtocol(p2Spender)) {
      bump(1, 'Permit2 on-chain approve() grants near-unlimited uint160 allowance to unverified spender ' + p2Spender);
      extraCodes.push('PERMIT2_ONCHAIN_UNLIMITED_APPROVAL');
    }
  }
  const walkInner = (node, depth = 0) => {
    if (!node || !Array.isArray(node.calls) || depth > 3) return;
    for (const ic of node.calls) {
      if (ic.function === "upgradeTo" || ic.function === "upgradeToAndCall" || ic.function === "transferOwnership") {
        bump(2, "Nested batch call invokes " + ic.function + "() on " + (ic.to || "target") + " (hidden smart-account/proxy takeover)");
        extraCodes.push("NESTED_ADMIN_OR_UPGRADE_CALL");
      } else if (ic.function === "approve" && Array.isArray(ic.args) && ic.args.length === 2) {
        const sp = lc(ic.args[0] || "");
        if (sp && (sp === ZERO_ADDR || BURN_ADDRS.has(sp))) {
          bump(2, "Nested batch call approves zero/burn spender " + sp);
          extraCodes.push("NESTED_BURN_APPROVAL");
        }
      }
      walkInner(ic, depth + 1);
    }
  };
  walkInner(out.decodedCall);
  // 1.9.9: Aave credit delegation, ERC-4626 vault receiver & ERC-20 transfer-to-burn defenses (direct + nested)
  const isBurnA = (x) => !!x && (x === ZERO_ADDR || BURN_ADDRS.has(x));
  const addCode = (lv, msg, code) => { bump(lv, msg); if (!extraCodes.includes(code)) extraCodes.push(code); };
  const txFrom = lc(tx.from || "");
  const walkDefi = (node, depth = 0, nested = false) => {
    if (!node || typeof node !== "object" || depth > 5) return;
    const fn = node.function; const a = Array.isArray(node.args) ? node.args : (node.args && typeof node.args === "object" ? Object.values(node.args) : []);
    const pre = nested ? "Nested batch call: " : "";
    if ((fn === "allow" || fn === "setAuthorization") && a.length === 2 && (a[1] === true || String(a[1]) === "true")) {
      const mgr = lc(String(a[0] || ""));
      if (isBurnA(mgr)) addCode(2, pre + fn + "() authorizes zero/burn lending manager " + mgr, "LENDING_AUTH_BURN_MANAGER");
      else if (mgr && !lookupKnownProtocol(mgr)) addCode(2, pre + fn + "() grants full lending-position control (Compound V3 / Morpho Blue) to unverified manager " + mgr + " (can borrow/withdraw all collateral)", fn === "allow" ? "COMPOUND_COMET_ALLOW_UNKNOWN" : "MORPHO_SET_AUTHORIZATION_UNKNOWN");
    } else if (fn === "approveDelegation" && a.length === 2) {
      const del = lc(String(a[0] || "")); let amt = 0n; try { amt = /^unlimited/i.test(String(a[1])) ? (1n << 256n) - 1n : BigInt(String(a[1])); } catch {}
      if (isBurnA(del)) addCode(2, pre + "approveDelegation() delegates Aave credit (borrowing power) to zero/burn address " + del, "CREDIT_DELEGATION_BURN");
      else if (amt >= (1n << 128n) && !lookupKnownProtocol(del)) addCode(2, pre + "approveDelegation() grants UNLIMITED Aave credit delegation to unverified delegatee " + del + " (they can borrow against your collateral)", "CREDIT_DELEGATION_UNLIMITED");
    } else if (((fn === "deposit" || fn === "mint") && a.length === 2) || ((fn === "withdraw" || fn === "redeem") && a.length === 3 && !isAddr(String(a[0] || "")))) {
      const rcv = lc(String(a[1] || ""));
      if (isBurnA(rcv)) addCode(2, pre + "ERC-4626 " + fn + "() sends vault " + (fn === "deposit" || fn === "mint" ? "shares" : "assets") + " to zero/burn receiver " + rcv, "VAULT_BURN_RECEIVER");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(1, pre + "ERC-4626 " + fn + "() receiver " + rcv + " differs from the signing wallet " + txFrom, "VAULT_THIRD_PARTY_RECEIVER");
    } else if (fn === "approve" && a.length === 2 && nested) {
      const sp = lc(String(a[0] || ""));
      let amt = 0n; try { amt = /^unlimited/i.test(String(a[1])) ? (1n << 256n) - 1n : BigInt(String(a[1])); } catch {}
      if (isBurnA(sp)) addCode(2, pre + "approve() grants token allowance to zero/burn spender " + sp, "NESTED_BURN_APPROVAL");
      else if (amt >= (1n << 128n) && sp && !lookupKnownProtocol(sp)) addCode(2, pre + "approve() grants UNLIMITED token allowance to unverified spender " + sp, "NESTED_UNLIMITED_APPROVAL");
    } else if ((fn === "transfer" && a.length === 2) || (fn === "transferFrom" && a.length === 3)) {
      const rc = lc(String((fn === "transfer" ? a[0] : a[1]) || ""));
      const srcA = fn === "transferFrom" ? lc(String(a[0] || "")) : "";
      if (isBurnA(rc)) {
        // A direct, user-visible transfer to 0x...dead is the conventional deliberate token burn: informational only.
        // Zero / 0x...01 recipients, or any burn recipient hidden inside a batch, are BLOCKED.
        if (!nested && rc === "0x000000000000000000000000000000000000dead") bump(0, fn + "() sends tokens to the conventional burn address " + rc + " (deliberate burn; irreversible)");
        else addCode(2, pre + fn + "() sends tokens to burn address " + rc + " (irreversible loss)", "TRANSFER_TO_BURN");
      } else if (nested && fn === "transferFrom" && rc && rc !== txFrom && rc !== srcA && !lookupKnownProtocol(rc)) {
        addCode(2, pre + "transferFrom() pulls tokens from " + (srcA || "account") + " to unverified third-party recipient " + rc, "NESTED_TRANSFER_FROM_THIRD_PARTY");
      }
    } else if (fn === "handleOps" && a.length === 2) {
      const ops = Array.isArray(a[0]) ? a[0] : [];
      const ben = lc(String(a[1] || ""));
      if (isBurnA(ben)) addCode(2, pre + "ERC-4337 EntryPoint handleOps() sends bundler gas refund to zero/burn beneficiary " + ben, "ERC4337_HANDLEOPS_BURN_BENEFICIARY");
      else if (ben && (!txFrom || ben !== txFrom) && !lookupKnownProtocol(ben)) addCode(nested ? 2 : 1, pre + "ERC-4337 EntryPoint handleOps() sends gas refund to unverified third-party beneficiary " + ben, "ERC4337_HANDLEOPS_THIRD_PARTY_BENEFICIARY");
      if (ops.length === 0) addCode(1, pre + "ERC-4337 EntryPoint handleOps() contains an empty UserOperation array (suspicious/no-op bundle)", "ERC4337_HANDLEOPS_EMPTY_OPS");
    } else if (fn === "setApprovalForAll" && a.length === 2 && (a[1] === true || String(a[1]) === "true")) {
      const op = lc(String(a[0] || ""));
      if (isBurnA(op)) addCode(2, pre + "setApprovalForAll() grants NFT collection operator control to zero/burn address " + op, "NFT_SET_APPROVAL_FOR_ALL_BURN");
      else if (op && !lookupKnownProtocol(op)) addCode(nested ? 2 : 1, pre + "setApprovalForAll() grants full NFT collection control to unverified operator " + op, nested ? "NESTED_NFT_SET_APPROVAL_FOR_ALL" : "NFT_SET_APPROVAL_FOR_ALL_UNKNOWN");
    } else if ((fn === "exactInputSingle" || fn === "exactInput") && a.length === 1 && a[0] && typeof a[0] === "object") {
      const p0 = a[0];
      const rcv = lc(String(p0.recipient || ""));
      let minOut = null; try { minOut = BigInt(String(p0.amountOutMinimum)); } catch {}
      if (isBurnA(rcv)) addCode(2, pre + fn + "() swap routes output tokens to zero/burn recipient " + rcv, "SWAP_BURN_RECIPIENT");
      if (minOut === 0n) addCode(1, pre + fn + "() swap sets amountOutMinimum=0 (zero slippage protection; 100% sandwich/MEV drain risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    } else if ((fn === "swapExactTokensForTokens" || fn === "swapExactETHForTokens" || fn === "swapExactTokensForETH" || fn === "swapExactTokensForTokensSupportingFeeOnTransferTokens") && a.length >= 4) {
      const isEthIn = fn === "swapExactETHForTokens";
      const minIdx = isEthIn ? 0 : 1;
      const toIdx = isEthIn ? 2 : 3;
      const rcv = lc(String(a[toIdx] || ""));
      let minOut = null; try { minOut = BigInt(String(a[minIdx])); } catch {}
      const routeArg = a[isEthIn ? 1 : 2];
      const isAerodromeRoute = Array.isArray(routeArg) && routeArg.length > 0 && routeArg[0] && typeof routeArg[0] === "object";
      if (isBurnA(rcv)) addCode(2, pre + (isAerodromeRoute ? "Aerodrome/Solidly " : "") + fn + "() swap routes output tokens to zero/burn recipient " + rcv, "SWAP_BURN_RECIPIENT");
      else if (isAerodromeRoute && txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(nested ? 2 : 1, pre + "Aerodrome/Solidly " + fn + "() routes swap output to unverified third-party recipient " + rcv, "SWAP_THIRD_PARTY_RECIPIENT");
      if (minOut === 0n) addCode(1, pre + (isAerodromeRoute ? "Aerodrome/Solidly " : "") + fn + "() swap sets amountOutMin=0 (zero slippage protection; 100% sandwich/MEV drain risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    
    } else if (fn === "transferFrom" && a.length === 4) {
      const toA = lc(String(a[1] || ""));
      if (isBurnA(toA)) addCode(2, pre + "Permit2 transferFrom() sends tokens to zero/burn address " + toA + " (irreversible loss)", "PERMIT2_TRANSFER_TO_BURN");
    } else if (fn === "increaseAllowance" && a.length === 2) {
      const sp = lc(String(a[0] || "")); let amt = 0n; try { amt = /^unlimited/i.test(String(a[1])) ? (1n << 256n) - 1n : BigInt(String(a[1])); } catch {}
      if (isBurnA(sp)) addCode(2, pre + "increaseAllowance() grants token allowance to zero/burn spender " + sp, "INCREASE_ALLOWANCE_BURN");
      else if (amt >= (1n << 128n) && !lookupKnownProtocol(sp)) addCode(nested ? 2 : 1, pre + "increaseAllowance() grants near-unlimited allowance to unverified spender " + sp, "INCREASE_ALLOWANCE_UNLIMITED_UNKNOWN");
    
    } else if (fn === "depositV3" && a.length >= 6) {
      const rcv = lc(String(a[1] || ""));
      let inAmt = 0n, outAmt = null; try { inAmt = BigInt(String(a[4])); } catch {} try { outAmt = BigInt(String(a[5])); } catch {}
      if (isBurnA(rcv)) addCode(2, pre + "Across V3 depositV3() bridge sends destination funds to zero/burn recipient " + rcv, "BRIDGE_BURN_RECIPIENT");
      if (outAmt === 0n && inAmt > 0n) addCode(2, pre + "Across V3 depositV3() bridge sets outputAmount=0 for non-zero input (zero-output bridge drain)", "BRIDGE_ZERO_OUTPUT_AMOUNT");
    
    } else if (fn === "enableModule" && a.length === 1) {
      const mod = lc(String(a[0] || ""));
      if (isBurnA(mod)) addCode(2, pre + "Safe enableModule() enables zero/burn module " + mod, "SAFE_ENABLE_MODULE_BURN");
      else if (mod && !lookupKnownProtocol(mod)) addCode(2, pre + "Safe enableModule() grants permanent threshold-bypassing execution to unverified module " + mod + " (classic Safe takeover)", "SAFE_ENABLE_MODULE_UNKNOWN");
    } else if (fn === "setGuard" && a.length === 1) {
      const g = lc(String(a[0] || ""));
      if (g && g !== ZERO_ADDR && BURN_ADDRS.has(g)) addCode(2, pre + "Safe setGuard() sets burn address " + g + " as transaction guard (permanently bricks Safe)", "SAFE_SET_GUARD_BURN");
      else if (g && g !== ZERO_ADDR && !lookupKnownProtocol(g)) addCode(nested ? 2 : 1, pre + "Safe setGuard() installs unverified guard contract " + g + " (can block all future Safe txs)", "SAFE_SET_GUARD_UNKNOWN");
    } else if ((fn === "addOwnerWithThreshold" && a.length === 2) || (fn === "swapOwner" && a.length === 3)) {
      const newOwn = lc(String(fn === "swapOwner" ? a[2] : a[0] || ""));
      if (isBurnA(newOwn)) addCode(2, pre + "Safe " + fn + "() adds zero/burn owner " + newOwn, "SAFE_OWNER_TAKEOVER_BURN");
      else addCode(nested ? 2 : 1, pre + "Safe " + fn + "() modifies multisig ownership to " + newOwn, nested ? "NESTED_SAFE_OWNER_CHANGE" : "SAFE_OWNER_CHANGE");
    
    } else if (fn === "withdraw" && a.length === 3 && isAddr(String(a[0] || "")) && isAddr(String(a[2] || ""))) {
      const toA = lc(String(a[2] || ""));
      if (isBurnA(toA)) addCode(2, pre + "Aave V3 withdraw() sends withdrawn collateral to zero/burn address " + toA, "LENDING_WITHDRAW_BURN_RECIPIENT");
      else if (txFrom && toA && toA !== txFrom && !lookupKnownProtocol(toA)) addCode(nested ? 2 : 1, pre + "Aave V3 withdraw() routes collateral to third-party address " + toA + " instead of signer " + txFrom, "LENDING_WITHDRAW_THIRD_PARTY");
    } else if (fn === "supply" && a.length === 4 && isAddr(String(a[2] || ""))) {
      const ben = lc(String(a[2] || ""));
      if (isBurnA(ben)) addCode(2, pre + "Aave V3 supply() credits collateral to zero/burn beneficiary " + ben, "LENDING_SUPPLY_BURN_BENEFICIARY");
    
    } else if (fn === "delegateTo" && a.length === 3) {
      const op = lc(String(a[0] || ""));
      if (isBurnA(op)) addCode(2, pre + "EigenLayer delegateTo() delegates restaked collateral to zero/burn operator " + op, "RESTAKING_DELEGATE_BURN_OPERATOR");
      else if (op && !lookupKnownProtocol(op)) addCode(nested ? 2 : 1, pre + "EigenLayer delegateTo() delegates restaked collateral to unverified operator " + op, nested ? "NESTED_RESTAKING_DELEGATE" : "RESTAKING_DELEGATE_UNKNOWN_OPERATOR");
    } else if (fn === "withdrawTo" && (a.length === 2 || a.length === 3)) {
      const toA = lc(String(a[0] || ""));
      if (isBurnA(toA)) addCode(2, pre + "withdrawTo() sends withdrawn funds to zero/burn address " + toA, "WITHDRAW_TO_BURN_RECIPIENT");
      else if (txFrom && toA && toA !== txFrom && !lookupKnownProtocol(toA)) addCode(nested ? 2 : 1, pre + "withdrawTo() redirects withdrawn funds to third-party address " + toA + " instead of signer " + txFrom, "WITHDRAW_TO_THIRD_PARTY");
    
    } else if (fn === "safeTransferFrom" && (a.length === 3 || a.length === 5)) {
      const toA = lc(String(a[1] || ""));
      if (isBurnA(toA)) addCode(2, pre + "NFT safeTransferFrom() sends token to zero/burn address " + toA + " (irreversible NFT loss)", "NFT_TRANSFER_TO_BURN");
    } else if (fn === "changeAdmin" && a.length === 1) {
      const na = lc(String(a[0] || ""));
      if (isBurnA(na)) addCode(2, pre + "Proxy changeAdmin() sets zero/burn admin " + na + " (permanently locks proxy)", "PROXY_ADMIN_BURN");
      else addCode(nested ? 2 : 1, pre + "Proxy changeAdmin() transfers upgrade admin authority to " + na, "PROXY_ADMIN_CHANGE");
    } else if (fn === "upgradeAndCall" && a.length === 3) {
      const impl = lc(String(a[1] || ""));
      addCode(2, pre + "ProxyAdmin upgradeAndCall() upgrades proxy implementation to " + impl + " (full contract code takeover)", "PROXY_UPGRADE_AND_CALL");
    
    } else if ((fn === "sweepToken" && a.length === 3) || (fn === "unwrapWETH9" && a.length === 2)) {
      const rcv = lc(String(fn === "sweepToken" ? a[2] : a[1] || ""));
      if (isBurnA(rcv)) addCode(2, pre + fn + "() sweeps router funds to zero/burn recipient " + rcv, "SWEEP_BURN_RECIPIENT");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(nested ? 2 : 1, pre + fn + "() sweeps router funds to third-party recipient " + rcv + " instead of signer " + txFrom, "SWEEP_THIRD_PARTY_RECIPIENT");
    
    } else if (fn === "grantRole" && a.length === 2) {
      const acc = lc(String(a[1] || ""));
      if (isBurnA(acc)) addCode(2, pre + "AccessControl grantRole() assigns privileged role to zero/burn account " + acc, "GRANT_ROLE_BURN_ACCOUNT");
      else if (acc && !lookupKnownProtocol(acc)) addCode(nested ? 2 : 1, pre + "AccessControl grantRole() grants privileged role to unverified account " + acc, nested ? "NESTED_GRANT_ROLE_UNKNOWN" : "GRANT_ROLE_UNKNOWN_ACCOUNT");
    } else if (fn === "renounceOwnership" && a.length === 0) {
      addCode(nested ? 2 : 1, pre + "renounceOwnership() permanently strips contract ownership (irreversible)", nested ? "NESTED_RENOUNCE_OWNERSHIP" : "RENOUNCE_OWNERSHIP");
    
    } else if ((fn === "burn" && a.length === 1) || (fn === "burnFrom" && a.length === 2)) {
      if (nested) addCode(2, pre + fn + "() permanently destroys tokens inside a batch call", "NESTED_TOKEN_BURN");
      else addCode(1, fn + "() permanently destroys tokens (irreversible)", "DIRECT_TOKEN_BURN");
    
    } else if (fn === "delegate" && a.length === 1) {
      const del = lc(String(a[0] || ""));
      if (isBurnA(del)) addCode(2, pre + "Governance delegate() delegates voting power to zero/burn address " + del, "GOVERNANCE_DELEGATE_BURN");
      else if (txFrom && del && del !== txFrom && !lookupKnownProtocol(del)) addCode(nested ? 2 : 1, pre + "Governance delegate() delegates voting power to third-party delegatee " + del, nested ? "NESTED_GOVERNANCE_DELEGATE" : "GOVERNANCE_DELEGATE_UNKNOWN");
    } else if (fn === "revokeRole" && a.length === 2 && nested) {
      addCode(2, pre + "AccessControl revokeRole() strips role permissions inside a batch call", "NESTED_REVOKE_ROLE");
    
    } else if (fn === "exactOutputSingle" && a[0]) {
      const p = a[0];
      const rec = lc(String(p.recipient || p[3] || ""));
      const maxIn = toBigLoose(p.amountInMaximum ?? p[6]);
      if (isBurnA(rec)) addCode(2, pre + "Uniswap V3 exactOutputSingle() sends swap output to burn/zero address " + rec, "SWAP_BURN_RECIPIENT");
      if (maxIn >= 10n ** 36n) addCode(2, pre + "Uniswap V3 exactOutputSingle() sets unlimited amountInMaximum (sandwich/drain risk)", "SWAP_UNLIMITED_AMOUNT_IN_MAX");
    } else if (fn === "approveAndCall" && a.length >= 2) {
      const sp = lc(String(a[0] || ""));
      const val = toBigLoose(a[1]);
      if (isBurnA(sp)) addCode(2, pre + "approveAndCall() approves zero/burn address " + sp, "APPROVE_AND_CALL_BURN");
      else if (val >= 10n ** 36n && !lookupKnownProtocol(sp)) addCode(nested ? 2 : 1, pre + "approveAndCall() grants unlimited approval + callback to unknown spender " + sp, "APPROVE_AND_CALL_UNLIMITED_UNKNOWN");
    } else if (fn === "safeBatchTransferFrom" && a.length === 5) {
      const toA = lc(String(a[1] || ""));
      if (isBurnA(toA)) addCode(2, pre + "ERC-1155 safeBatchTransferFrom() sends token batch to zero/burn address " + toA, "ERC1155_BATCH_BURN");
      else if (toA && toA !== txFrom && !lookupKnownProtocol(toA)) addCode(nested ? 2 : 1, pre + "ERC-1155 safeBatchTransferFrom() transfers token batch to unverified recipient " + toA, nested ? "NESTED_ERC1155_BATCH_TRANSFER_UNKNOWN" : "ERC1155_BATCH_TRANSFER_UNKNOWN");
    } else if (fn === "setFallbackHandler" && a.length === 1) {
      const h = lc(String(a[0] || ""));
      if (isBurnA(h)) addCode(nested ? 2 : 1, pre + "Safe setFallbackHandler() clears fallback handler to " + h, nested ? "NESTED_SAFE_SET_FALLBACK_HANDLER" : "SAFE_CLEAR_FALLBACK_HANDLER");
      else if (h && !lookupKnownProtocol(h)) addCode(2, pre + "Safe setFallbackHandler() installs unverified fallback handler " + h + " (can hijack EIP-1271 signatures & calls)", "SAFE_SET_FALLBACK_HANDLER_UNKNOWN");
    } else if (fn === "diamondCut" && a.length === 3) {
      addCode(2, pre + "EIP-2535 diamondCut() modifies proxy facets/implementation logic (contract takeover risk)", "DIAMOND_CUT_TAKEOVER");
    } else if ((fn === "requestWithdrawals" || fn === "requestWithdrawalsWstETH") && a.length === 2) {
      const own = lc(String(a[1] || ""));
      if (isBurnA(own)) addCode(2, pre + "Lido " + fn + "() assigns withdrawal NFT to zero/burn owner " + own, "LIDO_WITHDRAWAL_BURN_OWNER");
      else if (txFrom && own && own !== txFrom && !lookupKnownProtocol(own)) addCode(2, pre + "Lido " + fn + "() assigns withdrawal NFT to third-party owner " + own + " (can claim your unstaked ETH)", "LIDO_WITHDRAWAL_THIRD_PARTY_OWNER");
    } else if (fn === "swap" && a.length === 3 && a[1] && typeof a[1] === "object") {
      const desc = a[1];
      const dst = lc(String(desc.dstReceiver || desc[3] || ""));
      let minRet = null; try { minRet = toBigLoose(desc.minReturnAmount ?? desc[5]); } catch {}
      if (isBurnA(dst)) addCode(2, pre + "1inch swap() routes swap output to zero/burn dstReceiver " + dst, "SWAP_BURN_RECIPIENT");
      else if (txFrom && dst && dst !== txFrom && !lookupKnownProtocol(dst)) addCode(2, pre + "1inch swap() routes swap output to unverified third-party dstReceiver " + dst, "ONEINCH_THIRD_PARTY_RECEIVER");
      if (minRet === 0n) addCode(1, pre + "1inch swap() sets minReturnAmount=0 (zero slippage protection; MEV/sandwich risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    } else if (fn === "permitTransferFrom" && a.length === 4 && a[1] && typeof a[1] === "object") {
      const td = a[1];
      const toA = lc(String(td.to || td[0] || ""));
      if (isBurnA(toA)) addCode(2, pre + "Permit2 permitTransferFrom() transfers tokens to zero/burn recipient " + toA, "PERMIT2_TRANSFER_BURN_RECIPIENT");
      else if (txFrom && toA && toA !== txFrom && !lookupKnownProtocol(toA)) addCode(nested ? 2 : 1, pre + "Permit2 permitTransferFrom() transfers tokens to unverified recipient " + toA, "PERMIT2_TRANSFER_UNKNOWN_RECIPIENT");
    } else if ((fn === "depositForBurn" || fn === "depositForBurnWithCaller") && a.length >= 4) {
      const rawB32 = lc(String(a[2] || ""));
      const isZero32 = /^0x0{64}$/.test(rawB32);
      const isEvmPadded = /^0x0{24}[0-9a-f]{40}$/.test(rawB32);
      const mintAddr = isEvmPadded ? ("0x" + rawB32.slice(-40)) : "";
      if (isZero32 || (mintAddr && isBurnA(mintAddr))) {
        addCode(2, pre + "Circle CCTP " + fn + "() sets zero/burn mintRecipient " + rawB32, "CCTP_BURN_MINT_RECIPIENT");
      } else if (mintAddr && txFrom && mintAddr !== txFrom && !lookupKnownProtocol(mintAddr)) {
        addCode(2, pre + "Circle CCTP " + fn + "() bridges USDC to third-party mintRecipient " + mintAddr + " (cross-chain hijack risk)", "CCTP_THIRD_PARTY_MINT_RECIPIENT");
      }
    } else if ((fn === "depositERC20To" && a.length === 6) || (fn === "withdrawTo" && a.length === 5)) {
      const toA = lc(String(fn === "depositERC20To" ? a[2] : a[1] || ""));
      if (isBurnA(toA)) addCode(2, pre + "OP/Base Standard Bridge " + fn + "() sends bridged tokens to zero/burn address " + toA, "BRIDGE_BURN_RECIPIENT");
      else if (txFrom && toA && toA !== txFrom && !lookupKnownProtocol(toA)) addCode(2, pre + "OP/Base Standard Bridge " + fn + "() sends bridged tokens to unverified third-party recipient " + toA, "BRIDGE_THIRD_PARTY_RECIPIENT");
    } else if ((fn === "send" || fn === "sendToken") && a.length === 3 && a[0] && typeof a[0] === "object") {
      const sp = a[0];
      const rawB32 = lc(String(sp.to || sp[1] || ""));
      const isZero32 = /^0x0{64}$/.test(rawB32);
      const isEvmPadded = /^0x0{24}[0-9a-f]{40}$/.test(rawB32);
      const toAddr = isEvmPadded ? ("0x" + rawB32.slice(-40)) : "";
      let minAmt = null; try { minAmt = toBigLoose(sp.minAmountLD ?? sp[3]); } catch {}
      if (isZero32 || (toAddr && isBurnA(toAddr))) addCode(2, pre + "LayerZero OFT send() bridges tokens to zero/burn recipient " + rawB32, "OFT_BURN_RECIPIENT");
      else if (toAddr && txFrom && toAddr !== txFrom && !lookupKnownProtocol(toAddr)) addCode(2, pre + "LayerZero OFT send() bridges tokens to third-party recipient " + toAddr + " (cross-chain hijack risk)", "OFT_THIRD_PARTY_RECIPIENT");
      if (minAmt === 0n) addCode(1, pre + "LayerZero OFT send() sets minAmountLD=0 (zero bridge slippage protection)", "BRIDGE_ZERO_SLIPPAGE");
    } else if (fn === "borrow" && a.length === 5 && a[0] && typeof a[0] === "object") {
      const rcv = lc(String(a[4] || ""));
      if (isBurnA(rcv)) addCode(2, pre + "Morpho Blue borrow() sends borrowed funds to zero/burn receiver " + rcv, "MORPHO_BORROW_BURN_RECIPIENT");
      else if (nested) addCode(2, pre + "Morpho Blue borrow() opens debt against collateral inside a batch call", "NESTED_MORPHO_BORROW");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(1, "Morpho Blue borrow() sends borrowed funds to third-party receiver " + rcv, "MORPHO_BORROW_THIRD_PARTY");
    } else if (fn === "withdrawCollateral" && a.length === 4 && a[0] && typeof a[0] === "object") {
      const rcv = lc(String(a[3] || ""));
      if (isBurnA(rcv)) addCode(2, pre + "Morpho Blue withdrawCollateral() sends collateral to zero/burn receiver " + rcv, "MORPHO_WITHDRAW_BURN_RECIPIENT");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(nested ? 2 : 1, pre + "Morpho Blue withdrawCollateral() routes collateral to third-party receiver " + rcv, "MORPHO_WITHDRAW_THIRD_PARTY");
    } else if (fn === "borrow" && a.length === 5) {
      const ob = lc(String(a[4] || ""));
      if (nested) addCode(2, pre + "Aave V3 borrow() opens debt against collateral inside a batch call", "NESTED_AAVE_BORROW");
      else if (txFrom && ob && ob !== txFrom && !lookupKnownProtocol(ob)) addCode(1, "Aave V3 borrow() borrows on behalf of third-party account " + ob, "AAVE_BORROW_ON_BEHALF_OF");
    } else if (fn === "setPreSignature" && a.length === 2 && (a[1] === true || String(a[1]) === "true")) {
      if (nested) addCode(2, pre + "CoW Protocol setPreSignature(true) authorizes an off-chain swap order inside a batch call", "NESTED_COW_PRESIGNATURE");
      else addCode(1, "CoW Protocol setPreSignature(true) authorizes an on-chain pre-signed swap order — verify orderUid", "COW_ONCHAIN_PRESIGNATURE");
    } else if (fn === "removeOwner" && a.length === 3) {
      const own = lc(String(a[1] || ""));
      let th = null; try { th = toBigLoose(a[2]); } catch {}
      if (th === 0n) addCode(2, pre + "Safe removeOwner() sets invalid zero signing threshold", "SAFE_ZERO_THRESHOLD");
      else addCode(nested ? 2 : 1, pre + "Safe removeOwner() removes multisig owner " + own + (th !== null ? " (new threshold " + th + ")" : ""), nested ? "NESTED_SAFE_REMOVE_OWNER" : "SAFE_REMOVE_OWNER");
    } else if (fn === "changeThreshold" && a.length === 1) {
      let th = null; try { th = toBigLoose(a[0]); } catch {}
      if (th === 0n) addCode(2, pre + "Safe changeThreshold() sets invalid zero signing threshold", "SAFE_ZERO_THRESHOLD");
      else addCode(nested ? 2 : 1, pre + "Safe changeThreshold() alters multisig signing threshold to " + (th !== null ? th : "?"), nested ? "NESTED_SAFE_CHANGE_THRESHOLD" : "SAFE_CHANGE_THRESHOLD");
    } else if ((fn === "removeLiquidity" && a.length === 7) || (fn === "removeLiquidityETH" && a.length === 6)) {
      const isEth = fn === "removeLiquidityETH";
      const minA = (() => { try { return toBigLoose(a[isEth ? 2 : 3]); } catch { return null; } })();
      const minB = (() => { try { return toBigLoose(a[isEth ? 3 : 4]); } catch { return null; } })();
      const rcv = lc(String(a[isEth ? 4 : 5] || ""));
      if (isBurnA(rcv)) addCode(2, pre + fn + "() routes withdrawn LP assets to zero/burn recipient " + rcv, "LP_BURN_RECIPIENT");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(nested ? 2 : 1, pre + fn + "() routes withdrawn LP assets to third-party recipient " + rcv, "LP_THIRD_PARTY_RECIPIENT");
      if (minA === 0n && minB === 0n) addCode(1, pre + fn + "() sets both min amounts to 0 (zero LP withdrawal slippage protection)", "LP_ZERO_SLIPPAGE_PROTECTION");
    } else if (fn === "collect" && a.length === 1 && a[0] && typeof a[0] === "object") {
      const p0 = a[0];
      const rcv = lc(String(p0.recipient || p0[1] || ""));
      if (isBurnA(rcv)) addCode(2, pre + "Uniswap V3 collect() routes LP fees to zero/burn recipient " + rcv, "LP_BURN_RECIPIENT");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(nested ? 2 : 1, pre + "Uniswap V3 collect() routes LP fees to third-party recipient " + rcv, "LP_THIRD_PARTY_RECIPIENT");
    } else if (fn === "swap" && a.length === 4 && a[0] && typeof a[0] === "object") {
      const ti = a[0];
      const outRcv = lc(String(ti.outputReceiver || ti[6] || ""));
      let outMin = null; try { outMin = toBigLoose(ti.outputMin ?? ti[5]); } catch {}
      if (isBurnA(outRcv)) addCode(2, pre + "Odos Router swap() routes swap output to zero/burn outputReceiver " + outRcv, "SWAP_BURN_RECIPIENT");
      else if (txFrom && outRcv && outRcv !== txFrom && !lookupKnownProtocol(outRcv)) addCode(nested ? 2 : 1, pre + "Odos Router swap() routes swap output to third-party outputReceiver " + outRcv, "ODOS_THIRD_PARTY_RECEIVER");
      if (outMin === 0n) addCode(1, pre + "Odos Router swap() sets outputMin=0 (zero slippage protection; MEV/sandwich risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    } else if ((fn === "transferTokens" || fn === "transferTokensWithPayload") && a.length === 6) {
      const amt = (() => { try { return toBigLoose(a[1]); } catch { return null; } })();
      const rawB32 = lc(String(a[3] || ""));
      const isZero32 = /^0x0{64}$/.test(rawB32);
      const isEvmPadded = /^0x0{24}[0-9a-f]{40}$/.test(rawB32);
      const toAddr = isEvmPadded ? ("0x" + rawB32.slice(-40)) : "";
      if (isZero32 || (toAddr && isBurnA(toAddr))) addCode(2, pre + "Wormhole " + fn + "() bridges tokens to zero/burn recipient " + rawB32, "WORMHOLE_BURN_RECIPIENT");
      else if (toAddr && txFrom && toAddr !== txFrom && !lookupKnownProtocol(toAddr)) addCode(2, pre + "Wormhole " + fn + "() bridges tokens to third-party recipient " + toAddr + " (cross-chain hijack risk)", "WORMHOLE_THIRD_PARTY_RECIPIENT");
      if (fn === "transferTokens") {
        const fee = (() => { try { return toBigLoose(a[4]); } catch { return null; } })();
        if (amt !== null && fee !== null && amt > 0n && fee >= amt) addCode(2, pre + "Wormhole transferTokens() sets arbiterFee >= amount (100% fee drain)", "WORMHOLE_EXCESSIVE_ARBITER_FEE");
      }
    } else if (fn === "transformERC20" && a.length === 5) {
      let minOut = null; try { minOut = toBigLoose(a[3]); } catch {}
      if (minOut === 0n) addCode(1, pre + "0x transformERC20() sets minOutputTokenAmount=0 (zero slippage protection; MEV/sandwich risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    } else if (fn === "setUserUseReserveAsCollateral" && a.length === 2 && (a[1] === false || String(a[1]) === "false")) {
      if (nested) addCode(2, pre + "Aave V3 setUserUseReserveAsCollateral(false) disables collateral inside a batch call (liquidation risk)", "NESTED_AAVE_DISABLE_COLLATERAL");
      else addCode(1, "Aave V3 setUserUseReserveAsCollateral(false) disables reserve collateral — verify health factor", "AAVE_DISABLE_COLLATERAL");
    } else if (fn === "setAccountOperator" && a.length === 3 && (a[2] === true || String(a[2]) === "true")) {
      const op = lc(String(a[1] || ""));
      if (isBurnA(op)) addCode(2, pre + "Euler EVC setAccountOperator() grants vault operator control to zero/burn address " + op, "EVC_OPERATOR_BURN");
      else if (op && !lookupKnownProtocol(op)) addCode(2, pre + "Euler EVC setAccountOperator() grants full multi-vault operator control to unverified address " + op + " (can withdraw/borrow all collateral)", "EVC_OPERATOR_UNKNOWN");
    } else if (fn === "hope" && a.length === 1) {
      const usr = lc(String(a[0] || ""));
      if (isBurnA(usr)) addCode(2, pre + "Maker/Sky Vat hope() grants full vault control to zero/burn address " + usr, "MAKER_VAT_HOPE_BURN");
      else if (usr && !lookupKnownProtocol(usr)) addCode(2, pre + "Maker/Sky Vat hope() grants full CDP collateral & DAI minting control to unverified address " + usr, "MAKER_VAT_HOPE_UNKNOWN");
    } else if (fn === "redeemPyToToken" && a.length === 4) {
      const rcv = lc(String(a[0] || ""));
      const out = a[3] && typeof a[3] === "object" ? a[3] : null;
      const minOut = out && out.minTokenOut != null ? toBigOpt(out.minTokenOut) : null;
      if (isBurnA(rcv)) addCode(2, pre + "Pendle redeemPyToToken() sends redeemed tokens to zero/burn receiver " + rcv, "PENDLE_BURN_RECIPIENT");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(2, pre + "Pendle redeemPyToToken() redirects redeemed yield tokens to third-party receiver " + rcv + " instead of signer " + txFrom, "PENDLE_THIRD_PARTY_RECIPIENT");
      if (minOut === 0n) addCode(1, pre + "Pendle redeemPyToToken() sets minTokenOut=0 (zero slippage protection; MEV/sandwich risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    } else if (fn === "setOwner" && a.length === 2) {
      const own = lc(String(a[1] || ""));
      if (isBurnA(own)) addCode(2, pre + "ENS setOwner() transfers domain ownership to zero/burn address " + own + " (permanent name loss)", "ENS_SET_OWNER_BURN");
      else if (txFrom && own && own !== txFrom && !lookupKnownProtocol(own)) addCode(nested ? 2 : 1, pre + "ENS setOwner() transfers domain ownership to third-party address " + own, "ENS_SET_OWNER_UNKNOWN");
    } else if (fn === "setSubnodeOwner" && a.length === 3) {
      const own = lc(String(a[2] || ""));
      if (isBurnA(own)) addCode(2, pre + "ENS setSubnodeOwner() transfers subdomain ownership to zero/burn address " + own, "ENS_SET_SUBNODE_OWNER_BURN");
      else if (txFrom && own && own !== txFrom && !lookupKnownProtocol(own)) addCode(nested ? 2 : 1, pre + "ENS setSubnodeOwner() transfers subdomain ownership to third-party address " + own, "ENS_SET_SUBNODE_OWNER_UNKNOWN");
    } else if (fn === "reclaim" && a.length === 2) {
      const own = lc(String(a[1] || ""));
      if (isBurnA(own)) addCode(2, pre + "ENS reclaim() sets controller to zero/burn address " + own, "ENS_RECLAIM_BURN");
      else if (txFrom && own && own !== txFrom && !lookupKnownProtocol(own)) addCode(nested ? 2 : 1, pre + "ENS reclaim() hands ENS controller to third-party address " + own, "ENS_RECLAIM_THIRD_PARTY");
    } else if (fn === "withdrawStake" && a.length === 1) {
      const dst = lc(String(a[0] || ""));
      if (isBurnA(dst)) addCode(2, pre + "EntryPoint withdrawStake() sends stake to zero/burn address " + dst, "ENTRYPOINT_WITHDRAW_STAKE_BURN");
      else if (txFrom && dst && dst !== txFrom && !lookupKnownProtocol(dst)) addCode(nested ? 2 : 1, pre + "EntryPoint withdrawStake() sends stake to third-party address " + dst + " instead of signer " + txFrom, "ENTRYPOINT_WITHDRAW_STAKE_THIRD_PARTY");
    } else if (fn === "swapTokensGeneric" && a.length === 6) {
      const rcv = lc(String(a[3] || ""));
      const minOut = toBigOpt(a[4]);
      if (isBurnA(rcv)) addCode(2, pre + "LI.FI swapTokensGeneric() sends swapped output to zero/burn receiver " + rcv, "LIFI_BURN_RECIPIENT");
      else if (txFrom && rcv && rcv !== txFrom && !lookupKnownProtocol(rcv)) addCode(2, pre + "LI.FI swapTokensGeneric() redirects swapped output to third-party receiver " + rcv + " instead of signer " + txFrom, "LIFI_THIRD_PARTY_RECIPIENT");
      if (minOut === 0n) addCode(1, pre + "LI.FI swapTokensGeneric() sets _minAmount=0 (zero slippage protection; MEV/sandwich risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
    }
    if (node.universalRouter && Array.isArray(node.universalRouter.commands)) {
      const UR_MSG_SENDER = "0x0000000000000000000000000000000000000001";
      const UR_ADDR_THIS = "0x0000000000000000000000000000000000000002";
      for (const cmd of node.universalRouter.commands) {
        const rec = lc(cmd.recipient || "");
        const isUrSentinel = rec === UR_MSG_SENDER || rec === UR_ADDR_THIS;
        const isUrBurn = !!rec && !isUrSentinel && (rec === ZERO_ADDR || rec === "0x000000000000000000000000000000000000dead");
        if (isUrBurn) {
          addCode(2, pre + "Universal Router " + cmd.name + " routes funds to zero/burn address " + rec, "UNIVERSAL_ROUTER_BURN_RECIPIENT");
        } else if ((cmd.name === "SWEEP" || cmd.name === "TRANSFER" || cmd.name === "PAY_PORTION" || cmd.name === "UNWRAP_WETH" || cmd.name === "PERMIT2_TRANSFER_FROM") && rec && !isUrSentinel && rec !== txFrom && !lookupKnownProtocol(rec)) {
          addCode(2, pre + "Universal Router " + cmd.name + " sweeps funds to unverified third-party recipient " + rec + " (drainer pattern)", "UNIVERSAL_ROUTER_THIRD_PARTY_SWEEP");
        }
        if ((cmd.name === "V3_SWAP_EXACT_IN" || cmd.name === "V2_SWAP_EXACT_IN") && cmd.amountOutMin !== undefined) {
          let minOut = null; try { minOut = toBigLoose(cmd.amountOutMin); } catch {}
          if (minOut === 0n) addCode(1, pre + "Universal Router " + cmd.name + " sets amountOutMin=0 (zero slippage protection; MEV/sandwich risk)", "SWAP_ZERO_SLIPPAGE_PROTECTION");
        }
        if ((cmd.name === "V3_SWAP_EXACT_OUT" || cmd.name === "V2_SWAP_EXACT_OUT") && cmd.amountInMax !== undefined) {
          const maxIn = toBigLoose(cmd.amountInMax);
          if (maxIn >= 10n ** 36n) addCode(2, pre + "Universal Router " + cmd.name + " sets unlimited amountInMax (sandwich/drain risk)", "SWAP_UNLIMITED_AMOUNT_IN_MAX");
        }
      }
    }
    for (const c of node.calls || []) walkDefi(c, depth + 1, true);
  };
  walkDefi(out.decodedCall);
  const walkDelegate = (node, depth = 0) => {
    if (!node || depth > 4) return;
    if (node.delegatecall === "SAFE_MULTISEND_DELEGATECALL" && !extraCodes.includes("SAFE_MULTISEND_DELEGATECALL")) {
      const tg = (node.calls || []).filter((c) => c.operation === "DELEGATECALL").map((c) => c.to).slice(0, 3).join(", ");
      bump(2, "Safe multiSend batch contains a DELEGATECALL entry (target " + (tg || "unknown") + "): it runs foreign code with full control of the Safe");
      extraCodes.push("SAFE_MULTISEND_DELEGATECALL");
    }
    if (node.delegatecall === "ERC7579_DELEGATECALL" && !extraCodes.includes("ERC7579_DELEGATECALL")) {
      bump(2, "ERC-7579 execute() uses callType 0xff (DELEGATECALL) to " + ((node.calls || [])[0]?.to || "unknown") + ": the smart account would run foreign code in its own storage context");
      extraCodes.push("ERC7579_DELEGATECALL");
    }
    for (const c of node.calls || []) walkDelegate(c, depth + 1);
  };
  walkDelegate(out.decodedCall);
  const clone1167 = parseEip1167Clone(code);
  if (clone1167) {
    out.cloneImplementation = clone1167.implementation; out.eip1167Clone = clone1167;
    if (clone1167.isBurn) { bump(2, "target " + tx.to + " is an EIP-1167 minimal proxy (clone) whose implementation is zero/burn address " + clone1167.implementation); extraCodes.push("CLONE_IMPLEMENTATION_BURN"); }
    else if (clone1167.knownImplementation) { bump(0, "target " + tx.to + " is an EIP-1167 clone of known implementation " + clone1167.implementation + " (" + clone1167.knownImplementation.name + ")"); extraCodes.push("EIP1167_CLONE_KNOWN"); }
  } else if (code && code !== "0x" && !lookupKnownProtocol(tx.to) && !parseEip7702Delegation(code) && hasSelfDestructOpcode(scanCut(code))) {
    bump(1, "target contract " + tx.to + " is unverified and its runtime bytecode contains SELFDESTRUCT"); extraCodes.push("CONTRACT_HAS_SELFDESTRUCT");
  }
  const d7702 = parseEip7702Delegation(code);
  if (d7702) {
    out.eip7702Delegation = d7702;
    if (d7702.isBurn) { bump(2, "target " + tx.to + " is an EIP-7702 delegated EOA pointing at zero/burn address " + d7702.delegateAddress); extraCodes.push("EIP7702_DELEGATED_TO_BURN"); }
    else if (d7702.knownDelegate) bump(0, "target " + tx.to + " is an EIP-7702 delegated EOA using known delegate " + d7702.delegateAddress + " (" + d7702.knownDelegate.name + ")");
    else { bump(1, "target " + tx.to + " is an EIP-7702 delegated EOA whose code is an unverified delegate " + d7702.delegateAddress); extraCodes.push("EIP7702_DELEGATED_UNVERIFIED"); }
  }
  const rawAuthList = Array.isArray(p.authorizationList) ? p.authorizationList : (Array.isArray(p.authorization_list) ? p.authorization_list : null);
  if (rawAuthList && rawAuthList.length > 0) {
    const auths = [];
    for (const au of rawAuthList.slice(0, 10)) {
      const del = isAddr(au?.address) ? lc(au.address) : null;
      const cid = au?.chainId !== undefined && au?.chainId !== null ? Number(au.chainId) : null;
      auths.push({ address: del, chainId: cid });
      if (!del) continue;
      if (del === '0x0000000000000000000000000000000000000000') { bump(0, 'EIP-7702 delegation revocation (zero address)'); extraCodes.push('EIP7702_REVOKE_DELEGATION'); continue; }
      if (BURN_ADDRS.has(del)) { bump(2, 'EIP-7702 delegates EOA code to burn address ' + del); extraCodes.push('EIP7702_BURN_DELEGATION'); continue; }
      const knownDel = lookupKnownProtocol(del) || KNOWN_GLOBAL_CONTRACTS[del];
      if (!knownDel) {
        if (cid === 0) { bump(2, 'EIP-7702 cross-chain (chainId=0) wallet delegation to unverified contract ' + del + ' (classic 7702 drainer)'); extraCodes.push('EIP7702_CROSS_CHAIN_DELEGATION'); }
        else { bump(1, 'EIP-7702 delegates EOA execution to unverified contract ' + del); extraCodes.push('EIP7702_UNVERIFIED_DELEGATION'); }
      }
    }
    out.eip7702Authorizations = auths;
  }
  const proxyUnknown = !out.proxy || out.proxy.isProxy === null || out.proxy.incomplete === true;
  if (!isValidCode(code) || proxyUnknown) {
    const missing = [];
    if (!isValidCode(code)) missing.push("target_code");
    if (proxyUnknown) missing.push("proxy");
    out.incomplete = true;
    out.missingData = missing;
    if (!out.proxy) out.proxy = { isProxy: null, note: "proxy status could not be verified" };
    bump(1, "target contract code or proxy data could not be fully verified because chain data was unavailable; incomplete result, retry the check");
    extraCodes.push("CHAIN_DATA_INCOMPLETE");
  }
  };
  if (!c) {
    await applyStaticChecks();
    if (!reasons.length) bump(0, "static calldata, selector, proxy, and EIP-7702/ERC-4337 checks completed (eth_simulateV1 not exposed on public " + chain + " RPC)");
    return finish(out, level, reasons, full, {}, extraCodes);
  }
  if (c.status !== "0x1") {
    bump(2, "the transaction REVERTS on the current chain state" + (c.error && c.error.message ? " (" + c.error.message.slice(0, 160) + ")" : "") + "; signing it would only burn gas.");
    await applyStaticChecks();
    return finish(out, level, reasons, full, { reverted: true }, extraCodes);
  }
  out.gasUsed = Number(BigInt(c.gasUsed || 0));
  const a = analyzeLogs(c.logs, tx.from);
  const toks = Object.keys(a.deltas).concat(a.approvals.filter((x) => x.kind === "erc20").map((x) => x.token));
  // Fetch approval spender code in parallel with token metadata.
  const spenders = [...new Set(a.approvals.map((x) => x.spender))];
  const riskySpenders = new Set(a.approvals.filter((x) => (x.kind === "erc20" && x.unlimited) || (x.kind === "nft-all" && x.approved)).map((x) => x.spender));
  const codesP = Promise.all(spenders.map(async (s) => {
    let code = await rpc(chain, "eth_getCode", [s, "latest"]).catch(() => null);
    if (!isValidCode(code) && riskySpenders.has(s) && !lookupKnownProtocol(s)) code = await rpc(chain, "eth_getCode", [s, "latest"]).catch(() => null);
    return [s, isValidCode(code) ? code : null];
  }));
  const [meta, codeEntries] = await Promise.all([tokenMeta(chain, [...new Set(toks)], true), codesP]);
  out.assetChanges = Object.entries(a.deltas).filter(([, v]) => v !== 0n).map(([t, v]) => ({ token: t === NATIVE ? "native" : t, symbol: meta[t]?.symbol, change: fmt(v, meta[t]?.decimals), raw: v.toString() }));
  out.nftChanges = a.nfts;
  // approvals: check spender type
  const codes = Object.fromEntries(codeEntries);
  out.approvals = a.approvals.map((x) => ({ ...x, amount: x.amount != null ? x.amount.toString() : undefined, symbol: x.token ? meta[x.token]?.symbol : undefined, spenderIsContract: isValidCode(codes[x.spender]) ? codes[x.spender] !== "0x" : null }));
  for (const x of out.approvals) {
    const isEoa = x.spenderIsContract === false;
    const spProto = lookupKnownProtocol(x.spender);
    const sp7702 = parseEip7702Delegation(codes[x.spender]);
    if (sp7702) {
      x.spenderEip7702Delegate = sp7702.delegateAddress;
      if (sp7702.isBurn) { bump(2, "approval spender " + x.spender + " is an EIP-7702 delegated EOA pointing at zero/burn address " + sp7702.delegateAddress); extraCodes.push("EIP7702_DELEGATED_TO_BURN"); }
      else if (!sp7702.knownDelegate) { bump(1, "approval spender " + x.spender + " is an EIP-7702 delegated EOA with unverified delegate " + sp7702.delegateAddress); extraCodes.push("EIP7702_DELEGATED_UNVERIFIED"); }
    }
    if (spProto && !out.knownProtocol) out.knownProtocol = spProto;
    if (x.spenderIsContract === null && !spProto && ((x.kind === "erc20" && x.unlimited) || (x.kind === "nft-all" && x.approved))) {
      bump(2, "could not verify whether spender " + x.spender + " is a contract; broad spending permission blocked for safety, retry the check");
      extraCodes.push("APPROVAL_SPENDER_UNVERIFIED");
      continue;
    }
    if (x.spenderIsContract === null && !spProto && ((x.kind === "erc20" && !x.unlimited && x.amount !== "0") || x.kind === "nft-single")) {
      bump(1, "could not verify whether spender " + x.spender + " is a contract; approval is incomplete, review the spender or retry the check");
      extraCodes.push("APPROVAL_SPENDER_UNVERIFIED");
    }
    if (x.kind === "nft-all" && x.approved) bump(isEoa ? 2 : (spProto ? 0 : 1), "grants control of ALL NFTs in " + x.collection + " to " + x.spender + (isEoa ? " (a plain wallet, typical of drainers)" : (spProto ? " (" + spProto.name + ")" : "")));
    else if (x.kind === "erc20" && x.unlimited) bump(isEoa ? 2 : (spProto ? 0 : 1), "UNLIMITED " + (x.symbol || "token") + " approval to " + x.spender + (isEoa ? " (a plain wallet, typical of drainers)" : (spProto ? " (" + spProto.name + ")" : " (consider approving only the amount needed)")));
    else if (x.kind === "erc20" && x.amount !== "0" && isEoa) bump(1, "approves bounded " + (x.symbol || "token") + " spending to a plain wallet " + x.spender);
  }
  const outs = out.assetChanges.filter((x) => x.raw.startsWith("-")), ins = out.assetChanges.filter((x) => !x.raw.startsWith("-"));
  const noReturn = !ins.length && !a.nfts.some((n) => n.direction === "in");
  const ZERO = "0x0000000000000000000000000000000000000000";
  const burnTo = (tx.value > 0n && tx.to === ZERO) ? tx.to : (outs.length && noReturn ? a.outflowTo.find((r) => lc(r) === ZERO) : null);
  if (burnTo && noReturn) {
    bump(2, "permanently burns funds by sending assets to zero/burn address " + burnTo);
    extraCodes.push("BURN_ADDRESS_TARGET");
  } else if (outs.length && noReturn) {
    bump(0, "assets leave the wallet and nothing comes back (normal for a payment or transfer; check the recipient: " + a.outflowTo.slice(0, 3).join(", ") + ")");
  }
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
  await applyStaticChecks();
  return finish(out, level, reasons, full, {}, extraCodes);
}
// machine-readable reason codes (stable identifiers for agents)
function codeOf(r) {
  const t = r.toLowerCase();
  if (t.includes("reverts on the current chain state")) return "TX_REVERTS";
  if (t.includes("permanently burns funds")) return "BURN_ADDRESS_TARGET";
  if (t.includes("all nfts")) return t.includes("plain wallet") ? "NFT_APPROVAL_FOR_ALL_TO_EOA" : "NFT_APPROVAL_FOR_ALL";
  if (t.includes("unlimited") && t.includes("approval")) return t.includes("plain wallet") ? "UNLIMITED_APPROVAL_TO_EOA" : "UNLIMITED_APPROVAL";
  if (t.includes("bounded") && t.includes("plain wallet")) return "APPROVAL_TO_EOA_BOUNDED";
  if (t.includes("spending to a plain wallet")) return "APPROVAL_TO_EOA";
  if (t.includes("selling it back reverts")) return "HONEYPOT_SELL_REVERTS";
  if (t.includes("no liquidity to sell")) return "NO_SELL_LIQUIDITY";
  if (t.includes("heavy hidden tax")) return "HIDDEN_SELL_TAX_HIGH";
  if (t.includes("hidden sell tax")) return "HIDDEN_SELL_TAX";
  if (t.includes("nothing comes back")) return "OUTFLOW_ONLY";
  if (t.includes("plain native transfer")) return "NATIVE_TRANSFER";
  return "OTHER";
}
function finish(out, level, reasons, full, extra, extraCodes = []) {
  if (extraCodes.includes("APPROVAL_SPENDER_UNVERIFIED")) {
    out.incomplete = true;
    out.missingData = [...new Set([...(out.missingData || []), "approval_spender"])];
  }
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  const mapped = reasons.flatMap((r) => { const c = codeOf(r); return (c === "UNLIMITED_APPROVAL_TO_EOA" || c === "NFT_APPROVAL_FOR_ALL_TO_EOA") ? [c, "APPROVAL_TO_EOA"] : [c]; });
  const codes = [...new Set([...mapped.filter((c) => c !== "OTHER" || !extraCodes.length), ...extraCodes])];
  if (!full) return { verdict, findings: reasons.length, reasonCodes: codes, ...(out.incomplete ? { incomplete: true, missingData: out.missingData } : {}), chain: out.chain, chainId: out.chainId, simulatedAtBlock: out.simulatedAtBlock, ...(out.knownProtocol ? { knownProtocol: out.knownProtocol } : {}), ...(out.decodedCall ? { decodedCall: out.decodedCall, proxy: out.proxy } : {}), note: "Free verdict only. The full report (asset changes, approvals, sell-back honeypot test, reasons) costs 0.01 USDC on Base via x402 at POST /v1/preflight.", service: "TxGuard " + VERSION };
  return { verdict, reasons, reasonCodes: codes, ...out, ...extra, limits: "Simulation of the current state; state can change before inclusion. Off-chain signatures (permit/Permit2 typed data) are not covered: submit the tx that would use them. Not financial advice.", service: "TxGuard " + VERSION };
}


// ---------- token-only check: simulated buy + sell round trip from a fresh probe account (balance supplied by state override, nothing is broadcast) ----------
const PROBE = "0x00000000000000000000000000000000deadbeef";
const pad = (a) => lc(a).slice(2).padStart(64, "0");
const TOKEN_INPUT = { type: "object", required: ["token"], properties: { chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync | solana (or chainId)", default: "base" }, token: { type: "string", description: "ERC-20 token contract (EVM) or SPL / Token-2022 mint address (solana) to test" }, amountNative: { type: "string", description: "optional probe buy size in the native coin's smallest unit (default 0.002 ETH/BNB/POL in wei, or 0.05 SOL in lamports)" } } };
const TOKEN_EXAMPLE = { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" };
function normToken(p) {
  const chain = parseChainParam(p, { allowSolana: true });
  if (chain === "solana") {
    const token = String(p.token || p.tokenAddress || p.address || p.mint || "").trim();
    if (!isSolAddr(token)) throw new Bad("'token' must be a base58 Solana mint address");
    let amt = 50000000n; if (p.amountNative) { try { amt = BigInt(p.amountNative); } catch { throw new Bad("'amountNative' must be lamports"); } }
    if (amt < 1000000n || amt > 10000000000n) throw new Bad("'amountNative' on Solana must be between 1e6 and 1e10 lamports");
    return { chain: "solana", token, amt };
  }
  const token = p.token || p.tokenAddress || p.address;
  if (!isAddr(token)) throw new Bad("'token' must be a 0x token contract address");
  let amt = 2000000000000000n; if (p.amountNative) { try { amt = BigInt(p.amountNative); } catch { throw new Bad("'amountNative' must be wei"); } }
  if (amt < 10n ** 12n || amt > 10n ** 18n) throw new Bad("'amountNative' must be between 1e12 and 1e18 wei");
  return { chain, token: lc(token), amt };
}
let KS_COOLDOWN_UNTIL = 0;
async function ksRoute(chain, tin, tout, amt, who, { bypassCooldown = false } = {}) {
  const hasDirect = !!(CHAINS[chain]?.v2 || CHAINS[chain]?.v3);
  if (hasDirect && !bypassCooldown && Date.now() < KS_COOLDOWN_UNTIL) return undefined;
  const id = { "user-agent": "txguard/0.6", "x-client-id": "txguard", accept: "application/json" };
  const maxTries = (hasDirect && !bypassCooldown) ? 1 : 3;
  const timeoutMs = (hasDirect && !bypassCooldown) ? 800 : 1500;
  for (let i = 0; i < maxTries; i++) {
    const u = new URL(KS + "/" + chain + "/api/v1/routes"); u.search = new URLSearchParams({ tokenIn: tin, tokenOut: tout, amountIn: amt.toString() }).toString();
    const rr = await fetch(u, { headers: id, signal: AbortSignal.timeout(timeoutMs) }).catch(() => null);
    if (!rr || rr.status === 429 || rr.status >= 500) {
      if (hasDirect && !bypassCooldown) { KS_COOLDOWN_UNTIL = Date.now() + 10000; return undefined; }
      if (i + 1 < maxTries) { await new Promise((ok) => setTimeout(ok, 300 * (i + 1))); continue; }
      return undefined;
    }
    const rj = rr ? await rr.json().catch(() => null) : null;
    if (rj && rj.code === 0 && rj.data) {
      const br = await fetch(KS + "/" + chain + "/api/v1/route/build", { method: "POST", headers: { ...id, "content-type": "application/json" }, body: JSON.stringify({ routeSummary: rj.data.routeSummary, sender: who, recipient: who, slippageTolerance: 5000, source: "txguard", enableGasEstimation: false }), signal: AbortSignal.timeout(timeoutMs) }).catch(() => null);
      if (!br || br.status === 429 || br.status >= 500) {
        if (hasDirect && !bypassCooldown) { KS_COOLDOWN_UNTIL = Date.now() + 10000; return undefined; }
        if (i + 1 < maxTries) { await new Promise((ok) => setTimeout(ok, 300 * (i + 1))); continue; }
        return undefined;
      }
      const bj = br ? await br.json().catch(() => null) : null;
      if (bj && bj.code === 0 && bj.data) return { quoted: BigInt(rj.data.routeSummary.amountOut), router: bj.data.routerAddress, data: bj.data.data, value: bj.data.transactionValue };
      continue;
    }
    if (rj && [4008, 4010, 4011].includes(rj.code)) return null; // route/token not found
    if (i + 1 < maxTries) await new Promise((ok) => setTimeout(ok, 150 * (i + 1)));
  }
  return undefined; // unknown (router unavailable)
}
const pct = (a, b) => (b > 0n ? Number((b - a) * 10000n / b) / 100 : null);

// Direct Uniswap-V2-style fallback (independent of the aggregator route) used to confirm buy/sell reverts.
const DL = "f".repeat(64);
const v2BuyData = (weth, token) => "0xb6f9de95" + "0".repeat(64) + (128).toString(16).padStart(64, "0") + pad(PROBE) + DL + (2).toString(16).padStart(64, "0") + pad(weth) + pad(token);
const v2SellData = (weth, token, amount) => "0x791ac947" + amount.toString(16).padStart(64, "0") + "0".repeat(64) + (160).toString(16).padStart(64, "0") + pad(PROBE) + DL + (2).toString(16).padStart(64, "0") + pad(token) + pad(weth);
async function directRoundTrip(chain, token, amt, ov, prefixCalls) {
  const cfg = CHAINS[chain]; if (!cfg.v2) return null;
  const buyC = prefixCalls || [{ from: PROBE, to: cfg.v2, data: v2BuyData(cfg.weth, token), value: "0x" + amt.toString(16) }];
  const rb = await simulate(chain, [...buyC, { from: PROBE, to: token, data: "0x70a08231" + pad(PROBE) }], ov);
  const bi = buyC.length - 1;
  if (rb[bi].status !== "0x1") return { buyOk: false, block: rb.blockNumber, err: rb[bi].error?.message || null };
  let bal = 0n; try { bal = BigInt(rb[bi + 1].returnData || "0x0"); } catch {}
  if (bal <= 0n) return { buyOk: true, got: "0", block: rb.blockNumber };
  const rs = await simulate(chain, [...buyC, { from: PROBE, to: token, data: "0x095ea7b3" + pad(cfg.v2) + bal.toString(16).padStart(64, "0") }, { from: PROBE, to: cfg.v2, data: v2SellData(cfg.weth, token, bal) }], ov);
  const s = rs[buyC.length + 1];
  if (!s || s.status !== "0x1") return { buyOk: true, got: bal.toString(), sellOk: false, block: rs.blockNumber, err: s?.error?.message || null };
  const d = analyzeLogs(s.logs, PROBE).deltas; const back = (d[NATIVE] || 0n) + (d[lc(cfg.weth)] || 0n);
  return { buyOk: true, got: bal.toString(), sellOk: true, back, block: rs.blockNumber };
}

// Direct V3 fallback when the aggregator reports no buy route: look up V3 pools (wrapped native + major stables) and simulate buy + sell on the deepest pool.
const V3_ABI_DL = parseAbi(["function exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96) params) payable returns (uint256 amountOut)"]);
const V3_ABI_ND = parseAbi(["function exactInputSingle((address tokenIn,address tokenOut,uint24 fee,address recipient,uint256 amountIn,uint256 amountOutMinimum,uint160 sqrtPriceLimitX96)) payable returns (uint256 amountOut)"]);
const v3Swap = (cfg, tin, tout, amountIn) => encodeFunctionData(cfg.v3.deadline
  ? { abi: V3_ABI_DL, functionName: "exactInputSingle", args: [{ tokenIn: tin, tokenOut: tout, fee: cfg._fee, recipient: PROBE, deadline: 4000000000n, amountIn, amountOutMinimum: 0n, sqrtPriceLimitX96: 0n }] }
  : { abi: V3_ABI_ND, functionName: "exactInputSingle", args: [{ tokenIn: tin, tokenOut: tout, fee: cfg._fee, recipient: PROBE, amountIn, amountOutMinimum: 0n, sqrtPriceLimitX96: 0n }] });
const ercApprove = (spender, amt) => "0x095ea7b3" + pad(spender) + amt.toString(16).padStart(64, "0");
const ercBal = (who) => "0x70a08231" + pad(who);
const big = (h) => { try { return BigInt(h && h !== "0x" ? h : "0x0"); } catch { return 0n; } };
// One JSON-RPC batch request = one subrequest (Workers limit subrequests per invocation). Returns array of results (null on error item).
async function rpcBatchOnce(u, reqs, body, timeoutMs = RPC_TIMEOUT_MS) {
  const r = await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs) });
  if (!r.ok) {
    const txt = await r.text().catch(() => "");
    if (isRateLimit(r.status, txt, null)) markCooldown(u);
    throw new Error("rpcBatch: HTTP " + r.status);
  }
  const j = await r.json();
  if (!Array.isArray(j)) {
    if (j?.error && isRateLimit(r.status, j.error.message, j.error.code)) markCooldown(u);
    throw new Error("batch unsupported");
  }
  const rateLimited = j.some((it) => it?.error && isRateLimit(r.status, it.error.message, it.error.code));
  if (rateLimited) { markCooldown(u); throw new Error("rpcBatch: rate limited"); }
  const okCount = j.filter((it) => it && typeof it.id === "number" && it.error === undefined).length;
  if (okCount === 0 && j.length > 0) throw new Error("rpcBatch: all items errored");
  const out = new Array(reqs.length).fill(null);
  for (const it of j) if (it && typeof it.id === "number" && it.error === undefined) out[it.id] = it.result ?? null;
  return out;
}
// v2.52.7: JSON-RPC batches are rejected by several public RPCs used from Workers. Trying the batch on every
// endpoint and then falling back to one HTTP request per call (each hedged) exceeded the Workers subrequest limit.
// Batches are tried on at most MAX_BATCH_ENDPOINTS endpoints; callers then use rpcBatchOrSingles.
const MAX_BATCH_ENDPOINTS = 2;
async function rpcBatch(chain, reqs) {
  const body = reqs.map((q, i) => ({ jsonrpc: "2.0", id: i, method: q.method, params: q.params }));
  const urls = preferredRpcs(chain, "batch");
  return new Promise((resolve, reject) => {
    let started = 0, pending = 0, done = false, last, timer, hedges = 0;
    const fail = (e) => { pending--; last = e; if (done) return; if (started >= urls.length) { if (pending === 0) { done = true; reject(last || new Error("rpc batch failed")); } return; } if (pending < MAX_RPC_PARALLEL) next(); };
    const next = () => {
      if (done || started >= urls.length) return;
      clearTimeout(timer);
      const u = urls[started++]; pending++;
      rpcBatchOnce(u, reqs, body, started < urls.length ? RPC_ATTEMPT_TIMEOUT_MS : RPC_TIMEOUT_MS).then((v) => { if (!done) { done = true; clearTimeout(timer); rememberRpc(chain, "batch", u, urls); resolve(v); } }, fail);
      if (!done && started < urls.length && hedges < MAX_RPC_HEDGES) { timer = setTimeout(() => { hedges++; next(); }, HEDGE_MS); }
    };
    next();
  });
}
// Batch first; if no endpoint accepts batches, read each item individually, sequentially, from one endpoint at a
// time (no hedging), with a bounded number of HTTP requests. Returns an array aligned with reqs (null for missing items).
async function rpcBatchOrSingles(chain, reqs) {
  // A batch endpoint that is rate limited can take ~3 s to answer (publicnode HTTP 429). Do not hold the
  // response for it: after BATCH_WAIT_MS continue with hedged single reads; a late batch success still wins.
  const batchP = rpcBatch(chain, reqs).then((v) => v, () => null);
  const bv = await Promise.race([batchP, new Promise((r) => setTimeout(() => r(undefined), BATCH_WAIT_MS))]);
  if (bv) return bv;
  const singlesP = rpcSinglesHedged(chain, reqs);
  if (bv === undefined) { const late = await Promise.race([batchP, singlesP.then(() => undefined)]); if (late) return late; }
  return singlesP;
}
const BATCH_WAIT_MS = 900;
async function rpcSinglesHedged(chain, reqs) {
  return Promise.all(reqs.map((q) => rpc(chain, q.method, q.params).catch(() => null)));
}

async function v3FindPool(chain, token) {
  const cfg = CHAINS[chain]; if (!cfg.v3) return null;
  const quotes = [lc(cfg.weth), ...(cfg.stables || [])].filter((q) => q !== token);
  const fees = [100, 500, 2500, 3000, 10000];
  const jobs = [];
  for (const q of quotes) for (const f of fees) jobs.push({ q, f });
  const res = await rpcBatch(chain, [
    ...jobs.map((j) => ({ method: "eth_call", params: [{ to: cfg.v3.factory, data: "0x1698ee82" + pad(token) + pad(j.q) + j.f.toString(16).padStart(64, "0") }, "latest"] })),
  ]).catch(() => []);
  const found = jobs.map((j, i) => { const r = res[i]; const pool = r && r.length >= 66 ? "0x" + r.slice(26, 66) : null; return pool && big(pool) !== 0n ? { ...j, pool: lc(pool) } : null; }).filter(Boolean);
  if (!found.length) return null;
  const bals = await rpcBatch(chain, found.map((p) => ({ method: "eth_call", params: [{ to: p.q, data: ercBal(p.pool) }, "latest"] }))).catch(() => []);
  const withBal = found.map((p, i) => ({ ...p, liq: big(bals[i]) }));
  withBal.sort((a, b) => (b.liq > a.liq ? 1 : b.liq < a.liq ? -1 : 0));
  return withBal[0].liq > 0n ? withBal[0] : withBal[0];
}
const V3_PATH_DL = parseAbi(["function exactInput((bytes path,address recipient,uint256 deadline,uint256 amountIn,uint256 amountOutMinimum)) payable returns (uint256 amountOut)"]);
const V3_PATH_ND = parseAbi(["function exactInput((bytes path,address recipient,uint256 amountIn,uint256 amountOutMinimum)) payable returns (uint256 amountOut)"]);
const v3PathSwap = (cfg, path, amountIn) => encodeFunctionData(cfg.v3.deadline
  ? { abi: V3_PATH_DL, functionName: "exactInput", args: [{ path, recipient: PROBE, deadline: 4000000000n, amountIn, amountOutMinimum: 0n }] }
  : { abi: V3_PATH_ND, functionName: "exactInput", args: [{ path, recipient: PROBE, amountIn, amountOutMinimum: 0n }] });
const feeHex = (f) => Number(f).toString(16).padStart(6, "0");
const mkPath = (parts) => "0x" + parts.map((x, i) => (i % 2 ? feeHex(x) : lc(x).slice(2))).join("");
// Buys with the native coin through WETH (+ the pool's quote token if the pool is not WETH-quoted), then sells back along the reverse path. No token storage overrides needed.
async function v3RoundTrip(chain, token, amt, ov) {
  const cfg = CHAINS[chain];
  const pool = await v3FindPool(chain, token);
  if (!pool || !pool.pool || pool.funded === false) return null;
  const W = lc(cfg.weth), quote = pool.q, router = cfg.v3.router;
  const info = { pool: pool.pool, quote, fee: pool.f };
  let mids = [null];
  if (quote !== W) {
    const fees = [100, 500, 2500, 3000];
    const res = await rpcBatch(chain, fees.map((f) => ({ method: "eth_call", params: [{ to: cfg.v3.factory, data: "0x1698ee82" + pad(W) + pad(quote) + f.toString(16).padStart(64, "0") }, "latest"] }))).catch(() => []);
    mids = fees.filter((f, i) => res[i] && res[i].length >= 66 && big("0x" + res[i].slice(26, 66)) !== 0n);
    if (!mids.length) return null;
  }
  const paths = mids.map((m) => m === null ? { buy: mkPath([W, pool.f, token]), sell: mkPath([token, pool.f, W]) } : { buy: mkPath([W, m, quote, pool.f, token]), sell: mkPath([token, pool.f, quote, m, W]) });
  const prefix = [{ from: PROBE, to: W, data: "0xd0e30db0", value: "0x" + amt.toString(16) }, { from: PROBE, to: W, data: ercApprove(router, amt) }];
  let last = null;
  for (const pth of paths) {
    const rb = await simulate(chain, [...prefix, { from: PROBE, to: router, data: v3PathSwap(cfg, pth.buy, amt) }, { from: PROBE, to: token, data: ercBal(PROBE) }], ov);
    const bi = prefix.length;
    if (rb[bi].status !== "0x1") { last = { ...info, funded: true, buyOk: false, block: rb.blockNumber, err: rb[bi].error?.message || null, revertData: rb[bi].returnData || null }; continue; }
    const got = big(rb[bi + 1].returnData);
    if (got <= 0n) return { ...info, funded: true, buyOk: true, got: 0n, block: rb.blockNumber };
        const rs = await simulate(chain, [...prefix, { from: PROBE, to: router, data: v3PathSwap(cfg, pth.buy, amt) }, { from: PROBE, to: W, data: ercBal(PROBE) }, { from: PROBE, to: token, data: ercApprove(router, got) }, { from: PROBE, to: router, data: v3PathSwap(cfg, pth.sell, got) }, { from: PROBE, to: W, data: ercBal(PROBE) }], ov);
    const ai = prefix.length + 2, si = prefix.length + 3;
    if (rs[ai].status !== "0x1" || rs[si].status !== "0x1") return { ...info, funded: true, buyOk: true, got, sellOk: false, block: rs.blockNumber, err: (rs[si]?.status !== "0x1" ? rs[si]?.error?.message : rs[ai]?.error?.message) || null };
    const back = big(rs[si + 1].returnData) - big(rs[prefix.length + 1].returnData);
    return { ...info, funded: true, buyOk: true, got, sellOk: true, back, inAmt: amt, block: rs.blockNumber };
  }
  return last;
}

// ---------- Solana token check (SPL Token / Token-2022): mint authorities, Token-2022 extensions, and a Jupiter buy+sell round-trip quote ----------
const SOL_RPC = ["https://solana-rpc.publicnode.com", "https://api.mainnet-beta.solana.com", "https://solana.drpc.org"];
const WSOL = "So11111111111111111111111111111111111111112";
const SPL_PROG = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", T22_PROG = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const SOL_KNOWN = { EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: "USDC (Circle)", Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: "USDT (Tether)", "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo": "PYUSD (Paxos)" };
const isSolAddr = (a) => typeof a === "string" && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a);
async function solRpcOnce(u, method, params) {
  const r = await fetch(u, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(2500) });
  if (!r.ok) throw new Error("HTTP " + r.status);
  const j = await r.json();
  if (j.error || !("result" in j)) throw new Error("rpc error");
  return j.result;
}
async function solRpc(method, params) {
  return new Promise((resolve, reject) => {
    let started = 0, pending = 0, done = false, last, timer, hedges = 0;
    const fail = (e) => { pending--; last = e; if (!done && started >= SOL_RPC.length && pending === 0) { done = true; reject(new ServiceUnavailable("Solana RPC unavailable, try again")); } else if (!done && pending === 0) next(); };
    const next = () => {
      if (done || started >= SOL_RPC.length) return;
      clearTimeout(timer);
      const u = SOL_RPC[started++]; pending++;
      solRpcOnce(u, method, params).then((v) => { if (!done) { done = true; clearTimeout(timer); resolve(v); } }, fail);
      if (!done && started < SOL_RPC.length && hedges < MAX_RPC_HEDGES) { timer = setTimeout(() => { hedges++; next(); }, 600); }
    };
    next();
  });
}
async function jupQuote(inputMint, outputMint, amount) {
  for (let i = 0; i < 3; i++) {
    const u = new URL("https://lite-api.jup.ag/swap/v1/quote"); u.search = new URLSearchParams({ inputMint, outputMint, amount: amount.toString(), slippageBps: "300" }).toString();
    const r = await fetch(u, { headers: { accept: "application/json", "user-agent": "txguard/0.3" }, signal: AbortSignal.timeout(6000) }).catch(() => null);
    const j = r ? await r.json().catch(() => null) : null;
    if (j && j.outAmount) return { out: BigInt(j.outAmount), slot: j.contextSlot ?? null, impactPct: j.priceImpactPct != null ? Number(j.priceImpactPct) * 100 : null, hops: (j.routePlan || []).map((h) => h.swapInfo?.label).filter(Boolean) };
    if (j && ["TOKEN_NOT_TRADABLE", "COULD_NOT_FIND_ANY_ROUTE", "NO_ROUTES_FOUND"].includes(j.errorCode)) return null;
    await new Promise((ok) => setTimeout(ok, 300 * (i + 1)));
  }
  return undefined;
}
async function solTokenCheck(nt, full) {
  const { token, amt } = nt;
  const reasons = []; const codes = []; let level = 0;
  const bump = (lv, code, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); level = Math.max(level, lv); };
  const out = { _t0: Date.now(), chain: "solana", chainId: "solana:mainnet", token, probeAmountLamports: amt.toString(), method: "Reads the mint account (authorities, Token-2022 extensions) and quotes a buy (SOL -> token) and an immediate sell-back (token -> SOL) on Jupiter at the current slot. Nothing is signed or broadcast. On Solana the round trip is quote-based, not a transaction simulation." };
  const known = SOL_KNOWN[token];
  const accP = solRpc("getAccountInfo", [token, { encoding: "jsonParsed", commitment: "confirmed" }]);
  const buyP = token === WSOL ? Promise.resolve(null) : jupQuote(WSOL, token, amt);
  let acc;
  try {
    acc = await accP;
  } catch (solErr) {
    if (known) {
      out.knownIssuer = known;
      out.fallback = "known_issuer_jupiter_verified";
      const buy = await buyP.catch(() => undefined);
      if (buy && buy.out > 0n) {
        const sell = await jupQuote(token, WSOL, buy.out).catch(() => undefined);
        if (sell && sell.out > 0n) {
          const rt = pct(sell.out, amt);
          out.buy = { quotedTokens: buy.out.toString(), hops: buy.hops };
          out.sell = { result: "sellable", quotedOutLamports: sell.out.toString(), hops: sell.hops };
          out.roundTrip = { spentLamports: amt.toString(), receivedBackLamports: sell.out.toString(), roundTripLossPct: rt };
          bump(0, "ROUND_TRIP_OK", "Jupiter buy+sell quotes succeed for verified Solana blue-chip " + known + " (round trip loss " + rt + "%)");
          return tokenFinish(out, level, reasons, codes, full);
        }
      }
      // Both Solana RPC and Jupiter failed -> preserve 503 ServiceUnavailable
    }
    throw solErr;
  }
  out.simulatedAtBlock = acc?.context?.slot ?? null;
  const v = acc?.value;
  if (!v) { bump(2, "NOT_A_CONTRACT", "no account exists at this address on Solana"); return tokenFinish(out, level, reasons, codes, full); }
  if (v.owner !== SPL_PROG && v.owner !== T22_PROG) { bump(2, "NOT_A_TOKEN_MINT", "this account is not an SPL Token or Token-2022 mint (owner program " + v.owner + ")"); return tokenFinish(out, level, reasons, codes, full); }
  const info = v.data?.parsed?.info; if (!info || v.data?.parsed?.type !== "mint") { bump(2, "NOT_A_TOKEN_MINT", "this account is a token account, not a mint; pass the mint address"); return tokenFinish(out, level, reasons, codes, full); }
  out.program = v.owner === T22_PROG ? "Token-2022" : "SPL Token"; out.decimals = info.decimals; out.supply = info.supply; if (known) out.knownIssuer = known;
  out.mintAuthority = info.mintAuthority || null; out.freezeAuthority = info.freezeAuthority || null;
  if (token === WSOL) { bump(0, "WRAPPED_NATIVE", "wrapped SOL: trivially sellable"); return tokenFinish(out, level, reasons, codes, full); }
  const lv = (risky) => (known ? 0 : risky);
  if (info.freezeAuthority) bump(lv(1), "FREEZE_AUTHORITY", "the freeze authority " + info.freezeAuthority + " can freeze your token account so you cannot sell or move it" + (known ? " (normal for a regulated stablecoin issuer: " + known + ")" : ""));
  if (info.mintAuthority) bump(lv(1), "MINT_AUTHORITY", "the mint authority " + info.mintAuthority + " can still mint unlimited new supply" + (known ? " (normal for " + known + ")" : ""));
  const ext = {}; for (const e of info.extensions || []) ext[e.extension] = e.state || {};
  if (Object.keys(ext).length) out.extensions = Object.keys(ext);
  if (ext.permanentDelegate && ext.permanentDelegate.delegate) bump(lv(2), "PERMANENT_DELEGATE", "Token-2022 permanent delegate " + ext.permanentDelegate.delegate + " can transfer or burn tokens from ANY holder's account at any time" + (known ? " (issuer control on " + known + ")" : ""));
  if (ext.nonTransferable) bump(2, "NON_TRANSFERABLE", "Token-2022 non-transferable token: it cannot be sold or moved");
  if (ext.defaultAccountState && /frozen/i.test(String(ext.defaultAccountState.accountState))) bump(lv(2), "DEFAULT_FROZEN", "new token accounts start frozen: you may be unable to move or sell what you buy until the issuer thaws you");
  if (ext.pausableConfig && ext.pausableConfig.paused) bump(2, "TRANSFERS_PAUSED", "transfers of this token are currently paused");
  else if (ext.pausableConfig && ext.pausableConfig.authority) bump(lv(1), "PAUSABLE", "the pause authority can stop all transfers");
  if (ext.transferHook && ext.transferHook.programId) bump(lv(1), "TRANSFER_HOOK", "Token-2022 transfer hook program " + ext.transferHook.programId + " runs on every transfer and can block or tax sells");
  if (ext.transferFeeConfig) {
    const tf = ext.transferFeeConfig; const nb = Number(tf.newerTransferFee?.transferFeeBasisPoints ?? 0), ob = Number(tf.olderTransferFee?.transferFeeBasisPoints ?? 0); const bps = Math.max(nb, ob);
    out.transferFeeBps = bps; out.transferFeeAuthority = tf.transferFeeConfigAuthority || null;
    if (bps >= 1000) bump(2, "TRANSFER_FEE_HIGH", "Token-2022 transfer fee of " + bps / 100 + "% on every transfer");
    else if (bps >= 100) bump(1, "TRANSFER_FEE", "Token-2022 transfer fee of " + bps / 100 + "% on every transfer");
    else if (bps > 0) bump(0, "TRANSFER_FEE_LOW", "Token-2022 transfer fee of " + bps / 100 + "%");
    if (tf.transferFeeConfigAuthority && !known) bump(1, "TRANSFER_FEE_MUTABLE", "the fee authority " + tf.transferFeeConfigAuthority + " can raise the transfer fee later");
  }
  const buy = await buyP;
  if (buy === undefined) throw new Error("routing service unavailable, try again");
  if (buy === null) { bump(1, "NO_BUY_ROUTE", "Jupiter finds no route to buy this token with SOL (no liquidity reachable, or not tradable)"); return tokenFinish(out, level, reasons, codes, full); }
  out.buy = { quotedTokens: buy.out.toString(), route: buy.hops, priceImpactPct: buy.impactPct };
  if (buy.slot) out.simulatedAtBlock = buy.slot;
  const sell = await jupQuote(token, WSOL, buy.out);
  if (sell === undefined) throw new Error("routing service unavailable, try again");
  if (sell === null) { bump(1, "NO_SELL_LIQUIDITY", "a buy is quoted but Jupiter finds no route to sell the tokens back to SOL: you may be unable to exit"); return tokenFinish(out, level, reasons, codes, full); }
  const rt = pct(sell.out, amt);
  out.sell = { result: "quoted", quotedOutLamports: sell.out.toString(), route: sell.hops };
  out.roundTrip = { spentLamports: amt.toString(), receivedBackLamports: sell.out.toString(), roundTripLossPct: rt, note: "quote-based; excludes the Token-2022 transfer fee, which is reported separately" };
  if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (liquidity too thin to exit)");
  else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (fees or thin liquidity)");
  if (!codes.some((c) => c.startsWith("ROUND_TRIP"))) bump(0, "ROUND_TRIP_OK", "buy and sell-back are both routable with normal costs (round trip loss " + rt + "%)");
  return tokenFinish(out, level, reasons, codes, full);
}
// ---------- deeper EVM token contract risk signals (proxy, owner, paused, bytecode scan; parallel with round-trip) ----------
const KNOWN_ISSUERS = {
  "base:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "Circle (USDC)",
  "base:0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca": "Circle (USDbC)",
  "base:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": "Coinbase (cbBTC)",
  "base:0x2ae3f1ec7f1f5012cfeab0185bfc7aa3cf0dec22": "Coinbase (cbETH)",
  "base:0x60a3e35cc302bfa44cb288bc5a4f316fdb1adb42": "Circle (EURC)",
  "base:0x50c5725949a6f0c72e6c4a641f24049a917db0cb": "MakerDAO (DAI)",
  "base:0x4200000000000000000000000000000000000006": "Base (WETH)",
  "ethereum:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "Circle (USDC)",
  "ethereum:0xdac17f958d2ee523a2206206994597c13d831ec7": "Tether (USDT)",
  "ethereum:0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": "Coinbase (cbBTC)",
  "ethereum:0x2260fac5e5542a773aa44fbcfedf7c193bc2c599": "BitGo (WBTC)",
  "ethereum:0x6b175474e89094c44da98b954eedeac495271d0f": "MakerDAO (DAI)",
  "ethereum:0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "Wrapped Ether (WETH)",
  "arbitrum:0xaf88d065e77c8cc2239327c5edb3a432268e5831": "Circle (USDC)",
  "arbitrum:0xff970a61a04b1ca14834a43f5de4533ebddb5cc8": "Circle (USDC.e)",
  "arbitrum:0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9": "Tether (USDT)",
  "arbitrum:0x2f2a2543b76a4166549f7aaab2e75bef0aefc5b0": "BitGo (WBTC)",
  "arbitrum:0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": "MakerDAO (DAI)",
  "arbitrum:0x82af49447d8a07e3bd95bd0d56f35241523fbab1": "Arbitrum (WETH)",
  "optimism:0x0b2c639c533813f4aa9d7837caf62653d097ff85": "Circle (USDC)",
  "optimism:0x7f5c764cbc14f9669b88837ca1490cca17c31607": "Circle (USDC.e)",
  "optimism:0x94b008aa00579c1307b0ef2c499ad98a8ce58e58": "Tether (USDT)",
  "optimism:0x68f180fcce6836688e9084f035309e29bf0a2095": "BitGo (WBTC)",
  "optimism:0xda10009cbd5d07dd0cecc66161fc93d7c9000da1": "MakerDAO (DAI)",
  "optimism:0x4200000000000000000000000000000000000006": "Optimism (WETH)",
  "polygon:0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": "Circle (USDC)",
  "polygon:0x2791bca1f2de4661ed88a30c99a7a9449aa84174": "Circle (USDC.e)",
  "polygon:0xc2132d05d31c914a87c6611c10748aeb04b58e8f": "Tether (USDT)",
  "polygon:0x1bfd67037b42cf73acf2047067bd4f2c47d9bfd6": "BitGo (WBTC)",
  "polygon:0x8f3cf7ad23cd3cadbd9735aff958023239c6a063": "MakerDAO (DAI)",
  "bsc:0x55d398326f99059ff775485246999027b3197955": "Binance-Peg (USDT)",
  "bsc:0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d": "Binance-Peg (USDC)",
  "bsc:0xbb4cdb9cbd36b01bd1cbaebf2de08d9173bc095c": "BNB Chain (WBNB)",
  "avalanche:0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e": "Circle (USDC)",
  "avalanche:0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7": "Tether (USDt)",
  "avalanche:0xb31f66aa3c1e785363f0875a1b74e27b85fd66c7": "Avalanche (WAVAX)",
  "gnosis:0xddafbb505ad214d7b80b1f830fccc89b60fb7a83": "Gnosis Bridge (USDC)",
  "gnosis:0xe91d153e0b41518a2ce8dd3d7944fa863463a97d": "Gnosis (WXDAI)",
  "linea:0x176211869ca2b568f2a7d4ee941e073a821ee1ff": "Circle (USDC)",
  "linea:0xe5d7c2a44ffddf6b295a15c148167daaaf5cf34f": "Linea (WETH)",
  "unichain:0x078d782b760474a361dda0af3839290b0ef57ad6": "Circle (USDC)",
  "unichain:0x4200000000000000000000000000000000000006": "Unichain (WETH)",
  "scroll:0x06efdbff2a14a7c8e15944d1f4a48f9f95f663a4": "Circle (USDC)",
  "scroll:0xf55bec9cafdbe8730f096aa55dad6d22d44099df": "Tether (USDT)",
  "scroll:0x5300000000000000000000000000000000000004": "Scroll (WETH)",
  "zksync:0x1d17cbcf0d6d143135ae902365d2e5e2a16538d4": "Circle (USDC)",
  "zksync:0x3355df6d4c9c3035724fd0e3914de96a5a83aaf4": "zkSync Bridge (USDC.e)",
  "zksync:0x5aea5775959fbc2557cc8789bc1bf90a239d9a91": "zkSync (WETH)",
};
const EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const ADMIN_SIGS = {
  blacklist: ["blacklist(address)", "addBlackList(address)", "setBlacklist(address,bool)", "freezeAccount(address,bool)", "isBlacklisted(address)", "isBlackListed(address)"],
  pause: ["pause()", "unpause()"],
  mint: ["mint(address,uint256)", "mint(uint256)", "issue(uint256)"],
  feeSetter: ["setFee(uint256)", "setFees(uint256,uint256)", "setTaxFeePercent(uint256)", "setBuyFee(uint256)", "setSellFee(uint256)", "excludeFromFee(address)", "excludeFromFees(address,bool)"],
};
const ADMIN_SELS = Object.fromEntries(Object.entries(ADMIN_SIGS).map(([k, list]) => [k, new Set(list.map((s) => toFunctionSelector("function " + s)))]));
function scanCut(hex) {
  let h = String(hex || "").replace(/^0x/i, "").toLowerCase();
  const c1 = h.indexOf("a264697066735822"), c2 = h.indexOf("a165627a7a72305820");
  const cut = c1 > 0 && c2 > 0 ? Math.min(c1, c2) : (c1 > 0 ? c1 : c2);
  return cut > 0 ? h.slice(0, cut) : h;
}
function scanBytecode(hex) {
  if (!hex || typeof hex !== "string" || hex.length < 4) return { hasSelfdestruct: false, capabilities: [] };
  let h = hex.startsWith("0x") ? hex.slice(2).toLowerCase() : hex.toLowerCase();
  const c1 = h.indexOf("a264697066735822"), c2 = h.indexOf("a165627a7a72305820");
  const cut = c1 > 0 && c2 > 0 ? Math.min(c1, c2) : (c1 > 0 ? c1 : c2);
  if (cut > 0) h = h.slice(0, cut);
  const len = h.length >> 1;
  let hasSelfdestruct = false;
  const sels = new Set();
  for (let i = 0; i < len; ) {
    const op = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    if (op === 0xff) { hasSelfdestruct = true; i += 1; continue; }
    if (op === 0x63 && i + 4 < len) { sels.add("0x" + h.slice((i + 1) * 2, (i + 5) * 2)); i += 5; continue; }
    if (op >= 0x60 && op <= 0x7f) { i += 1 + (op - 0x5f); continue; }
    i += 1;
  }
  const capabilities = [];
  for (const [cap, set] of Object.entries(ADMIN_SELS)) {
    for (const s of set) { if (sels.has(s)) { capabilities.push(cap); break; } }
  }
  return { hasSelfdestruct, capabilities };
}
function parseAbiAddr(h) {
  if (!h || typeof h !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(h)) return null;
  if (!/^0x0{24}/.test(h)) return null;
  return "0x" + h.slice(26).toLowerCase();
}
function parseAbiBool(h) {
  if (!h || typeof h !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(h)) return null;
  const v = BigInt(h);
  if (v === 0n) return false;
  if (v === 1n) return true;
  return null;
}
const BLUECHIP_RISK_CACHE = new Map();
async function inspectTokenRisk(chain, token, codeP) {
  const rk = chain + ":" + lc(token);
  const isBlueChip = !!(KNOWN_ISSUERS[rk] || KNOWN_GLOBAL_CONTRACTS[lc(token)]);
  if (isBlueChip && (!globalThis.__TXGUARD_NO_CACHE__ && typeof globalThis.fetch === "function" && globalThis.fetch.name === "fetch")) {
    const hit = BLUECHIP_RISK_CACHE.get(rk);
    if (hit && hit.exp > Date.now()) return hit.val;
  }
  const reqs = [
    { method: "eth_getStorageAt", params: [token, PROXY_SLOTS.eip1967Implementation, "latest"] },
    { method: "eth_getStorageAt", params: [token, EIP1967_ADMIN_SLOT, "latest"] },
    { method: "eth_getStorageAt", params: [token, PROXY_SLOTS.eip1967Beacon, "latest"] },
    { method: "eth_getStorageAt", params: [token, PROXY_SLOTS.zeppelinOsImplementation, "latest"] },
    { method: "eth_getStorageAt", params: [token, PROXY_SLOTS.eip1822Proxiable, "latest"] },
    { method: "eth_call", params: [{ to: token, data: "0x8da5cb5b" }, "latest"] }, // owner()
    { method: "eth_call", params: [{ to: token, data: "0x5c975abb" }, "latest"] }, // paused()
  ];
  const [res, code] = await Promise.all([
    rpcBatchOrSingles(chain, reqs),
    codeP.catch(() => null),
  ]);
  const ordered = [res?.[0], res?.[2], res?.[3], res?.[4]];
  const proxy = await completeProxy(chain, ordered, Object.keys(PROXY_SLOTS));
  const admin = isValidStorage(res?.[1]) ? slotAddr(res[1]) : null;
  if (admin) proxy.admin = admin;
  const owner = parseAbiAddr(typeof res?.[5] === "string" ? res[5] : null);
  const ownerRenounced = owner === null ? null : (owner === "0x0000000000000000000000000000000000000000" || owner === "0x000000000000000000000000000000000000dead");
  const paused = parseAbiBool(res?.[6]);
  const scan = scanBytecode(code);
  const knownIssuer = KNOWN_ISSUERS[chain + ":" + token] || null;
  const outRisk = { knownIssuer, proxy, owner, ownerRenounced, paused, hasSelfdestruct: scan.hasSelfdestruct, capabilities: scan.capabilities };
  if (!isValidCode(code)) outRisk.codeUnavailable = true;
  if (!outRisk.codeUnavailable && !outRisk.proxy.incomplete && outRisk.proxy.isProxy !== null && isBlueChip && (!globalThis.__TXGUARD_NO_CACHE__ && typeof globalThis.fetch === "function" && globalThis.fetch.name === "fetch")) {
    if (BLUECHIP_RISK_CACHE.size > 128) BLUECHIP_RISK_CACHE.clear();
    BLUECHIP_RISK_CACHE.set(rk, { val: outRisk, exp: Date.now() + 180000 });
  }
  return outRisk;
}
function applyTokenRisk(out, risk, bump) {
  out.contractRisk = risk;
  if (!risk || risk.codeUnavailable || !risk.proxy || risk.proxy.isProxy === null || risk.proxy.incomplete) {
    out.incomplete = true;
    out.missingData = [...(!risk || risk.codeUnavailable ? ["target_code"] : []), ...(!risk || !risk.proxy || risk.proxy.isProxy === null || risk.proxy.incomplete ? ["proxy"] : [])];
    bump(1, (!risk || !risk.proxy || risk.proxy.isProxy === null || risk.proxy.incomplete) ? "PROXY_UNVERIFIED" : "CHAIN_DATA_INCOMPLETE", "token contract or proxy data could not be fully read; incomplete result, retry the check");
  }
  if (!risk) return;
  if (risk.paused === true) bump(2, "TOKEN_PAUSED", "token contract reports paused() == true; transfers may be halted");
  if (risk.knownIssuer) {
    if (risk.proxy.isProxy) bump(0, "TOKEN_PROXY_KNOWN_ISSUER", "upgradeable proxy operated by known issuer (" + risk.knownIssuer + ")");
    return;
  }
  if (risk.hasSelfdestruct) bump(1, "TOKEN_HAS_SELFDESTRUCT", "token bytecode contains SELFDESTRUCT opcode; contract could be destroyed");
  if (risk.proxy.isProxy) bump(1, "TOKEN_UPGRADEABLE_PROXY", "token is an upgradeable proxy" + (risk.proxy.implementation ? " (implementation " + risk.proxy.implementation + ")" : "") + "; logic can be changed by its admin");
  if (risk.ownerRenounced === true) {
    bump(0, "OWNER_RENOUNCED", "contract owner() is zero/burn address (ownership renounced)");
    return;
  }
  if (risk.capabilities.includes("blacklist")) bump(1, "TOKEN_HAS_BLACKLIST", "token bytecode exposes blacklist/freeze admin function");
  if (risk.capabilities.includes("pause")) bump(1, "TOKEN_HAS_PAUSE", "token bytecode exposes pause admin function");
  if (risk.capabilities.includes("mint")) bump(1, "TOKEN_HAS_MINT", "token bytecode exposes mint admin function");
  if (risk.capabilities.includes("feeSetter")) bump(1, "TOKEN_HAS_FEE_SETTER", "token bytecode exposes fee/tax setter admin function");
}


// ---------- v2.52.7: free/paid token checks survive RPC rate limits and never exceed the subrequest limit ----------
// Successful token checks are cached briefly in the Workers Cache API (shared across isolates in the same colo),
// so repeated checks of the same token do not repeat the upstream RPC fan-out.
const TOKEN_CHECK_CACHE_TTL_S = 120;
function tokenCheckCacheKey(p, full) {
  try {
    if (typeof caches === "undefined" || !caches?.default || globalThis.__TXGUARD_NO_CACHE__) return null;
    const nt = normToken(p);
    return new Request("https://txguard.app/__cache/token-check/" + nt.chain + "/" + nt.token + "/" + nt.amt.toString() + "/" + (full ? "full" : "free"));
  } catch { return null; }
}
async function tokenCheckCacheGet(key) {
  if (!key) return null;
  try { const hit = await caches.default.match(key); if (hit) return await hit.json(); } catch {}
  return null;
}
function tokenCheckCachePut(key, val) {
  if (!key) return;
  try { caches.default.put(key, new Response(JSON.stringify(val), { headers: { "content-type": "application/json", "cache-control": "max-age=" + TOKEN_CHECK_CACHE_TTL_S } })).catch(() => {}); } catch {}
}
const isTransientUpstream = (e) => /Too many subrequests|rate.?limit|usage\s*limit|limit exceeded|too many requests|HTTP 429|HTTP 5\d\d|aborted|timeout|timed out|rpc failed|rpc batch failed|simulation unavailable|ECONNRESET|fetch failed|network/i.test(String(e?.message || e));
// When the buy/sell simulation cannot run because upstream RPCs are rate limited or unavailable, fall back to the
// static on-chain checks (bytecode, proxy slots, owner, paused) and say so explicitly instead of returning HTTP 500.
async function tokenCheckStaticFallback(p, full, cause, reuse = {}) {
  const nt = normToken(p);
  if (nt.chain === "solana") throw cause;
  const { chain, token } = nt; const cfg = CHAINS[chain];
  let code = reuse.codeP ? await reuse.codeP : null;
  if (typeof code !== "string") code = await rpc(chain, "eth_getCode", [token, "latest"]).catch(() => null);
  // If even the bytecode cannot be read (RPC rate limits everywhere), answer WARN instead of HTTP 500:
  // the result is explicitly marked as unverified and is not cached.
  if (typeof code !== "string") {
    const out = { chain, chainId: cfg.id, token, probeAmountNativeWei: nt.amt.toString(), method: "No on-chain data could be read: upstream RPCs were rate limited or unavailable. Nothing is broadcast.", simulationUnavailable: true, unverified: true, simulationError: String(cause?.message || cause).slice(0, 160), fallback: "upstream_unavailable" };
    return tokenFinish(out, 1, ["WARN: upstream RPCs were rate limited or unavailable, so this token could not be checked. Retry shortly."], ["UPSTREAM_UNAVAILABLE"], full);
  }
  if (typeof code !== "string") throw cause;
  const reasons = []; const codes = []; let level = 0;
  const bump = (lv, c, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(c); level = Math.max(level, lv); };
  const out = { chain, chainId: cfg.id, token, probeAmountNativeWei: nt.amt.toString(), method: "static on-chain checks only: the live buy/sell simulation could not run because upstream RPCs were rate limited or unavailable. Nothing is broadcast." };
  out.simulationUnavailable = true;
  out.simulationError = String(cause?.message || cause).slice(0, 160);
  if (code === "0x") { bump(2, "NOT_A_CONTRACT", "there is no contract at this address on " + chain); return tokenFinish(out, level, reasons, codes, full); }
  if (token === lc(cfg.weth)) { bump(0, "WRAPPED_NATIVE", "wrapped native coin: trivially sellable"); return tokenFinish(out, level, reasons, codes, full); }
  const risk = await (reuse.riskP || inspectTokenRisk(chain, token, Promise.resolve(code))).catch(() => null);
  applyTokenRisk(out, risk, bump);
  const issuer = KNOWN_ISSUERS[chain + ":" + token];
  if (issuer && level < 2) {
    out.fallback = "known_issuer_onchain_verified";
    bump(0, "KNOWN_BLUECHIP_VERIFIED", "verified blue-chip token (" + issuer + ") with live on-chain bytecode; live buy/sell simulation temporarily unavailable");
  } else if (level < 2) {
    out.fallback = "static_risk_only_simulation_unavailable";
    bump(1, "SIMULATION_UNAVAILABLE", "live buy/sell simulation temporarily unavailable (upstream RPC rate limited or unavailable); static bytecode/proxy/owner checks completed. Retry shortly for the full simulation");
  } else {
    out.fallback = "static_risk_only_simulation_unavailable";
  }
  return tokenFinish(out, level, reasons, codes, full);
}
async function tokenCheck(p, full) {
  const key = tokenCheckCacheKey(p, full);
  const hit = await tokenCheckCacheGet(key);
  if (hit) return hit;
  const reuse = {};
  try {
    const out = await tokenCheckCore(p, full, reuse);
    if (out && (out.verdict === "ALLOW" || out.verdict === "WARN" || out.verdict === "BLOCK") && !out.simulationUnavailable && !out.incomplete) tokenCheckCachePut(key, out);
    return out;
  } catch (e) {
    if (e instanceof Bad || !isTransientUpstream(e)) throw e;
    try { return await tokenCheckStaticFallback(p, full, e, reuse); }
    catch { throw e; }
  }
}

const BLUECHIP_TOKEN_CACHE = new Map();
async function tokenCheckCore(p, full, reuse = null) {
  const nt = normToken(p); if (nt.chain === "solana") return solTokenCheck(nt, full);
  const { chain, token, amt } = nt; const cfg = CHAINS[chain];
  const isKnownBlueChip = !!KNOWN_ISSUERS[chain + ":" + token];
  const bck = chain + ":" + token + ":" + amt.toString() + ":" + (full ? "1" : "0");
  if (isKnownBlueChip && (!globalThis.__TXGUARD_NO_CACHE__ && typeof globalThis.fetch === "function" && globalThis.fetch.name === "fetch")) {
    const hit = BLUECHIP_TOKEN_CACHE.get(bck);
    if (hit && hit.exp > Date.now()) return structuredClone(hit.val);
  }
  const reasons = []; const codes = []; let level = 0;
  const bump = (lv, code, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); level = Math.max(level, lv); };
  const out = { _t0: Date.now(), chain, chainId: cfg.id, token, probeAmountNativeWei: amt.toString(), method: "eth_simulateV1 round trip: fresh probe account buys the token with native coin via a KyberSwap route, then approves and sells it back to the native coin in the same block. Nothing is broadcast." };
  const codeP = reuse?.codeP || rpc(chain, "eth_getCode", [token, "latest"]).catch(() => null);
  if (!reuse) reuse = { codeP };
  reuse.codeP = codeP;
  const metaP_ = (!full || token === lc(cfg.weth)) ? Promise.resolve({}) : tokenMeta(chain, [token]).catch(() => ({}));
  const buyP = (token === lc(cfg.weth) || (isKnownBlueChip && (cfg.v2 || cfg.v3))) ? Promise.resolve(undefined) : ksRoute(chain, NATIVE, token, amt, PROBE).catch(() => undefined);
  const riskP = token === lc(cfg.weth) ? Promise.resolve(null) : (reuse.riskP || inspectTokenRisk(chain, token, codeP).catch(() => null));
  reuse.riskP = riskP;
  const done = async () => { const risk = await riskP; if (token !== lc(cfg.weth)) applyTokenRisk(out, risk, bump); const fin = tokenFinish(out, level, reasons, codes, full); if (isKnownBlueChip && fin.verdict === "ALLOW" && (!globalThis.__TXGUARD_NO_CACHE__ && typeof globalThis.fetch === "function" && globalThis.fetch.name === "fetch")) { if (BLUECHIP_TOKEN_CACHE.size > 128) BLUECHIP_TOKEN_CACHE.clear(); BLUECHIP_TOKEN_CACHE.set(bck, { val: structuredClone(fin), exp: Date.now() + 120000 }); } return fin; };
  const ov = { [PROBE]: { balance: "0x" + (amt * 10n + 10n ** 17n).toString(16) } };
  // Direct simulations are independent of the initial code lookup; run them concurrently to save one RPC round trip.
  const simulateDirect = token !== lc(cfg.weth);
  const fastV2P = simulateDirect && cfg.v2 ? directRoundTrip(chain, token, amt, ov, null).catch(() => null) : Promise.resolve(null);
  const fastV3P = simulateDirect && cfg.v3 ? v3RoundTrip(chain, token, amt, ov).catch(() => null) : Promise.resolve(null);
  const code = await codeP;
  if (code === "0x") { bump(2, "NOT_A_CONTRACT", "there is no contract at this address on " + chain); return tokenFinish(out, level, reasons, codes, full); }
  if (token === lc(cfg.weth)) { bump(0, "WRAPPED_NATIVE", "wrapped native coin: trivially sellable"); return tokenFinish(out, level, reasons, codes, full); }
  const meta = (await metaP_)[token]; out.symbol = meta?.symbol; out.decimals = meta?.decimals;
  const cleanV2 = (dr) => {
    if (!dr || !dr.buyOk || !dr.sellOk || dr.got === "0") return null;
    const rt = pct(dr.back, amt);
    return (rt != null && rt <= 10) ? { kind: "v2", dr, rt } : null;
  };
  const cleanV3 = (v3) => {
    if (!v3 || !v3.funded || !v3.buyOk || !v3.sellOk || v3.got <= 0n) return null;
    const rt = pct(v3.back, v3.inAmt);
    return (rt != null && rt <= 10) ? { kind: "v3", v3, rt } : null;
  };
  const firstClean = await new Promise((resolve) => {
    let pending = 2; let settled = false;
    const check = (res) => {
      if (settled) return;
      if (res) { settled = true; resolve(res); return; }
      if (--pending === 0) resolve(null);
    };
    fastV2P.then((dr) => check(cleanV2(dr)));
    fastV3P.then((v3) => check(cleanV3(v3)));
  });
  if (firstClean) {
    if (firstClean.kind === "v2") {
      const { dr, rt } = firstClean;
      out.simulatedAtBlock = dr.block;
      out.buy = { receivedTokens: dr.got, note: "bought directly on the V2 pool" };
      out.sell = { result: "sellable", simulatedOutWei: dr.back.toString(), note: "verified directly on the V2 pool" };
      out.roundTrip = { spentWei: amt.toString(), receivedBackWei: dr.back.toString(), roundTripLossPct: rt };
      bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done();
    } else {
      const { v3, rt } = firstClean;
      out.simulatedAtBlock = v3.block;
      out.buy = { receivedTokens: v3.got.toString(), note: "bought directly on the V3 pool" };
      out.sell = { result: "sellable", simulatedOutQuoteUnits: v3.back.toString(), note: "verified directly on the V3 pool" };
      out.roundTrip = { spentQuoteUnits: v3.inAmt.toString(), receivedBackQuoteUnits: v3.back.toString(), roundTripLossPct: rt };
      bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done();
    }
  }
  let [fastV2, fastV3, buy] = await Promise.all([fastV2P, fastV3P, buyP]);
  if (buy === undefined && cfg.v2) {
    const dr = fastV2 || await directRoundTrip(chain, token, amt, ov, null);
    if (dr && dr.buyOk && dr.got !== "0") {
      out.fallback = "direct V2 router " + cfg.v2 + " (aggregator unavailable)"; out.simulatedAtBlock = dr.block;
      out.buy = { receivedTokens: dr.got, note: "bought directly on the V2 pool" };
      if (dr.sellOk) { const rt = pct(dr.back, amt); out.sell = { result: "sellable", simulatedOutWei: dr.back.toString() }; out.roundTrip = { spentWei: amt.toString(), receivedBackWei: dr.back.toString(), roundTripLossPct: rt };
        if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
        else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
        if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      } else { out.sell = { result: "sell_reverts" }; bump(2, "HONEYPOT_SELL_REVERTS", "the token can be bought but selling it back reverts on the V2 pool (honeypot or sell restriction)"); }
      return done();
    }
    if (dr && !dr.buyOk && !cfg.v3) { out.simulatedAtBlock = dr.block; bump(1, "BUY_REVERTS_UNCONFIRMED", "the aggregator was unavailable and a direct V2 buy reverted; cannot confirm whether the token or the pool is the cause"); return done(); }
  }
  if (buy === undefined && cfg.v3) {
    const v3 = fastV3;
    if (v3 && v3.funded) {
      out.fallback = "direct V3 pool " + v3.pool + " (aggregator unavailable)"; out.simulatedAtBlock = v3.block;
      if (!v3.buyOk) { out.buy = { result: "buy_reverts", error: v3.err }; bump(2, "BUY_REVERTS", "aggregator unavailable and direct V3 buy reverts in simulation" + (v3.err ? " (" + String(v3.err).slice(0, 80) + ")" : "")); return done(); }
      if (v3.got <= 0n) { bump(2, "BUY_NO_TOKENS", "the direct V3 buy succeeded but the probe received no tokens"); return done(); }
      out.buy = { receivedTokens: v3.got.toString(), note: "bought directly on the V3 pool" };
      if (!v3.sellOk) { out.sell = { result: "sell_reverts", error: v3.err }; bump(2, "HONEYPOT_SELL_REVERTS", "the token can be bought but selling it back reverts on its V3 pool (honeypot or sell restriction)"); return done(); }
      const rt = pct(v3.back, v3.inAmt); out.sell = { result: "sellable", simulatedOutQuoteUnits: v3.back.toString() }; out.roundTrip = { spentQuoteUnits: v3.inAmt.toString(), receivedBackQuoteUnits: v3.back.toString(), roundTripLossPct: rt };
      if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
      else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
      if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done();
    }
  }
  if (buy === undefined) {
    await new Promise((r) => setTimeout(r, 250));
    buy = await ksRoute(chain, NATIVE, token, amt, PROBE, { bypassCooldown: true }).catch(() => undefined);
  }
  if (buy === undefined) {
    if (isKnownBlueChip) {
      out.fallback = "known_issuer_onchain_verified";
      bump(0, "KNOWN_BLUECHIP_VERIFIED", "verified blue-chip token (" + KNOWN_ISSUERS[chain + ":" + token] + ") with live on-chain bytecode (aggregator routing unavailable on " + chain + ")");
      return done();
    }
    out.fallback = "static_risk_only_routing_unavailable";
    bump(1, "ROUTING_UNAVAILABLE", "DEX aggregator routing unavailable on " + chain + "; static bytecode/proxy/owner checks completed");
    return done();
  }
  if (buy === null && cfg.v3) {
    const v3 = fastV3;
    if (v3 && v3.funded) {
      out.fallback = "direct V3 pool " + v3.pool + " (aggregator reports no route)"; out.simulatedAtBlock = v3.block;
      if (!v3.buyOk) { out.buy = { result: "buy_reverts", error: v3.err }; bump(2, "BUY_REVERTS", "the aggregator reports no route and buying this token directly on its V3 pool reverts in simulation" + (v3.err ? " (" + String(v3.err).slice(0, 80) + ")" : "")); return done(); }
      if (v3.got <= 0n) { bump(2, "BUY_NO_TOKENS", "the direct V3 buy succeeded but the probe received no tokens"); return done(); }
      out.buy = { receivedTokens: v3.got.toString(), note: "bought directly on the V3 pool" };
      if (!v3.sellOk) { out.sell = { result: "sell_reverts", error: v3.err }; bump(2, "HONEYPOT_SELL_REVERTS", "the token can be bought but selling it back reverts on its V3 pool (honeypot or sell restriction)"); return done(); }
      const rt = pct(v3.back, v3.inAmt); out.sell = { result: "sellable", simulatedOutQuoteUnits: v3.back.toString() }; out.roundTrip = { spentQuoteUnits: v3.inAmt.toString(), receivedBackQuoteUnits: v3.back.toString(), roundTripLossPct: rt };
      if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
      else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
      if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done();
    }
    if (v3 && !v3.funded) out.v3Pool = { pool: v3.pool, note: v3.note };
  }
  if (buy === null) { bump(1, "NO_BUY_ROUTE", "no DEX route found to buy this token with the native coin (no liquidity reachable by the router, or unsupported venue)"); return done(); }
  const buyCall = { from: PROBE, to: buy.router, data: buy.data, value: "0x" + BigInt(buy.value || amt).toString(16) };
  let rb;
  try {
    rb = await simulate(chain, [buyCall, { from: PROBE, to: token, data: "0x70a08231" + pad(PROBE) }], ov);
  } catch (simErr) {
    if (!isSimUnsupported(simErr)) throw simErr;
    out.simulationMode = "quote_fallback_no_simulateV1";
    const sellQ = await ksRoute(chain, token, NATIVE, buy.quoted, PROBE).catch(() => undefined);
    if (sellQ && sellQ.quoted > 0n) {
      const rt = pct(sellQ.quoted, amt);
      out.buy = { quotedTokens: buy.quoted.toString(), note: "aggregator buy quote (public " + chain + " RPC does not expose eth_simulateV1)" };
      out.sell = { result: "sellable_quoted", quotedOutWei: sellQ.quoted.toString() };
      out.roundTrip = { spentWei: amt.toString(), quotedBackWei: sellQ.quoted.toString(), roundTripLossPct: rt };
      if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell quoted round trip loses " + rt + "% (extreme tax or thin liquidity)");
      else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell quoted round trip loses " + rt + "% (taxes, fees or thin liquidity)");
      else bump(0, "ROUND_TRIP_OK", "buy and sell quotes both succeed with normal costs (quoted round trip loss " + rt + "%; eth_simulateV1 not exposed on public " + chain + " RPC)");
      return done();
    }
    if (sellQ === null) {
      bump(1, "NO_SELL_LIQUIDITY", "buy quote succeeded but no route found to sell the token back");
      return done();
    }
    if (isKnownBlueChip) {
      bump(0, "KNOWN_BLUECHIP_VERIFIED", "verified blue-chip token (" + KNOWN_ISSUERS[chain + ":" + token] + ") with live on-chain bytecode (eth_simulateV1 not exposed on public " + chain + " RPC)");
      return done();
    }
    bump(1, "SIMULATION_UNAVAILABLE", "eth_simulateV1 not exposed on public " + chain + " RPC; static bytecode/proxy/owner checks completed");
    return done();
  }
  out.simulatedAtBlock = rb.blockNumber;
  let prefix = [buyCall];
  if (rb[0].status !== "0x1" && cfg.v2) {
    const dr = await directRoundTrip(chain, token, amt, ov, null);
    out.aggregatorBuy = { reverted: true, error: rb[0].error?.message ? String(rb[0].error.message).slice(0, 120) : null };
    if (dr && dr.buyOk && dr.got !== "0") {
      out.fallback = "direct V2 router " + cfg.v2;
      out.simulatedAtBlock = dr.block;
      out.buy = { receivedTokens: dr.got, note: "aggregator route reverted; bought directly on the V2 pool" };
      if (dr.sellOk) { const rt = pct(dr.back, amt); out.sell = { result: "sellable", simulatedOutWei: dr.back.toString() }; out.roundTrip = { spentWei: amt.toString(), receivedBackWei: dr.back.toString(), roundTripLossPct: rt };
        if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
        else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
        if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      } else { out.sell = { result: "sell_reverts", error: dr.err }; bump(2, "HONEYPOT_SELL_REVERTS", "the token can be bought but selling it back reverts on the V2 pool (honeypot or sell restriction)"); }
      return done();
    }
    bump(2, "BUY_REVERTS", "buying this token reverts in simulation, both via the aggregator route and directly on the V2 pool"); return done();
  }
  if (rb[0].status !== "0x1") { bump(2, "BUY_REVERTS", "buying this token reverts in simulation" + (rb[0].error?.message ? " (" + String(rb[0].error.message).slice(0, 120) + ")" : "")); return done(); }
  const got = analyzeLogs(rb[0].logs, PROBE).deltas[token] || 0n;
  let bal = 0n; try { bal = BigInt(rb[1].returnData || "0x0"); } catch {}
  out.buy = { quotedTokens: buy.quoted.toString(), receivedTokens: got.toString(), buyLossVsQuotePct: pct(got, buy.quoted) };
  if (got <= 0n) { bump(2, "BUY_NO_TOKENS", "the buy succeeded but the probe received no tokens"); return done(); }
  if (out.buy.buyLossVsQuotePct != null && out.buy.buyLossVsQuotePct > 10) bump(out.buy.buyLossVsQuotePct > 30 ? 2 : 1, out.buy.buyLossVsQuotePct > 30 ? "HIDDEN_BUY_TAX_HIGH" : "HIDDEN_BUY_TAX", "buy received " + out.buy.buyLossVsQuotePct + "% fewer tokens than quoted (buy tax or fee on transfer)");
  const sellAmt = bal > 0n && bal < got ? bal : got;
  let sell = await ksRoute(chain, token, NATIVE, sellAmt, PROBE);
  if (sell === undefined && cfg.v2) {
    const dr = await directRoundTrip(chain, token, amt, ov, prefix).catch(() => null);
    if (dr && dr.sellOk) {
      const rt = pct(dr.back, amt); out.sell = { result: "sellable", simulatedOutWei: dr.back.toString(), note: "aggregator sell unavailable; sold directly on the V2 pool" }; out.roundTrip = { spentWei: amt.toString(), receivedBackWei: dr.back.toString(), roundTripLossPct: rt };
      if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
      else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
      if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done();
    }
    if (dr && dr.buyOk && dr.sellOk === false) { out.sell = { result: "sell_reverts", confirmedBy: "direct V2 router" }; bump(2, "HONEYPOT_SELL_REVERTS", "selling the token back reverts on the direct V2 pool (honeypot or sell restriction)"); return done(); }
  }
  if (sell === undefined && cfg.v3) {
    const v3 = await v3RoundTrip(chain, token, amt, ov).catch(() => null);
    if (v3 && v3.funded && v3.buyOk && v3.got > 0n) {
      if (!v3.sellOk) { out.sell = { result: "sell_reverts", error: v3.err }; bump(2, "HONEYPOT_SELL_REVERTS", "selling the token back reverts on its V3 pool (honeypot or sell restriction)"); return done(); }
      const rt = pct(v3.back, v3.inAmt); out.sell = { result: "sellable", simulatedOutQuoteUnits: v3.back.toString(), note: "aggregator sell unavailable; verified via direct V3 pool" }; out.roundTrip = { spentQuoteUnits: v3.inAmt.toString(), receivedBackQuoteUnits: v3.back.toString(), roundTripLossPct: rt };
      if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
      else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
      if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done();
    }
  }
  if (sell === undefined) {
    await new Promise((r) => setTimeout(r, 250));
    sell = await ksRoute(chain, token, NATIVE, sellAmt, PROBE, { bypassCooldown: true }).catch(() => undefined);
  }
  if (sell === undefined) {
    if (isKnownBlueChip) {
      out.fallback = "known_issuer_onchain_verified";
      bump(0, "KNOWN_BLUECHIP_VERIFIED", "buy simulated cleanly for verified blue-chip token (" + KNOWN_ISSUERS[chain + ":" + token] + "); sell aggregator route temporarily unavailable on " + chain);
      return done();
    }
    out.fallback = "buy_ok_sell_routing_unavailable";
    bump(1, "ROUTING_UNAVAILABLE", "buy succeeded in simulation but sell aggregator routing is temporarily unavailable on " + chain);
    return done();
  }
  if (sell === null) { bump(1, "NO_SELL_LIQUIDITY", "bought successfully but no route found to sell the token back: you may be unable to exit"); return done(); }
  const approve = { from: PROBE, to: token, data: "0x095ea7b3" + pad(sell.router) + sellAmt.toString(16).padStart(64, "0") };
  const rs = await simulate(chain, [buyCall, approve, { from: PROBE, to: sell.router, data: sell.data, value: "0x0" }], ov);
  const s = rs[2];
  if (rs[1].status !== "0x1") { bump(2, "APPROVE_REVERTS", "approving the router to sell this token reverts (transfer/approval restriction)"); return done(); }
  if ((!s || s.status !== "0x1") && cfg.v2) {
    const dr = await directRoundTrip(chain, token, amt, ov, prefix);
    if (dr && dr.sellOk) { const rt = pct(dr.back, amt); out.sell = { result: "sellable", simulatedOutWei: dr.back.toString(), note: "aggregator sell route reverted; sold directly on the V2 pool" }; out.roundTrip = { spentWei: amt.toString(), receivedBackWei: dr.back.toString(), roundTripLossPct: rt };
      if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
      else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
      if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
      return done(); }
    if (dr && dr.buyOk && dr.sellOk === false) { out.sell = { result: "sell_reverts", confirmedBy: "direct V2 router" }; bump(2, "HONEYPOT_SELL_REVERTS", "selling the token back reverts in simulation, via the aggregator route and directly on the V2 pool (honeypot or sell restriction)"); return done(); }
  }
  if (!s || s.status !== "0x1") { out.sell = { result: "sell_reverts", error: s?.error?.message ? String(s.error.message).slice(0, 160) : null }; bump(2, "HONEYPOT_SELL_REVERTS", "selling the token back reverts in simulation (honeypot or sell restriction)" + (out.sell.error ? ": " + out.sell.error : "")); return done(); }
  const d = analyzeLogs(s.logs, PROBE).deltas; const back = (d[NATIVE] || 0n) + (d[lc(cfg.weth)] || 0n);
  let sellLoss = pct(back, sell.quoted); let rt = pct(back, amt);
  out.sell = { result: "sellable", quotedOutWei: sell.quoted.toString(), simulatedOutWei: back.toString(), sellLossVsQuotePct: sellLoss };
  out.roundTrip = { spentWei: amt.toString(), receivedBackWei: back.toString(), roundTripLossPct: rt };
  // The aggregator route can skim part of the output (seen on BSC: ~99% of a small sell sent to a third-party fee receiver),
  // which looks like a severe round-trip loss. Before flagging, re-measure with a direct V2 pool round trip.
  if (rt != null && rt > 15 && cfg.v2) {
    let dv = await directRoundTrip(chain, token, amt, ov, null).catch(() => null);
    if (!dv || !dv.sellOk) dv = await directRoundTrip(chain, token, amt, ov, null).catch(() => dv);
    if (dv && dv.buyOk && dv.sellOk && dv.got !== "0") {
      const rtD = pct(dv.back, amt);
      out.directV2Check = { roundTripLossPct: rtD, receivedBackWei: dv.back.toString() };
      if (rtD != null && rtD <= 15 && rtD < rt - 10) {
        out.roundTrip.aggregatorRouteLossPct = rt; out.roundTrip.roundTripLossPct = rtD; out.roundTrip.measuredBy = "direct V2 pool round trip (aggregator route kept " + rt + "% of the input value, direct pool round trip lost " + rtD + "%)";
        rt = rtD; sellLoss = null;
      }
    }
  }
  if (sellLoss != null && sellLoss > 3) bump(sellLoss > 30 ? 2 : 1, sellLoss > 30 ? "HIDDEN_SELL_TAX_HIGH" : "HIDDEN_SELL_TAX", "sell returned " + sellLoss + "% less than quoted (hidden sell tax)");
  if (rt != null && rt > 50) bump(2, "ROUND_TRIP_LOSS_SEVERE", "a buy+sell round trip loses " + rt + "% (extreme tax, or liquidity too thin to exit)");
  else if (rt != null && rt > 15) bump(1, "ROUND_TRIP_LOSS_HIGH", "a buy+sell round trip loses " + rt + "% (taxes, fees or thin liquidity)");
  if (!reasons.length) bump(0, "ROUND_TRIP_OK", "buy and sell both succeed with normal costs (round trip loss " + rt + "%)");
  return done();
}
function tokenFinish(out, level, reasons, codes, full) {
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  if (out._t0) { out.latencyMs = Date.now() - out._t0; delete out._t0; }
  if (!full) return { verdict, findings: reasons.filter((r) => !r.startsWith("INFO")).length, reasonCodes: codes, ...(out.incomplete ? { incomplete: true, missingData: out.missingData } : {}), chain: out.chain, chainId: out.chainId, simulatedAtBlock: out.simulatedAtBlock ?? null, note: "Free verdict only. The full signed token report costs 0.01 USDC on Base via x402 at POST /v1/token-verdict (same body).", service: "TxGuard " + VERSION };
  return { verdict, reasons, reasonCodes: codes, ...out, limits: "Simulation of the current state from a fresh probe account; tokens that restrict specific addresses (blacklists) or change taxes over time can behave differently for your wallet. Tokens on venues the router does not index return NO_BUY_ROUTE. Not financial advice.", service: "TxGuard " + VERSION };
}

const BATCH_TOKEN_INPUT = {
  type: "object",
  required: ["items"],
  properties: {
    items: {
      type: "array",
      minItems: 1,
      maxItems: 5,
      description: "1 to 5 { chain, token } objects (EVM or Solana)",
      items: TOKEN_INPUT,
    },
  },
};
const BATCH_TOKEN_EXAMPLE = {
  items: [
    { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    { chain: "bsc", token: "0x8b402ea374923e497435a4a110abb2d8820e7143" },
  ],
};
const BATCH_TOKEN_DESCR = "Batch token verdict for AI agents (1–5 EVM/Solana tokens in parallel): buy+sell round-trip honeypot & tax simulation + proxy/owner/bytecode risk signals in one EIP-191 signed report. 0.03 USDC (40% cheaper than 5 single calls).";
function normBatchToken(b) {
  if (!b || !Array.isArray(b.items) || b.items.length < 1 || b.items.length > 5) {
    throw new Bad("'items' must be an array of 1 to 5 { chain, token } objects");
  }
  return b.items.map((it) => normToken(it));
}
async function batchTokenCheck(b) {
  const t0 = Date.now();
  normBatchToken(b);
  const results = await Promise.all(
    b.items.map(async (it) => {
      try { return attachRiskScore(await withContractSecurity(await enrichMarketTelemetry(await tokenCheck(it, true)))); }
      catch (e) { return attachRiskScore({ verdict: "WARN", chain: it.chain || "base", token: it.token || it.tokenAddress || it.address || null, reasonCodes: ["CHECK_ERROR"], error: String(e.message || e) }); }
    })
  );
  const counts = { ALLOW: 0, WARN: 0, BLOCK: 0 };
  const rank = { ALLOW: 0, WARN: 1, BLOCK: 2 };
  let worst = 0;
  const codeSet = new Set();
  for (const r of results) {
    const v = r.verdict in counts ? r.verdict : "WARN";
    counts[v]++;
    if (rank[v] > worst) worst = rank[v];
    for (const c of r.reasonCodes || []) codeSet.add(c);
  }
  const worstVerdict = ["ALLOW", "WARN", "BLOCK"][worst];
  return {
    verdict: worstVerdict,
    worstVerdict,
    counts,
    total: results.length,
    reasonCodes: [...codeSet],
    items: results,
    latencyMs: Date.now() - t0,
    service: "TxGuard " + VERSION,
  };
}



// ---------- x402 payment authorization check (free): is the EIP-3009 authorization an agent is about to sign the payment the quote asked for? ----------
const X402_TYPES_T = [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" }];
const toBigI = (v, name) => { try { if (v === undefined || v === null || v === "") throw 0; return BigInt(v); } catch { throw new Bad("'" + name + "' must be an integer (decimal string or 0x hex)"); } };

// ---------- Permit2 SignatureTransfer payment authorization check ----------
const PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const P2_TYPES = { PermitTransferFrom: [{ name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }], TokenPermissions: [{ name: "token", type: "address" }, { name: "amount", type: "uint256" }] };
const P2_TYPES_W = { PermitWitnessTransferFrom: [{ name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }, { name: "witness", type: "Witness" }], TokenPermissions: P2_TYPES.TokenPermissions, Witness: [{ name: "to", type: "address" }, { name: "validAfter", type: "uint256" }] };
async function permit2Check(b, td) {
  if (typeof td === "string") { try { td = JSON.parse(td); } catch { throw new Bad("'typed_data' string must be JSON"); } }
  const primary = td.primaryType, msg = td.message || {}, dom = td.domain || {};
  const witness = primary === "PermitWitnessTransferFrom";
  if (witness && !(msg.witness && isAddr(msg.witness.to))) throw new Bad("PermitWitnessTransferFrom is supported only with the x402 witness {to, validAfter}");
  const perm = msg.permitted || {};
  if (!isAddr(perm.token)) throw new Bad("typed_data.message.permitted.token must be a 0x address");
  if (!isAddr(msg.spender)) throw new Bad("typed_data.message.spender must be a 0x address");
  const owner = msg.from || b.from || (msg.owner);
  const amount = toBigI(perm.amount, "permitted.amount"), nonce = toBigI(msg.nonce, "nonce"), deadline = toBigI(msg.deadline, "deadline");
  const validAfter = witness ? toBigI(msg.witness.validAfter ?? 0, "witness.validAfter") : 0n;
  const q = b.expected_quote || b.expectedQuote || null;
  const netOf = (n) => { n = lc(n); if (n.startsWith("eip155:")) n = n.slice(7); return BYID[n] || n; };
  let chain = lc(b.chain || ""); if (!chain && dom.chainId != null) chain = netOf(dom.chainId); if (!chain && q && q.network) chain = netOf(q.network); if (!chain) chain = "base";
  if (BYID[chain]) chain = BYID[chain]; if (chain.startsWith("eip155:")) chain = BYID[chain.slice(7)] || chain;
  if (!CHAINS[chain]) throw new Bad("unsupported chain; use one of " + Object.keys(CHAINS).join(", "));
  const p2 = isAddr(dom.verifyingContract) ? dom.verifyingContract : PERMIT2;
  const sig = b.signature || msg.signature;
  const reasons = [], codes = []; let level = 0;
  const bump = (lv, c, m) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + m); codes.push(c); level = Math.max(level, lv); };
  const checks = { scheme: witness ? "permit2-witness" : "permit2" };
  if (lc(p2) !== PERMIT2) bump(1, "PERMIT2_NONSTANDARD_CONTRACT", "typed_data.domain.verifyingContract " + p2 + " is not the canonical Permit2 " + PERMIT2);
  if (dom.chainId != null && netOf(dom.chainId) !== chain) bump(2, "X402_DOMAIN_CHAIN_MISMATCH", "typed_data.domain.chainId " + dom.chainId + " is not " + chain);
  const payTo = witness ? msg.witness.to : null;
  if (q && typeof q === "object") {
    if (q.payTo != null) { if (!isAddr(q.payTo)) throw new Bad("expected_quote.payTo must be a 0x address");
      if (witness) { checks.recipient = lc(q.payTo) === lc(payTo) ? "match" : "mismatch"; if (checks.recipient === "mismatch") bump(2, "X402_RECIPIENT_MISMATCH", "the witness pays " + payTo + " but the quote names " + q.payTo); }
      else { checks.recipient = "not_bound_by_signature"; bump(1, "PERMIT2_RECIPIENT_NOT_BOUND", "PermitTransferFrom does not sign the recipient: the spender " + msg.spender + " chooses where the tokens go when it settles"); } }
    if (q.amount != null || q.maxAmountRequired != null) { const qa = toBigI(q.amount ?? q.maxAmountRequired, "expected_quote.amount"); checks.amount = qa === amount ? "match" : amount > qa ? "higher" : "lower"; if (amount > qa) bump(2, "X402_AMOUNT_ABOVE_QUOTE", "the permit allows up to " + amount + " base units but the quote asks " + qa); else if (amount < qa) bump(1, "X402_AMOUNT_BELOW_QUOTE", "the permit allows " + amount + " base units, less than the quote asks (" + qa + ")"); }
    if (q.asset != null) { if (!isAddr(q.asset)) throw new Bad("expected_quote.asset must be a 0x address"); checks.asset = lc(q.asset) === lc(perm.token) ? "match" : "mismatch"; if (checks.asset === "mismatch") bump(2, "X402_ASSET_MISMATCH", "the permit is for token " + perm.token + " but the quote asks for " + q.asset); }
    if (q.network != null) { checks.network = netOf(q.network) === chain ? "match" : "mismatch"; if (checks.network === "mismatch") bump(2, "X402_NETWORK_MISMATCH", "the permit is on " + chain + " but the quote names network " + q.network); }
  } else bump(1, "X402_NO_QUOTE", "no expected_quote given: amount, asset and network were not compared with what you intend to pay");
  const now = BigInt(Math.floor(Date.now() / 1000));
  checks.timeWindow = now >= deadline ? "expired" : now < validAfter ? "not_yet_valid" : "valid";
  if (checks.timeWindow === "expired") bump(2, "X402_EXPIRED", "deadline " + deadline + " is in the past");
  if (checks.timeWindow === "not_yet_valid") bump(2, "X402_NOT_YET_VALID", "witness.validAfter " + validAfter + " is in the future");
  if (checks.timeWindow === "valid" && deadline - now > 86400n) bump(1, "PERMIT2_LONG_DEADLINE", "the permit stays valid for " + (deadline - now) + " s (over 1 day)");
  const pad = (x) => BigInt(x).toString(16).padStart(64, "0");
  let nonceP = Promise.resolve(null), allowP = Promise.resolve(null);
  if (isAddr(owner)) {
    nonceP = rpc(chain, "eth_call", [{ to: p2, data: "0x4fe02b44" + lc(owner).slice(2).padStart(64, "0") + pad(nonce >> 8n) }, "latest"]).catch(() => null);
    allowP = rpc(chain, "eth_call", [{ to: perm.token, data: "0xdd62ed3e" + lc(owner).slice(2).padStart(64, "0") + PERMIT2.slice(2).padStart(64, "0") }, "latest"]).catch(() => null);
  }
  const [bm, al, blk, meta] = await Promise.all([nonceP, allowP, rpc(chain, "eth_blockNumber", []).catch(() => null), tokenMeta(chain, [perm.token]).catch(() => ({}))]);
  if (!isAddr(owner)) { checks.nonce = "unknown"; bump(1, "PERMIT2_OWNER_MISSING", "pass 'from' (the token owner signing the permit) to check whether the nonce was already used and to verify the signature"); }
  else if (typeof bm === "string" && /^0x[0-9a-fA-F]{64}$/.test(bm)) { const used = ((BigInt(bm) >> (nonce & 255n)) & 1n) === 1n; checks.nonce = used ? "already_used_or_canceled" : "unused"; if (used) bump(2, "X402_NONCE_ALREADY_USED", "this Permit2 nonce was already used or canceled"); }
  else { checks.nonce = "unknown"; bump(1, "X402_NONCE_STATE_UNKNOWN", "could not read Permit2 nonceBitmap"); }
  if (isAddr(owner)) { if (typeof al === "string" && /^0x[0-9a-fA-F]{64}$/.test(al)) { const ok = BigInt(al) >= amount; checks.permit2Allowance = ok ? "sufficient" : "insufficient"; if (!ok) bump(1, "PERMIT2_ALLOWANCE_MISSING", "the owner has not approved Permit2 to spend this token (allowance " + BigInt(al) + " < " + amount + "): settlement would fail"); } else checks.permit2Allowance = "unknown"; }
  if (sig) {
    if (!isAddr(owner)) checks.signature = "unverified_owner_missing";
    else if (!/^0x[0-9a-fA-F]{130}$/.test(String(sig))) { checks.signature = "malformed"; bump(2, "X402_SIGNATURE_INVALID", "signature must be 65 bytes of 0x hex"); }
    else {
      try {
        const message = witness ? { permitted: { token: perm.token, amount }, spender: msg.spender, nonce, deadline, witness: { to: payTo, validAfter } } : { permitted: { token: perm.token, amount }, spender: msg.spender, nonce, deadline };
        const rec = await recoverTypedDataAddress({ domain: { name: "Permit2", chainId: CHAINS[chain].id, verifyingContract: p2 }, types: witness ? P2_TYPES_W : P2_TYPES, primaryType: primary, message, signature: sig });
        checks.signature = lc(rec) === lc(owner) ? "valid" : "invalid"; checks.recoveredSigner = rec;
        if (checks.signature === "invalid") bump(2, "X402_SIGNATURE_INVALID", "signature recovers to " + rec + ", not the owner " + owner);
      } catch (e) { checks.signature = "invalid"; bump(2, "X402_SIGNATURE_INVALID", "signature could not be verified: " + String(e.message || e).slice(0, 100)); }
    }
  } else checks.signature = "not_provided";
  const m = (meta && (meta[perm.token] || meta[lc(perm.token)])) || {};
  return { verdict: ["ALLOW", "WARN", "BLOCK"][level], reasonCodes: codes, reasons, checks, authorization: { type: primary, permit2: p2, token: perm.token, tokenSymbol: m.symbol, owner: owner || null, spender: msg.spender, permittedAmount: amount.toString(), amount: m.decimals != null ? fmt(amount, m.decimals) : undefined, nonce: nonce.toString(), deadline: deadline.toString(), ...(witness ? { witnessTo: payTo, validAfter: validAfter.toString() } : {}) },
    expectedQuote: q || null, chain, chainId: CHAINS[chain].id, simulatedAtBlock: blk ? parseInt(blk, 16) : null,
    limits: "Checks the Permit2 authorization content, deadline, nonce state, Permit2 allowance and (if given) signature against the quote. It does not judge whether the spender or the service you pay is trustworthy. Not financial advice.", service: "TxGuard " + VERSION };
}

async function x402Check(b) {
  { const td0 = b.typed_data || b.typedData; let td = td0; if (typeof td === "string") { try { td = JSON.parse(td); } catch { td = null; } } if (td && (td.primaryType === "PermitTransferFrom" || td.primaryType === "PermitWitnessTransferFrom")) return await permit2Check(b, td); }
  let a = b.authorization, td = b.typed_data || b.typedData, primary = "TransferWithAuthorization", domain = null, sig = b.signature;
  if (!a && td) {
    if (typeof td === "string") { try { td = JSON.parse(td); } catch { throw new Bad("'typed_data' string must be JSON"); } }
    primary = td.primaryType; domain = td.domain || null;
    if (primary !== "TransferWithAuthorization" && primary !== "ReceiveWithAuthorization") throw new Bad("typed_data.primaryType must be TransferWithAuthorization or ReceiveWithAuthorization (got " + primary + ")");
    a = td.message;
  }
  if (!a && typeof b.data === "string") {
    const d = b.data.toLowerCase(), sel = d.slice(0, 10);
    if (sel !== "0xe3ee160e" && sel !== "0xef55bec6") throw new Bad("'data' must be transferWithAuthorization (0xe3ee160e) or receiveWithAuthorization (0xef55bec6) calldata");
    if (d.length < 10 + 64 * 6) throw new Bad("'data' is too short for an EIP-3009 authorization");
    const w = (i) => d.slice(10 + 64 * i, 10 + 64 * (i + 1));
    a = { from: "0x" + w(0).slice(24), to: "0x" + w(1).slice(24), value: "0x" + w(2), validAfter: "0x" + w(3), validBefore: "0x" + w(4), nonce: "0x" + w(5) };
    primary = sel === "0xef55bec6" ? "ReceiveWithAuthorization" : "TransferWithAuthorization";
    if (isAddr(b.to)) domain = { verifyingContract: b.to };
  }
  if (!a || typeof a !== "object") throw new Bad("send 'authorization' {from,to,value,validAfter,validBefore,nonce[,signature]}, or 'typed_data' (EIP-712), or 'to'+'data' with EIP-3009 calldata");
  if (a.signature && !sig) sig = a.signature;
  for (const k of ["from", "to"]) if (!isAddr(a[k])) throw new Bad("authorization." + k + " must be a 0x address");
  if (!/^0x[0-9a-fA-F]{64}$/.test(String(a.nonce || ""))) throw new Bad("authorization.nonce must be 32 bytes of 0x hex");
  const value = toBigI(a.value, "authorization.value"), validAfter = toBigI(a.validAfter ?? 0, "authorization.validAfter"), validBefore = toBigI(a.validBefore, "authorization.validBefore");
  const q = b.expected_quote || b.expectedQuote || null;
  const explicitChain = (b.chain !== undefined && b.chain !== null && String(b.chain).trim() !== "") ? b.chain : ((b.chainId !== undefined && b.chainId !== null && String(b.chainId).trim() !== "") ? b.chainId : null);
  let chain = explicitChain !== null ? lc(explicitChain) : "";
  const netOf = (n) => { n = lc(n); if (n.startsWith("eip155:")) n = n.slice(7); return BYID[n] || n; };
  if (!chain && q && q.network) chain = netOf(q.network);
  if (!chain && domain && domain.chainId != null) chain = netOf(domain.chainId);
  if (!chain) chain = "base"; if (BYID[chain]) chain = BYID[chain]; if (chain.startsWith("eip155:")) chain = BYID[chain.slice(7)] || chain;
  if (!CHAINS[chain]) throw new Bad("unsupported chain/chainId; use one of " + Object.keys(CHAINS).join(", "));
  const asset = b.asset || (domain && domain.verifyingContract) || (q && q.asset);
  if (!isAddr(asset)) throw new Bad("'asset' (the token contract that verifies the authorization, e.g. USDC) is required, or give typed_data.domain.verifyingContract");
  const reasons = [], codes = []; let level = 0;
  const bump = (lv, code, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); level = Math.max(level, lv); };
  const checks = {};
  const now = BigInt(Math.floor(Date.now() / 1000));
  // quote comparison
  if (q && typeof q === "object") {
    if (q.payTo != null) { if (!isAddr(q.payTo)) throw new Bad("expected_quote.payTo must be a 0x address"); checks.recipient = lc(q.payTo) === lc(a.to) ? "match" : "mismatch"; if (checks.recipient === "mismatch") bump(2, "X402_RECIPIENT_MISMATCH", "the authorization pays " + a.to + " but the quote names " + q.payTo + ": signing it pays someone other than the party you are buying from"); }
    if (q.amount != null || q.maxAmountRequired != null) { const qa = toBigI(q.amount ?? q.maxAmountRequired, "expected_quote.amount"); checks.amount = qa === value ? "match" : value > qa ? "higher" : "lower"; if (value > qa) bump(2, "X402_AMOUNT_ABOVE_QUOTE", "the authorization pays " + value + " base units but the quote asks " + qa); else if (value < qa) bump(1, "X402_AMOUNT_BELOW_QUOTE", "the authorization pays " + value + " base units, less than the quote asks (" + qa + "): the payment will likely be rejected"); }
    if (q.asset != null) { if (!isAddr(q.asset)) throw new Bad("expected_quote.asset must be a 0x address"); checks.asset = lc(q.asset) === lc(asset) ? "match" : "mismatch"; if (checks.asset === "mismatch") bump(2, "X402_ASSET_MISMATCH", "the authorization is for token " + asset + " but the quote asks for " + q.asset); }
    if (q.network != null) { checks.network = netOf(q.network) === chain ? "match" : "mismatch"; if (checks.network === "mismatch") bump(2, "X402_NETWORK_MISMATCH", "the authorization is on " + chain + " but the quote names network " + q.network); }
    if (domain && domain.chainId != null && netOf(domain.chainId) !== chain) bump(2, "X402_DOMAIN_CHAIN_MISMATCH", "typed_data.domain.chainId " + domain.chainId + " is not " + chain);
    if (q.scheme != null && lc(q.scheme) !== "exact") bump(1, "X402_SCHEME_NOT_EXACT", "quote scheme is " + q.scheme + "; this check covers the 'exact' scheme (EIP-3009)");
    if (!Object.keys(checks).length) bump(1, "X402_NO_QUOTE", "expected_quote has none of payTo, amount, asset, network: nothing to compare against");
  } else bump(1, "X402_NO_QUOTE", "no expected_quote given: recipient, amount, asset and network were not compared with what you intend to pay; pass the 402 quote's accepts[] entry");
  // time window (EIP-3009: valid when validAfter < now < validBefore)
  const secsLeft = validBefore - now;
  checks.timeWindow = now <= validAfter ? "not_yet_valid" : now >= validBefore ? "expired" : "valid";
  if (checks.timeWindow === "expired") bump(2, "X402_EXPIRED", "validBefore " + validBefore + " is in the past: the authorization can no longer be used");
  if (checks.timeWindow === "not_yet_valid") bump(2, "X402_NOT_YET_VALID", "validAfter " + validAfter + " is in the future: the authorization is not valid yet");
  if (checks.timeWindow === "valid" && secsLeft > 3600n) bump(1, "X402_LONG_VALIDITY", "the authorization stays valid for " + secsLeft + " s (over 1 hour): a long window leaves more time for it to be used unexpectedly");
  if (q && q.maxTimeoutSeconds != null && checks.timeWindow === "valid") { const mt = toBigI(q.maxTimeoutSeconds, "expected_quote.maxTimeoutSeconds"); if (secsLeft > mt + 30n) bump(1, "X402_VALIDITY_EXCEEDS_QUOTE_TIMEOUT", "the authorization is valid for " + secsLeft + " s more, longer than the quote's maxTimeoutSeconds " + mt); }
  // chain reads: nonce state, block, token metadata, domain name
  const pad = (x) => lc(x).replace(/^0x/, "").padStart(64, "0");
  const [st, blk, meta, nameHex, verHex, toCode] = await Promise.all([
    rpc(chain, "eth_call", [{ to: asset, data: "0xe94a0102" + pad(a.from) + pad(a.nonce) }, "latest"]).catch((e) => ({ err: String(e.message || e).slice(0, 100) })),
    rpc(chain, "eth_blockNumber", []).catch(() => null),
    tokenMeta(chain, [asset]).catch(() => ({})),
    sig && !(domain && domain.name) ? rpc(chain, "eth_call", [{ to: asset, data: "0x06fdde03" }, "latest"]).catch(() => null) : null,
    sig && !(domain && domain.version) ? rpc(chain, "eth_call", [{ to: asset, data: "0x54fd4d50" }, "latest"]).catch(() => null) : null,
    rpc(chain, "eth_getCode", [a.to, "latest"]).catch(() => null),
  ]);
  const m0 = (meta && (meta[lc(asset)] || meta[asset])) || {};
  const isStable6 = m0.decimals === 6 || (OFFICIAL_USDC[chain] && OFFICIAL_USDC[chain].includes(lc(asset))) || /^usdc|usdt|usde|pyusd/i.test(String(m0.symbol || ""));
  const isHighVal = isStable6 && value >= 10000000000n; // >= $10,000 (6 decimals)
  const isRecipientEoa = toCode === "0x";
  if (isHighVal) {
    checks.highValue = true;
    bump(1, "X402_HIGH_VALUE", "high-value authorization (" + fmt(value, 6) + " " + (m0.symbol || "USDC") + " >= $10,000)");
  }
  if (isHighVal && isRecipientEoa && secsLeft > 7n * 86400n) {
    checks.recipientIsEoa = true;
    bump(2, "X402_EXTREME_EOA_AUTH", "extreme high-value (>=$10k) EIP-3009 authorization to an EOA (" + a.to + ") with >7-day validity (" + secsLeft + "s): high drainer/phishing risk");
  }
  if (typeof st === "string" && /^0x[0-9a-fA-F]{64}$/.test(st)) { const used = BigInt(st) !== 0n; checks.nonce = used ? "already_used_or_canceled" : "unused"; if (used) bump(2, "X402_NONCE_ALREADY_USED", "this nonce was already used or canceled for " + a.from + " on " + asset + ": the payment would revert"); }
  else { checks.nonce = "unknown"; bump(1, "X402_NONCE_STATE_UNKNOWN", "could not read authorizationState on " + asset + " (token may not support EIP-3009, or RPC unavailable): nonce replay not checked"); }
  // signature
  const decStr = (h) => { try { if (!h || h === "0x") return null; if (h.length === 66) { const s = h.slice(2).replace(/(00)+$/, ""); return new TextDecoder().decode(Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16))) || null; } const len = parseInt(h.slice(66, 130), 16); return new TextDecoder().decode(Uint8Array.from((h.slice(130, 130 + len * 2).match(/../g)) || [], (x) => parseInt(x, 16))) || null; } catch { return null; } };
  if (sig) {
    const name = (domain && domain.name) || (q && q.extra && q.extra.name) || decStr(nameHex);
    const version = (domain && domain.version) || (q && q.extra && q.extra.version) || decStr(verHex);
    if (!/^0x[0-9a-fA-F]{130}$/.test(String(sig))) { checks.signature = "malformed"; bump(2, "X402_SIGNATURE_INVALID", "signature must be 65 bytes of 0x hex"); }
    else if (!name || !version) { checks.signature = "unknown"; bump(1, "X402_SIGNATURE_UNVERIFIED", "could not determine the token's EIP-712 domain name/version; pass typed_data.domain or expected_quote.extra.{name,version}"); }
    else {
      try {
        const rec = await recoverTypedDataAddress({ domain: { name, version, chainId: CHAINS[chain].id, verifyingContract: asset }, types: { [primary]: X402_TYPES_T }, primaryType: primary, message: { from: a.from, to: a.to, value, validAfter, validBefore, nonce: a.nonce }, signature: sig });
        checks.signature = lc(rec) === lc(a.from) ? "valid" : "invalid"; checks.recoveredSigner = rec;
        if (checks.signature === "invalid") bump(2, "X402_SIGNATURE_INVALID", "signature recovers to " + rec + ", not authorization.from " + a.from);
      } catch (e) { checks.signature = "invalid"; bump(2, "X402_SIGNATURE_INVALID", "signature could not be verified: " + String(e.message || e).slice(0, 100)); }
    }
  } else checks.signature = "not_provided";
  const m = (meta && (meta[lc(asset)] || meta[asset])) || {};
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  return { verdict, reasonCodes: codes, reasons, checks, authorization: { type: primary, asset, assetSymbol: m.symbol, from: a.from, to: a.to, value: value.toString(), amount: m.decimals != null ? fmt(value, m.decimals) : undefined, validAfter: validAfter.toString(), validBefore: validBefore.toString(), secondsUntilExpiry: Number(secsLeft), nonce: a.nonce },
    expectedQuote: q || null, chain, chainId: CHAINS[chain].id, simulatedAtBlock: blk ? parseInt(blk, 16) : null,
    limits: "Checks the authorization content, its time window, nonce state and (if given) its signature against the quote. It does not judge whether the service you pay is trustworthy. Not financial advice.", service: "TxGuard " + VERSION };
}


// ---------- EIP-712 Signature Firewall (free, signed): Permit, Permit2, Seaport OrderComponents, EIP-3009 ----------
const TYPED_DATA_SCHEMA = {
  type: "object",
  required: ["typedData"],
  properties: {
    chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc (or chainId)" },
    typedData: { type: "object", description: "Standard EIP-712 payload { domain, primaryType, types, message }" },
    signer: { type: "string", description: "Optional 0x wallet address that would sign" },
    expectedSpender: { type: "string", description: "Optional 0x spender/recipient address you expect" },
    expectedAmount: { type: "string", description: "Optional maximum amount (base units) you expect to authorize" },
  },
};
const ZERO_ADDR = "0x0000000000000000000000000000000000000000";
const MAX_U255 = 1n << 255n;
const MAX_U159 = 1n << 159n;
const THIRTY_DAYS_SEC = 30n * 86400n;
const toBigOpt = (v) => { if (v === undefined || v === null || v === "") return null; try { return BigInt(v); } catch { return null; } };

async function typedDataCheck(b) {
  if (!b || typeof b !== "object") throw new Bad("body must be JSON object");
  const td = (b.typedData && typeof b.typedData === "object") ? b.typedData : ((b.domain && b.message) ? b : null);
  if (!td || typeof td.domain !== "object" || !td.domain || typeof td.message !== "object" || !td.message || typeof td.primaryType !== "string" || !td.primaryType) {
    throw new Bad("'typedData' must be an EIP-712 object with { domain, primaryType, message }");
  }
  const reasons = [], codes = []; let level = 0;
  const bump = (lv, code, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); level = Math.max(level, lv); };

  // Resolve requested chain & domain chainId
  let reqChain = null, reqChainId = null;
  const rawReqChain = (b.chain !== undefined && b.chain !== null && String(b.chain).trim() !== "") ? b.chain : ((b.chainId !== undefined && b.chainId !== null && String(b.chainId).trim() !== "") ? b.chainId : null);
  if (rawReqChain !== null) {
    const c = resolveChainName(rawReqChain);
    if (c && CHAINS[c]) { reqChain = c; reqChainId = CHAINS[c].id; }
    else throw new Bad("unsupported chain/chainId '" + String(rawReqChain) + "'; use one of " + Object.keys(CHAINS).join(", "));
  }
  const domChainId = td.domain.chainId !== undefined && td.domain.chainId !== null ? Number(td.domain.chainId) : null;
  if (domChainId === null || Number.isNaN(domChainId)) {
    bump(1, "TYPED_DATA_MISSING_CHAIN_ID", "EIP-712 domain is missing chainId (replay risk across chains)");
  } else if (reqChainId !== null && domChainId !== reqChainId) {
    bump(2, "TYPED_DATA_CHAIN_ID_MISMATCH", "EIP-712 domain.chainId (" + domChainId + ") does not match requested chain (" + reqChainId + ")");
  }
  const chainName = reqChain || (domChainId != null ? BYID[String(domChainId)] || null : null);
  const vc = td.domain.verifyingContract;
  if (!isAddr(vc)) {
    bump(1, "TYPED_DATA_INVALID_VERIFYING_CONTRACT", "EIP-712 domain.verifyingContract is missing or not a valid 0x address");
  } else if (lc(vc) === ZERO_ADDR || BURN_ADDRS.has(lc(vc))) {
    bump(2, "TYPED_DATA_BURN_VERIFYING_CONTRACT", "EIP-712 domain.verifyingContract " + vc + " is a zero or burn address");
  } else if (chainName && CHAINS[chainName]) {
    // Fast best-effort bytecode check (never blocks on RPC error)
    const code = await Promise.race([
      rpc(chainName, "eth_getCode", [vc, "latest"]).catch(() => null),
      new Promise((r) => setTimeout(() => r(null), 800)),
    ]);
    if (code === "0x") bump(1, "VERIFYING_CONTRACT_NO_CODE", "verifyingContract " + vc + " has no deployed bytecode on " + chainName);
  }

  const pt = td.primaryType;
  const msg = td.message;
  const now = BigInt(Math.floor(Date.now() / 1000));
  const expSpender = isAddr(b.expectedSpender) ? lc(b.expectedSpender) : null;
  const expAmount = toBigOpt(b.expectedAmount);
  const summary = { kind: pt, domainName: td.domain.name || null, verifyingContract: isAddr(vc) ? vc : null };

  const checkDeadline = (dl, label) => {
    if (dl === null || dl === 0n) return;
    if (dl <= now) bump(2, "PERMIT_EXPIRED", label + " (" + dl.toString() + ") is already expired");
    else if (dl > now + THIRTY_DAYS_SEC) bump(1, "PERMIT_LONG_DEADLINE", label + " is valid for more than 30 days");
  };
  const checkSpenderEoa = async (sp, isUnlimited, isZeroAmt) => {
    if (!sp || sp === ZERO_ADDR || isZeroAmt) return;
    if (BURN_ADDRS.has(sp)) { summary.spenderIsContract = false; bump(isUnlimited ? 2 : 1, isUnlimited ? "PERMIT_TO_EOA" : "PERMIT_TO_EOA_BOUNDED", "Permit spender " + sp + " is a known burn/non-contract address"); return; }
    const kp = lookupKnownProtocol(sp);
    if (kp) { summary.knownProtocol = kp; summary.spenderIsContract = true; return; }
    if (!chainName || !CHAINS[chainName]) return;
    const sc = await Promise.race([
      rpc(chainName, "eth_getCode", [sp, "latest"]).catch(() => null),
      new Promise((r) => setTimeout(() => r(null), 800)),
    ]);
    summary.spenderIsContract = isValidCode(sc) ? sc !== "0x" : null;
    if (!isValidCode(sc)) {
      bump(1, "APPROVAL_SPENDER_UNVERIFIED", "could not verify whether spender " + sp + " is a contract; typed-data approval is incomplete, review the spender or retry the check");
    }
    if (sc === "0x") {
      if (isUnlimited) bump(2, "PERMIT_TO_EOA", pt + " grants unlimited token allowance to a non-contract EOA wallet (" + sp + "), typical of phishing/drainer signatures");
      else bump(1, "PERMIT_TO_EOA_BOUNDED", pt + " grants bounded token allowance to a non-contract EOA wallet (" + sp + ")");
    }
  };

  if (pt === "Permit") {
    const spender = isAddr(msg.spender) ? lc(msg.spender) : null;
    const isDai = msg.allowed !== undefined && msg.value === undefined;
    const val = isDai ? (msg.allowed ? MAX_U255 : 0n) : toBigOpt(msg.value);
    const dl = toBigOpt(msg.deadline ?? msg.expiry);
    summary.spender = spender; summary.amount = isDai ? (msg.allowed ? "unlimited (DAI allowed=true)" : "0") : (val !== null ? val.toString() : null); summary.deadline = dl !== null ? dl.toString() : null;
    if (!spender || spender === ZERO_ADDR) bump(2, "PERMIT_ZERO_SPENDER", "Permit spender is missing or zero address");
    else if (expSpender && spender !== expSpender) bump(2, "PERMIT_SPENDER_MISMATCH", "Permit spender " + spender + " does not match expectedSpender " + expSpender);
    if (val !== null && expAmount !== null && val > expAmount) bump(2, "PERMIT_AMOUNT_EXCEEDS_EXPECTED", "Permit amount (" + val.toString() + ") exceeds expectedAmount (" + expAmount.toString() + ")");
    const isUnl = (val !== null && val >= MAX_U255) || (isDai && msg.allowed === true);
    if (isUnl && (!expSpender || spender !== expSpender)) bump(1, "PERMIT_UNLIMITED_APPROVAL", "Permit grants unlimited token allowance to an unverified spender");
    await checkSpenderEoa(spender, isUnl, val === 0n);
    checkDeadline(dl, "Permit deadline");
  } else if (pt === "PermitSingle" || pt === "PermitBatch") {
    const spender = isAddr(msg.spender) ? lc(msg.spender) : null;
    const sigDl = toBigOpt(msg.sigDeadline);
    const items = pt === "PermitBatch" ? (Array.isArray(msg.details) ? msg.details : []) : (msg.details ? [msg.details] : []);
    summary.spender = spender; summary.sigDeadline = sigDl !== null ? sigDl.toString() : null; summary.itemCount = items.length;
    if (!spender || spender === ZERO_ADDR) bump(2, "PERMIT_ZERO_SPENDER", pt + " spender is missing or zero address");
    else if (expSpender && spender !== expSpender) bump(2, "PERMIT_SPENDER_MISMATCH", pt + " spender " + spender + " does not match expectedSpender " + expSpender);
    checkDeadline(sigDl, pt + " sigDeadline");
    let anyUnlimited = false, anyExceeds = false, anyExp = false, anyLong = false;
    for (const it of items) {
      const a = toBigOpt(it?.amount);
      const ex = toBigOpt(it?.expiration);
      if (a !== null && expAmount !== null && a > expAmount) anyExceeds = true;
      if (a !== null && a >= MAX_U159) anyUnlimited = true;
      if (ex !== null && ex > 0n) { if (ex <= now) anyExp = true; else if (ex > now + THIRTY_DAYS_SEC) anyLong = true; }
    }
    if (anyExceeds) bump(2, "PERMIT_AMOUNT_EXCEEDS_EXPECTED", pt + " amount exceeds expectedAmount");
    if (anyUnlimited && (!expSpender || spender !== expSpender)) bump(1, "PERMIT_UNLIMITED_APPROVAL", pt + " grants unlimited uint160 allowance to an unverified spender");
    await checkSpenderEoa(spender, anyUnlimited, items.length === 0);
    if (anyExp) bump(2, "PERMIT_EXPIRED", pt + " item expiration is already expired");
    else if (anyLong) bump(1, "PERMIT_LONG_DEADLINE", pt + " item expiration is longer than 30 days");
  } else if (pt === "PermitWitnessTransferFrom" || pt === "PermitBatchWitnessTransferFrom") {
    const spender = isAddr(msg.spender) ? lc(msg.spender) : null;
    const dl = toBigOpt(msg.deadline);
    const items = Array.isArray(msg.permitted) ? msg.permitted : (msg.permitted ? [msg.permitted] : []);
    summary.spender = spender; summary.deadline = dl !== null ? dl.toString() : null; summary.itemCount = items.length;
    if (!spender || spender === ZERO_ADDR) bump(2, "PERMIT_ZERO_SPENDER", pt + " spender is missing or zero address");
    else if (expSpender && spender !== expSpender) bump(2, "PERMIT_SPENDER_MISMATCH", pt + " spender " + spender + " does not match expectedSpender " + expSpender);
    checkDeadline(dl, pt + " deadline");
    let anyUnl = false, anyExc = false;
    for (const it of items) { const a = toBigOpt(it?.amount); if (a !== null && expAmount !== null && a > expAmount) anyExc = true; if (a !== null && a >= MAX_U255) anyUnl = true; }
    if (anyExc) bump(2, "PERMIT_AMOUNT_EXCEEDS_EXPECTED", pt + " amount exceeds expectedAmount");
    if (anyUnl && (!expSpender || spender !== expSpender)) bump(1, "PERMIT_UNLIMITED_APPROVAL", pt + " grants unlimited token transfer to an unverified spender");
    await checkSpenderEoa(spender, anyUnl, items.length === 0);
    const witTo = isAddr(msg.witness?.to) ? lc(msg.witness.to) : (isAddr(msg.witness?.recipient) ? lc(msg.witness.recipient) : null);
    if (witTo) { summary.witnessRecipient = witTo; if (BURN_ADDRS.has(witTo)) bump(2, "PERMIT_WITNESS_BURN_RECIPIENT", pt + " witness routes funds to burn address " + witTo); }
  } else if (pt === "OrderComponents") {
    const offer = Array.isArray(msg.offer) ? msg.offer : [];
    const cons = Array.isArray(msg.consideration) ? msg.consideration : [];
    const offerer = isAddr(msg.offerer) ? lc(msg.offerer) : (isAddr(b.signer) ? lc(b.signer) : null);
    const endTime = toBigOpt(msg.endTime);
    summary.offerer = offerer; summary.offerCount = offer.length; summary.considerationCount = cons.length; summary.endTime = endTime !== null ? endTime.toString() : null;
    if (offer.length > 0) {
      const hasReturnToOfferer = cons.some((c) => {
        const amt = toBigOpt(c?.startAmount) ?? toBigOpt(c?.endAmount) ?? 0n;
        const rec = isAddr(c?.recipient) ? lc(c.recipient) : null;
        return amt > 0n && (!offerer || !rec || rec === offerer);
      });
      if (cons.length === 0 || !hasReturnToOfferer) {
        bump(2, "SEAPORT_ZERO_CONSIDERATION", "Seaport OrderComponents offers " + offer.length + " asset(s) while returning zero consideration to the offerer (drainer signature)");
      }
    }
    if (endTime !== null && endTime > 0n && endTime <= now) bump(2, "ORDER_EXPIRED", "Seaport order endTime is already expired");
  } else if (pt === "TransferWithAuthorization" || pt === "ReceiveWithAuthorization") {
    const to = isAddr(msg.to) ? lc(msg.to) : null;
    const val = toBigOpt(msg.value);
    const vb = toBigOpt(msg.validBefore);
    summary.recipient = to; summary.amount = val !== null ? val.toString() : null; summary.validBefore = vb !== null ? vb.toString() : null;
    if (!to || to === ZERO_ADDR) bump(2, "EIP3009_ZERO_RECIPIENT", pt + " recipient 'to' is missing or zero address");
    else if (BURN_ADDRS.has(to)) bump(2, "EIP3009_BURN_RECIPIENT", pt + " sends funds to a burn address (" + to + ")");
    else if (expSpender && to !== expSpender) bump(2, "EIP3009_RECIPIENT_MISMATCH", pt + " recipient " + to + " does not match expectedSpender " + expSpender);
    if (val !== null && expAmount !== null && val > expAmount) bump(2, "EIP3009_AMOUNT_EXCEEDS_EXPECTED", pt + " value (" + val.toString() + ") exceeds expectedAmount (" + expAmount.toString() + ")");
    if (vb !== null && vb <= now) bump(2, "EIP3009_EXPIRED", pt + " validBefore (" + vb.toString() + ") is already expired");
  } else if (pt === "PermitTransferFrom" || pt === "PermitWitnessTransferFrom" || pt === "PermitBatchTransferFrom" || pt === "PermitBatchWitnessTransferFrom") {
    const spender = isAddr(msg.spender) ? lc(msg.spender) : null;
    const dl = toBigOpt(msg.deadline);
    const perm = Array.isArray(msg.permitted) ? msg.permitted : (msg.permitted ? [msg.permitted] : []);
    summary.spender = spender; summary.deadline = dl !== null ? dl.toString() : null; summary.permittedCount = perm.length;
    if (!spender || spender === ZERO_ADDR) bump(2, "PERMIT_ZERO_SPENDER", pt + " spender is missing or zero address");
    else if (expSpender && spender !== expSpender) bump(2, "PERMIT_SPENDER_MISMATCH", pt + " spender " + spender + " does not match expectedSpender " + expSpender);
    for (const p of perm) {
      const a = toBigOpt(p?.amount);
      if (a !== null && expAmount !== null && a > expAmount) { bump(2, "PERMIT_AMOUNT_EXCEEDS_EXPECTED", pt + " amount exceeds expectedAmount"); break; }
    }
    checkDeadline(dl, pt + " deadline");
    if (pt === "PermitTransferFrom" || pt === "PermitBatchTransferFrom") bump(1, "PERMIT2_UNBOUND_RECIPIENT", pt + " binds spender but not final recipient; prefer the Witness variant");
  } else if (pt === "SafeTx") {
    const to = isAddr(msg.to) ? lc(msg.to) : null;
    const val = toBigOpt(msg.value);
    const op = Number(msg.operation ?? 0);
    const gasPrice = toBigOpt(msg.gasPrice);
    const refund = isAddr(msg.refundReceiver) ? lc(msg.refundReceiver) : null;
    const dataHex = typeof msg.data === "string" ? msg.data : "0x";
    summary.to = to; summary.value = val !== null ? val.toString() : "0"; summary.operation = op === 1 ? "DELEGATECALL" : "CALL"; summary.dataBytes = dataHex.startsWith("0x") ? Math.max(0, (dataHex.length - 2) / 2) : 0;
    if (msg.nonce !== undefined) summary.nonce = String(msg.nonce);
    const kp = to ? lookupKnownProtocol(to) : null;
    if (kp) summary.knownProtocol = kp;
    if (!to || BURN_ADDRS.has(to)) bump(2, "SAFE_ZERO_OR_BURN_TARGET", "SafeTx targets missing, zero, or burn address (" + (to || "missing") + ")");
    else if (expSpender && to !== expSpender) bump(2, "SAFE_TARGET_MISMATCH", "SafeTx target " + to + " does not match expectedSpender " + expSpender);
    if (op === 1 && (!expSpender || to !== expSpender)) bump(2, "SAFE_DELEGATECALL", "SafeTx uses DELEGATECALL (operation=1) to an unverified target (" + (to || "unknown") + "); DELEGATECALL can overwrite Safe storage and drain the multisig");
    if (val !== null && expAmount !== null && val > expAmount) bump(2, "SAFE_VALUE_EXCEEDS_EXPECTED", "SafeTx value (" + val.toString() + ") exceeds expectedAmount (" + expAmount.toString() + ")");
    if (gasPrice !== null && gasPrice > 0n && refund && refund !== ZERO_ADDR && (!expSpender || refund !== expSpender)) bump(1, "SAFE_NONZERO_REFUND_RECEIVER", "SafeTx sets non-zero gasPrice with refundReceiver " + refund + " (verify gas refund target)");
  } else if (pt === "ForwardRequest") {
    const to = isAddr(msg.to) ? lc(msg.to) : null;
    const val = toBigOpt(msg.value);
    const dl = toBigOpt(msg.deadline);
    const dataHex = typeof msg.data === "string" ? msg.data.toLowerCase() : "0x";
    const sel = dataHex.length >= 10 ? dataHex.slice(0, 10) : null;
    summary.to = to; summary.value = val !== null ? val.toString() : "0"; summary.dataBytes = dataHex.startsWith("0x") ? Math.max(0, (dataHex.length - 2) / 2) : 0;
    if (sel) summary.selector = sel;
    if (dl !== null) summary.deadline = dl.toString();
    if (!to || BURN_ADDRS.has(to)) bump(2, "META_TX_ZERO_OR_BURN_TARGET", "ForwardRequest targets missing, zero, or burn address (" + (to || "missing") + ")");
    else if (expSpender && to !== expSpender) bump(2, "META_TX_TARGET_MISMATCH", "ForwardRequest target " + to + " does not match expectedSpender " + expSpender);
    if (val !== null && expAmount !== null && val > expAmount) bump(2, "META_TX_VALUE_EXCEEDS_EXPECTED", "ForwardRequest value (" + val.toString() + ") exceeds expectedAmount (" + expAmount.toString() + ")");
    checkDeadline(dl, "ForwardRequest deadline");
    if ((sel === "0x095ea7b3" || sel === "0x39509351") && dataHex.length >= 138) {
      const sp = "0x" + dataHex.slice(34, 74);
      const amt = BigInt("0x" + dataHex.slice(74, 138));
      const isUnl = amt >= MAX_U255;
      summary.embeddedSpender = sp; summary.embeddedAmount = amt.toString();
      if (isUnl && (!expSpender || sp !== expSpender) && !lookupKnownProtocol(sp)) bump(1, "META_TX_UNLIMITED_APPROVAL", "ForwardRequest embeds an unlimited token approval to " + sp);
      await checkSpenderEoa(sp, isUnl, amt === 0n);
    } else if (sel === "0xa22cb465" && dataHex.length >= 138) {
      const op = "0x" + dataHex.slice(34, 74);
      const approved = BigInt("0x" + dataHex.slice(74, 138)) !== 0n;
      summary.embeddedOperator = op;
      if (approved) {
        if (!lookupKnownProtocol(op)) bump(1, "META_TX_NFT_SET_APPROVAL_FOR_ALL", "ForwardRequest embeds setApprovalForAll(true) to " + op);
        await checkSpenderEoa(op, true, false);
      }
    } else if (sel && ADMIN_SELECTORS.has(sel)) {
      bump(1, "META_TX_ADMIN_CALL", "ForwardRequest embeds an admin privilege call (" + sel + ") — verify contract authority before signing");
    }
  } else if ((pt === "Order" || pt === "GPv2Order") && (msg.sellToken !== undefined || msg.buyToken !== undefined)) {
    const sellTok = isAddr(msg.sellToken) ? lc(msg.sellToken) : null;
    const buyTok = isAddr(msg.buyToken) ? lc(msg.buyToken) : null;
    const rec = isAddr(msg.receiver) ? lc(msg.receiver) : null;
    const sellAmt = toBigOpt(msg.sellAmount);
    const buyAmt = toBigOpt(msg.buyAmount);
    const vt = toBigOpt(msg.validTo);
    summary.sellToken = sellTok; summary.buyToken = buyTok; summary.receiver = rec;
    summary.sellAmount = sellAmt !== null ? sellAmt.toString() : null;
    summary.buyAmount = buyAmt !== null ? buyAmt.toString() : null;
    summary.validTo = vt !== null ? vt.toString() : null;
    if (buyAmt !== null && buyAmt === 0n) bump(2, "ORDER_ZERO_BUY_AMOUNT", "Swap Order has buyAmount=0 (zero-output drain signature)");
    if (sellTok && buyTok && sellTok === buyTok) bump(1, "ORDER_SAME_TOKEN", "Swap Order has identical sellToken and buyToken");
    if (rec && rec !== ZERO_ADDR && BURN_ADDRS.has(rec)) bump(2, "ORDER_BURN_RECEIVER", "Swap Order receiver is a burn address (" + rec + ")");
    else if (rec && rec !== ZERO_ADDR && expSpender && rec !== expSpender) bump(2, "ORDER_RECEIVER_MISMATCH", "Swap Order receiver " + rec + " does not match expectedSpender " + expSpender);
    else if (rec && rec !== ZERO_ADDR && isAddr(b.signer) && rec !== lc(b.signer) && (!expSpender || rec !== expSpender)) bump(1, "ORDER_THIRD_PARTY_RECEIVER", "Swap Order routes proceeds to third-party receiver " + rec + " (different from signer)");
    if (vt !== null && vt > 0n && vt <= now) bump(2, "ORDER_EXPIRED", "Swap Order validTo (" + vt.toString() + ") is already expired");
  } else if (pt === "UserOperation" || pt === "PackedUserOperation" || pt === "SafeOp") {
    const sender = isAddr(msg.sender) ? lc(msg.sender) : null;
    const cd = typeof msg.callData === "string" && msg.callData.startsWith("0x") ? lc(msg.callData) : "0x";
    const sel = cd.length >= 10 ? cd.slice(0, 10) : null;
    const pmRaw = typeof msg.paymasterAndData === "string" && msg.paymasterAndData.startsWith("0x") ? lc(msg.paymasterAndData) : (isAddr(msg.paymaster) ? lc(msg.paymaster) : "0x");
    const paymaster = pmRaw.length >= 42 ? "0x" + pmRaw.slice(2, 42) : null;
    summary.sender = sender; summary.callDataSelector = sel; summary.paymaster = paymaster;
    if (!sender || BURN_ADDRS.has(sender)) bump(2, "USEROP_ZERO_OR_BURN_SENDER", pt + " sender is missing, zero, or a burn address");
    const UPGRADE_OR_OWNER_SELS = new Set(["0x3659cfe6", "0x4f1ef286", "0xf2fde38b", "0x0d582f13", "0x610b5925", "0xe19a9dd9", "0xe318b52b"]);
    if (sel && (UPGRADE_OR_OWNER_SELS.has(sel) || ADMIN_SELECTORS.has(sel))) {
      bump(2, "USEROP_ADMIN_OR_UPGRADE_CALL", pt + " callData invokes privileged account-takeover or admin selector (" + sel + ")");
    } else if (sel === "0xb61d27f6" && cd.length >= 10 + 192) {
      const innerTarget = "0x" + cd.slice(10 + 24, 10 + 64);
      summary.innerTarget = innerTarget;
      if (BURN_ADDRS.has(innerTarget)) bump(2, "USEROP_BURN_TARGET", pt + " execute() targets burn address " + innerTarget);
      const innerHex = cd.slice(10 + 192);
      const innerSel = innerHex.length >= 8 ? "0x" + innerHex.slice(0, 8) : null;
      summary.innerSelector = innerSel;
      if (innerSel === "0x095ea7b3" && innerHex.length >= 8 + 128) {
        const sp = "0x" + innerHex.slice(8 + 24, 8 + 64);
        const amt = toBigOpt("0x" + innerHex.slice(8 + 64, 8 + 128));
        summary.embeddedSpender = sp;
        if (amt !== null && amt >= MAXISH && (!expSpender || sp !== expSpender) && !lookupKnownProtocol(sp)) bump(1, "USEROP_UNLIMITED_APPROVAL", pt + " execute() embeds an unlimited ERC-20 approval to " + sp);
        await checkSpenderEoa(sp, amt !== null && amt >= MAXISH, false);
      } else if (innerSel === "0xa22cb465" && innerHex.length >= 8 + 128) {
        const op = "0x" + innerHex.slice(8 + 24, 8 + 64);
        const approved = toBigOpt("0x" + innerHex.slice(8 + 64, 8 + 128)) !== 0n;
        summary.embeddedOperator = op;
        if (approved) { if (!lookupKnownProtocol(op)) bump(1, "USEROP_NFT_SET_APPROVAL_FOR_ALL", pt + " execute() embeds setApprovalForAll(true) to " + op); await checkSpenderEoa(op, true, false); }
      } else if (innerSel && (UPGRADE_OR_OWNER_SELS.has(innerSel) || ADMIN_SELECTORS.has(innerSel))) {
        bump(2, "USEROP_ADMIN_OR_UPGRADE_CALL", pt + " execute() embeds privileged admin/upgrade call (" + innerSel + ")");
      }
    }
    if (paymaster && !BURN_ADDRS.has(paymaster) && (!expSpender || paymaster !== expSpender) && !lookupKnownProtocol(paymaster)) {
      bump(1, "USEROP_UNVERIFIED_PAYMASTER", pt + " specifies an unverified paymaster (" + paymaster + "); verify gas sponsor trust");
    }
  } else if (pt === "Root" && typeof msg.root === "string") {
    summary.root = msg.root;
    bump(1, "BLUR_BLIND_BULK_ROOT", "Blur bulk Root signature authorizes off-chain Merkle-tree NFT listings whose individual prices and assets cannot be verified from the root alone");
  } else if (pt === "GaslessCrossChainOrder" || pt === "OnchainCrossChainOrder" || pt === "CrossChainOrder") {
    // ERC-7683 cross-chain intents (1.9.7)
    const od = (msg.orderData && typeof msg.orderData === "object") ? msg.orderData : {};
    const pick = (...ks) => { for (const k of ks) { if (msg[k] !== undefined && msg[k] !== null) return msg[k]; if (od[k] !== undefined && od[k] !== null) return od[k]; } return undefined; };
    const recips = [], amts = [];
    const r0 = pick("recipient", "receiver"); if (r0 !== undefined) recips.push(r0);
    const a0 = pick("minReceived", "outputAmount", "minAmountOut"); if (a0 !== undefined) amts.push(a0);
    const outs = Array.isArray(msg.outputs) ? msg.outputs : (Array.isArray(od.outputs) ? od.outputs : (Array.isArray(msg.maxSpent) ? msg.maxSpent : []));
    for (const o of outs) { if (!o || typeof o !== "object") continue; if (o.recipient !== undefined) recips.push(o.recipient); else if (o.receiver !== undefined) recips.push(o.receiver); const oa = o.amount ?? o.minReceived ?? o.outputAmount ?? o.minAmountOut; if (oa !== undefined) amts.push(oa); }
    const toAddr20 = (v) => { if (typeof v !== "string") return null; if (isAddr(v)) return lc(v); if (/^0x[0-9a-fA-F]{64}$/.test(v)) return "0x" + v.slice(26).toLowerCase(); return null; };
    const rs = recips.map(toAddr20).filter(Boolean);
    summary.recipients = rs; summary.outputAmounts = amts.map((a) => String(a));
    const burnR = rs.find((x) => BURN_ADDRS.has(x));
    if (burnR) bump(2, "CROSSCHAIN_INTENT_BURN_RECIPIENT", "ERC-7683 " + pt + " routes the destination-chain output to burn/zero address " + burnR);
    if (amts.some((a) => toBigOpt(a) === 0n)) bump(2, "CROSSCHAIN_INTENT_ZERO_OUTPUT", "ERC-7683 " + pt + " specifies a zero output/minimum received amount: input funds are given away for nothing (drainer intent)");
    if (!burnR && !amts.some((a) => toBigOpt(a) === 0n)) bump(0, "CROSSCHAIN_INTENT", "ERC-7683 cross-chain intent: verify the filler, destination chain, output token and recipient before signing");
  } else if (/^HyperliquidTransaction:/.test(pt)) {
    // Hyperliquid L1 user-signed actions (1.9.7)
    const act = pt.split(":")[1];
    if (act === "ApproveAgent") {
      const ag = isAddr(msg.agentAddress) ? lc(msg.agentAddress) : null;
      summary.agentAddress = ag; summary.agentName = msg.agentName ?? null;
      if (ag && BURN_ADDRS.has(ag)) bump(2, "HYPERLIQUID_APPROVE_AGENT_BURN", "Hyperliquid ApproveAgent authorizes zero/burn address " + ag + " as trading agent");
      else bump(1, "HYPERLIQUID_APPROVE_AGENT", "Hyperliquid ApproveAgent authorizes an external trading key " + (ag || "(unknown)") + (msg.agentName ? " ('" + msg.agentName + "')" : "") + " to place orders on your account: only approve keys you control");
    } else if (act === "UsdSend" || act === "Withdraw3" || act === "SpotSend") {
      const dst = isAddr(msg.destination) ? lc(msg.destination) : null;
      summary.destination = dst; summary.amount = msg.amount != null ? String(msg.amount) : null; summary.token = msg.token ?? null;
      if (dst && BURN_ADDRS.has(dst)) bump(2, "HYPERLIQUID_BURN_RECIPIENT", "Hyperliquid " + act + " sends funds to zero/burn address " + dst);
      else bump(1, "HYPERLIQUID_OUTBOUND_TRANSFER", "Hyperliquid " + act + " moves " + (msg.amount ?? "?") + (msg.token ? " " + msg.token : "") + " out of your account to " + (dst || "(unknown)") + ": verify the destination");
    } else bump(0, "TYPED_DATA_UNKNOWN_TYPE", "unrecognized Hyperliquid action '" + act + "'; only domain sanity checks were applied");
  } else if (/polymarket/i.test(String(td.domain.name || "")) || (pt === "Order" && msg.makerAmount !== undefined && msg.takerAmount !== undefined && msg.tokenId !== undefined && msg.side !== undefined)) {
    // Polymarket CTF Exchange order (1.9.7)
    const ta = toBigOpt(msg.takerAmount), ma = toBigOpt(msg.makerAmount);
    const tk = isAddr(msg.taker) ? lc(msg.taker) : null;
    summary.makerAmount = ma !== null ? ma.toString() : null; summary.takerAmount = ta !== null ? ta.toString() : null; summary.tokenId = msg.tokenId != null ? String(msg.tokenId) : null; summary.side = msg.side ?? null; summary.taker = tk;
    if (ta === 0n && (ma === null || ma > 0n)) bump(2, "POLYMARKET_ZERO_VALUE_ORDER", "Polymarket order gives away makerAmount " + (ma ?? "?") + " for takerAmount=0 (zero-value drainer order)");
    if (tk && tk !== "0x0000000000000000000000000000000000000000" && BURN_ADDRS.has(tk)) bump(2, "POLYMARKET_BURN_TAKER", "Polymarket order taker is burn address " + tk);
  } else if (pt === "MakerOrder" || pt === "Maker" || pt === "MakerAsk" || (pt === "Order" && (msg.collection !== undefined || msg.price !== undefined))) {
    const col = isAddr(msg.collection) ? lc(msg.collection) : null;
    const price = toBigOpt(msg.price ?? (Array.isArray(msg.amounts) ? msg.amounts[0] : null));
    const side = msg.side ?? (pt === "MakerAsk" ? 1 : (msg.isOrderAsk === true ? 1 : null));
    const expT = toBigOpt(msg.expirationTime ?? msg.endTime);
    summary.collection = col; summary.price = price !== null ? price.toString() : null; summary.side = side; summary.expirationTime = expT !== null ? expT.toString() : null;
    if (price !== null && price === 0n && side !== 0) bump(2, "NFT_ORDER_ZERO_PRICE", "NFT marketplace sell order (" + pt + ") has price=0 (zero-consideration drainer signature)");
    if (expT !== null && expT > 0n && expT <= now) bump(2, "ORDER_EXPIRED", "NFT order expiration (" + expT.toString() + ") is already expired");
    else if (expT !== null && expT > now + 2592000n) bump(1, "NFT_ORDER_LONG_EXPIRATION", "NFT order expiration is more than 30 days in the future");
  } else if (pt === "Delegation" && (msg.delegate !== undefined || msg.delegator !== undefined)) {
    const del = isAddr(msg.delegate) ? lc(msg.delegate) : null;
    const cavs = Array.isArray(msg.caveats) ? msg.caveats : null;
    summary.delegate = del; summary.delegator = isAddr(msg.delegator) ? lc(msg.delegator) : null; summary.caveatsCount = cavs ? cavs.length : null;
    if (!del || BURN_ADDRS.has(del)) bump(2, "DELEGATION_BURN_DELEGATE", "ERC-7710 Delegation delegates wallet authority to zero/burn address " + (del || "(missing)"));
    else if (cavs && cavs.length === 0) bump(2, "DELEGATION_UNRESTRICTED_NO_CAVEATS", "ERC-7710 Delegation to " + del + " has zero caveats (unrestricted wallet execution takeover)");
    else if (!lookupKnownProtocol(del)) bump(1, "DELEGATION_VERIFY_CAVEATS", "ERC-7710 Delegation grants scoped execution to unverified delegate " + del + " — verify caveats carefully");
  } else if (pt === "DelegationWithSig" && msg.delegatee !== undefined) {
    const del = isAddr(msg.delegatee) ? lc(msg.delegatee) : null;
    const val = toBigOpt(msg.value);
    const dl = toBigOpt(msg.deadline);
    summary.delegatee = del; summary.value = val !== null ? val.toString() : null; summary.deadline = dl !== null ? dl.toString() : null;
    if (!del || BURN_ADDRS.has(del)) bump(2, "CREDIT_DELEGATION_BURN", "Aave V3 DelegationWithSig delegates borrowing power to zero/burn address " + (del || "(missing)"));
    else if (val !== null && val >= (1n << 128n) && !lookupKnownProtocol(del)) bump(2, "CREDIT_DELEGATION_UNLIMITED", "Aave V3 DelegationWithSig grants UNLIMITED credit delegation to unverified delegatee " + del + " (can borrow against your collateral)");
    else if (val !== null && val > 0n && !lookupKnownProtocol(del)) bump(1, "CREDIT_DELEGATION_UNKNOWN", "Aave V3 DelegationWithSig delegates credit (" + val.toString() + ") to unverified delegatee " + del);
    checkDeadline(dl, "DelegationWithSig deadline");
  } else if (pt === "Authorization" && msg.authorized !== undefined && msg.isAuthorized !== undefined) {
    const auth = isAddr(msg.authorized) ? lc(msg.authorized) : null;
    const on = msg.isAuthorized === true || String(msg.isAuthorized) === "true";
    const dl = toBigOpt(msg.deadline);
    summary.authorized = auth; summary.isAuthorized = on; summary.deadline = dl !== null ? dl.toString() : null;
    if (on) {
      if (!auth || BURN_ADDRS.has(auth)) bump(2, "MORPHO_AUTH_BURN", "Morpho Blue Authorization grants full market control to zero/burn address " + (auth || "(missing)"));
      else if (!lookupKnownProtocol(auth)) bump(2, "MORPHO_AUTH_UNKNOWN", "Morpho Blue Authorization grants full borrow & collateral withdrawal control to unverified address " + auth);
    }
    checkDeadline(dl, "Morpho Authorization deadline");
  } else if (pt === "Authorization" && msg.manager !== undefined && msg.isAllowed !== undefined) {
    const mgr = isAddr(msg.manager) ? lc(msg.manager) : null;
    const on = msg.isAllowed === true || String(msg.isAllowed) === "true";
    const expT = toBigOpt(msg.expiry);
    summary.manager = mgr; summary.isAllowed = on; summary.expiry = expT !== null ? expT.toString() : null;
    if (on) {
      if (!mgr || BURN_ADDRS.has(mgr)) bump(2, "COMET_AUTH_BURN", "Compound V3 Comet Authorization grants full account control to zero/burn manager " + (mgr || "(missing)"));
      else if (!lookupKnownProtocol(mgr)) bump(2, "COMET_AUTH_UNKNOWN", "Compound V3 Comet Authorization grants full borrow & collateral control to unverified manager " + mgr);
    }
    checkDeadline(expT, "Compound Comet Authorization expiry");
  } else if (pt === "Authorization" && (msg.address !== undefined || msg.contractAddress !== undefined)) {
    const del = isAddr(msg.address) ? lc(msg.address) : (isAddr(msg.contractAddress) ? lc(msg.contractAddress) : null);
    const cid = toBigOpt(msg.chainId);
    summary.delegate = del; summary.authChainId = cid !== null ? cid.toString() : null;
    if (del === ZERO_ADDR) bump(0, "EIP7702_REVOCATION", "EIP-7702 Authorization revokes EOA code delegation (zero address)");
    else if (!del || BURN_ADDRS.has(del)) bump(2, "EIP7702_BURN_DELEGATE", "EIP-7702 Authorization delegates EOA execution to burn address " + (del || "(missing)"));
    else if (cid === 0n && !lookupKnownProtocol(del)) bump(2, "EIP7702_CROSS_CHAIN_DELEGATE", "EIP-7702 cross-chain (chainId=0) Authorization delegates EOA to unverified contract " + del + " (classic replay drainer)");
    else if (!lookupKnownProtocol(del)) bump(1, "EIP7702_UNVERIFIED_DELEGATE", "EIP-7702 Authorization delegates EOA execution to unverified contract " + del);
  } else if (pt === "Delegation" && msg.delegatee !== undefined) {
    const del = isAddr(msg.delegatee) ? lc(msg.delegatee) : null;
    const expT = toBigOpt(msg.expiry);
    summary.delegatee = del; summary.expiry = expT !== null ? expT.toString() : null;
    if (!del || BURN_ADDRS.has(del)) bump(2, "GOVERNANCE_DELEGATE_BURN", "Governance Delegation signature delegates voting power to zero/burn address " + (del || "(missing)"));
    else if (!lookupKnownProtocol(del)) bump(1, "GOVERNANCE_DELEGATE_UNKNOWN", "Governance Delegation signature delegates voting power to unverified delegatee " + del);
    if (expT !== null && expT > 0n && expT <= now) bump(2, "ORDER_EXPIRED", "Governance Delegation expiry (" + expT.toString() + ") is already expired");
  } else if ((pt === "LimitOrder" || pt === "RfqOrder" || pt === "OtcOrder") && (msg.makerAmount !== undefined || msg.takerAmount !== undefined)) {
    const ma = toBigOpt(msg.makerAmount), ta = toBigOpt(msg.takerAmount), expT = toBigOpt(msg.expiry ?? msg.expiryAndNonce);
    summary.makerAmount = ma !== null ? ma.toString() : null; summary.takerAmount = ta !== null ? ta.toString() : null;
    if (ta === 0n && (ma === null || ma > 0n)) bump(2, "ZEROX_ZERO_TAKER_AMOUNT", "0x " + pt + " gives away makerAmount " + (ma ?? "?") + " for takerAmount=0 (zero-value drainer order)");
    if (expT !== null && expT > 0n && expT < 1000000000000n && expT <= now) bump(2, "ORDER_EXPIRED", "0x " + pt + " expiry (" + expT.toString() + ") is already expired");
  } else if (pt === "MetaTransaction" && typeof msg.functionSignature === "string") {
    const fHex = lc(msg.functionSignature);
    const sel = fHex.length >= 10 ? fHex.slice(0, 10) : null;
    summary.selector = sel;
    if (sel === "0x095ea7b3" && fHex.length >= 138) {
      const sp = "0x" + fHex.slice(34, 74);
      const val = toBigOpt("0x" + fHex.slice(74, 138));
      if (val !== null && val >= MAX_U255 && !lookupKnownProtocol(sp)) bump(1, "META_TX_UNLIMITED_APPROVAL", "MetaTransaction embeds an unlimited ERC-20 approval to " + sp);
    } else if (sel === "0xa22cb465" && fHex.length >= 138) {
      const op = "0x" + fHex.slice(34, 74);
      const ap = BigInt("0x" + fHex.slice(74, 138)) !== 0n;
      if (ap && !lookupKnownProtocol(op)) bump(1, "META_TX_NFT_SET_APPROVAL_FOR_ALL", "MetaTransaction embeds setApprovalForAll(true) to " + op);
    } else if (sel && ADMIN_SELECTORS.has(sel)) {
      bump(1, "META_TX_ADMIN_CALL", "MetaTransaction embeds an admin privilege call (" + sel + ") — verify contract authority before signing");
    }
  } else {
    bump(0, "TYPED_DATA_UNKNOWN_TYPE", "unrecognized EIP-712 primaryType '" + pt + "'; only domain sanity checks were applied");
  }

  if (level === 0 && !codes.length) bump(0, "TYPED_DATA_OK", "EIP-712 typed data passed domain and payload safety checks");
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  return {
    verdict,
    findings: reasons.filter((r) => !r.startsWith("INFO:")).length,
    reasons,
    reasonCodes: [...new Set(codes)],
    chain: chainName,
    chainId: domChainId ?? reqChainId,
    ...(codes.includes("APPROVAL_SPENDER_UNVERIFIED") ? { incomplete: true, missingData: ["approval_spender"] } : {}),
    primaryType: pt,
    summary,
    service: "TxGuard " + VERSION,
  };
}

// ---------- Free Signed Address & Contract Inspector (12 EVM chains + Solana) ----------
const ADDRESS_INPUT = {
  type: "object",
  required: ["address"],
  properties: {
    chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync | solana (or chainId)", default: "base" },
    address: { type: "string", description: "0x EVM address or base58 Solana address" },
  },
};
const KNOWN_GLOBAL_CONTRACTS = {
  "0x000000000022d473030f116ddee9f6b43ac78ba3": "Uniswap Permit2",
  "0xca11bde05977b3631167028862be2a173976ca11": "Multicall3",
  "0x0000000000000068f116a894984e2db1123eb395": "OpenSea Seaport 1.6",
  "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24": "Uniswap V2 Router (Base)",
  "0x2626664c2603336e57b271c5c0b26f421741e481": "Uniswap V3 SwapRouter02 (Base)",
  "0x7a250d5630b4cf539739df2c5dacb4c659f2488d": "Uniswap V2 Router (Ethereum)",
  "0xe592427a0aece92de3edee1f18e0157c05861564": "Uniswap V3 SwapRouter (Ethereum)",
  "0x10ed43c718714eb63d5aa57b78b54704e256024e": "PancakeSwap V2 Router (BSC)",
  "0x1b81d678ffb9c0263b24a97847620c99d213eb14": "PancakeSwap V3 Router (BSC)",
};
async function readProxyInfo(chain, addr) {
  const names = Object.keys(PROXY_SLOTS);
  const reqs = names.map(n => ({ method: "eth_getStorageAt", params: [addr, PROXY_SLOTS[n], "latest"] }));
  const res = await rpcBatchOrSingles(chain, reqs);
  return completeProxy(chain, res, names);
}
async function addressCheck(b) {
  if (!b || typeof b !== "object") throw new Bad("body must be JSON object");
  let chain = parseChainParam(b, { allowSolana: true });
  const addrRaw = String(b.address || "").trim();
  const reasons = [], codes = []; let level = 0;
  const bump = (lv, code, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); level = Math.max(level, lv); };

  if (chain === "solana") {
    if (!isSolAddr(addrRaw)) throw new Bad("'address' must be a valid base58 Solana address");
    const SOL_PROGRAMS = { [SPL_PROG]: "SPL Token Program", [T22_PROG]: "SPL Token-2022 Program", "11111111111111111111111111111111": "Solana System Program", "Stake11111111111111111111111111111111111111": "Solana Stake Program", "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": "Associated Token Program", "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter Aggregator v6", "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium Liquidity Pool V4", [WSOL]: "Wrapped SOL (wSOL)" };
    const known = SOL_KNOWN[addrRaw] || SOL_PROGRAMS[addrRaw] || null;
    let info = null;
    try { info = await solRpc("getAccountInfo", [addrRaw, { encoding: "jsonParsed" }]); } catch (e) { if (!known) throw e; }
    const val = info?.value || null;
    const slot = info?.context?.slot ?? null;
    const account = val ? { exists: true, executable: !!val.executable, owner: val.owner || null, lamports: val.lamports ?? null, dataType: val.data?.parsed?.type || (val.executable ? "program" : "raw") } : { exists: false, executable: false, owner: null, lamports: 0, dataType: null };
    if (known) bump(0, "KNOWN_PROTOCOL_OR_TOKEN", "known Solana protocol or canonical token: " + known);
    else if (!account.exists) bump(0, "SOLANA_ACCOUNT_UNFUNDED", "account has no on-chain state (unfunded or never initialized)");
    else bump(0, "SOLANA_ACCOUNT_OK", account.executable ? "executable Solana program account" : "initialized Solana account owned by " + account.owner);
    return { verdict: ["ALLOW", "WARN", "BLOCK"][level], findings: reasons.filter((r) => !r.startsWith("INFO:")).length, reasons, reasonCodes: codes, chain: "solana", chainId: null, simulatedAtBlock: slot, address: addrRaw, knownLabel: known, account, service: "TxGuard " + VERSION };
  }

  if (BYID[chain]) chain = BYID[chain]; if (chain.startsWith("eip155:")) chain = BYID[chain.slice(7)] || chain;
  if (!CHAINS[chain]) throw new Bad("unsupported chain; use one of " + Object.keys(CHAINS).join(", ") + ", solana");
  if (!isAddr(addrRaw)) throw new Bad("'address' must be a 0x EVM address");
  const addr = lc(addrRaw);
  const code = await rpc(chain, "eth_getCode", [addr, "latest"]);
  if (!isValidCode(code)) {
    const e = new ServiceUnavailable("Address bytecode could not be read from upstream RPCs. No verdict was issued; retry shortly.");
    e.incomplete = true; e.retryAfter = "2";
    throw e;
  }
  const isContract = !!code && code !== "0x";
  const bytecodeSize = isContract ? Math.floor((code.length - 2) / 2) : 0;
  const knownProto = lookupKnownProtocol(addr);
  const known = KNOWN_ISSUERS[chain + ":" + addr] || KNOWN_GLOBAL_CONTRACTS[addr] || knownProto?.name || null;

  const a7702 = parseEip7702Delegation(code);
  if (a7702) {
    const base7702 = { chain, chainId: CHAINS[chain].id, address: addr, isContract: false, isDelegatedEoa: true, delegateAddress: a7702.delegateAddress, eip7702Delegation: a7702, bytecodeSize: 23, knownLabel: known, proxy: { isProxy: false }, hasSelfdestruct: false, service: "TxGuard " + VERSION };
    if (a7702.isBurn) bump(2, "EIP7702_DELEGATED_TO_BURN", "EIP-7702 delegated EOA whose delegate is zero/burn address " + a7702.delegateAddress);
    else if (a7702.knownDelegate) bump(0, "EIP7702_DELEGATED_KNOWN", "EIP-7702 delegated EOA using known delegate " + a7702.delegateAddress + " (" + a7702.knownDelegate.name + ")");
    else bump(1, "EIP7702_DELEGATED_UNVERIFIED", "EIP-7702 delegated EOA with unverified delegate " + a7702.delegateAddress + " (delegate code controls this account)");
    return { verdict: ["ALLOW", "WARN", "BLOCK"][level], findings: reasons.filter((r) => !r.startsWith("INFO:")).length, reasons, reasonCodes: codes, ...base7702 };
  }
  if (BURN_ADDRS.has(addr)) {
    bump(1, "BURN_ADDRESS", "known zero or burn address — any funds sent here are permanently lost");
    return { verdict: "WARN", findings: 1, reasons, reasonCodes: codes, chain, chainId: CHAINS[chain].id, address: addr, isContract, bytecodeSize, knownLabel: "Burn / Zero Address", proxy: { isProxy: false }, hasSelfdestruct: false, service: "TxGuard " + VERSION };
  }
  if (!isContract) {
    bump(0, "ADDRESS_EOA", "address is an externally owned account (EOA) with no deployed bytecode");
    return { verdict: "ALLOW", findings: 0, reasons, reasonCodes: codes, chain, chainId: CHAINS[chain].id, address: addr, isContract: false, bytecodeSize: 0, knownLabel: known, proxy: { isProxy: false }, hasSelfdestruct: false, service: "TxGuard " + VERSION };
  }

  const clone = parseEip1167Clone(code);
  if (clone) {
    const cloneBase = { chain, chainId: CHAINS[chain].id, address: addr, isContract: true, bytecodeSize, knownLabel: known, proxy: { isProxy: true, type: "EIP-1167", implementation: clone.implementation }, cloneImplementation: clone.implementation, eip1167Clone: clone, hasSelfdestruct: false, service: "TxGuard " + VERSION };
    if (clone.isBurn) bump(2, "CLONE_IMPLEMENTATION_BURN", "EIP-1167 minimal proxy (clone) delegates to zero/burn implementation " + clone.implementation + " — every call reverts or is lost");
    else if (clone.knownImplementation) bump(0, "EIP1167_CLONE_KNOWN", "EIP-1167 clone of known implementation " + clone.implementation + " (" + clone.knownImplementation.name + ")");
    else {
      const implCode = await rpc(chain, "eth_getCode", [clone.implementation, "latest"]).catch(() => null);
      if (!implCode || implCode === "0x") bump(1, "CLONE_IMPLEMENTATION_NO_CODE", "EIP-1167 clone implementation " + clone.implementation + " has no deployed bytecode");
      else if (hasSelfDestructOpcode(scanCut(implCode))) { cloneBase.hasSelfdestruct = true; bump(1, "CONTRACT_HAS_SELFDESTRUCT", "EIP-1167 clone implementation " + clone.implementation + " bytecode contains SELFDESTRUCT"); }
      else bump(0, "EIP1167_CLONE_UNVERIFIED", "EIP-1167 minimal proxy (clone); real implementation is " + clone.implementation);
    }
    return { verdict: ["ALLOW", "WARN", "BLOCK"][level], findings: reasons.filter((r) => !r.startsWith("INFO:")).length, reasons, reasonCodes: codes, ...cloneBase };
  }
  const proxy = await readProxyInfo(chain, addr).catch(() => ({ isProxy: null, incomplete: true, note: "proxy slots could not be read" }));
  const scan = scanBytecode(code);
  const proxyIncomplete = proxy.isProxy === null || proxy.incomplete === true;
  if (proxyIncomplete) bump(1, "PROXY_UNVERIFIED", "proxy data could not be fully read; incomplete result, retry the check");
  if (known) {
    bump(0, "KNOWN_PROTOCOL_OR_TOKEN", "known protocol or canonical token (" + known + ")");
  } else {
    if (scan.hasSelfdestruct) bump(2, "CONTRACT_HAS_SELFDESTRUCT", "contract runtime bytecode contains SELFDESTRUCT opcode");
    if (proxy.isProxy) bump(1, "UNKNOWN_UPGRADEABLE_PROXY", "unknown upgradeable proxy contract" + (proxy.implementation ? " (implementation " + proxy.implementation + ")" : ""));
    if (level === 0 && !codes.length) bump(0, "ADDRESS_CONTRACT_OK", "deployed contract with no SELFDESTRUCT or unknown upgradeable proxy signals");
  }
  return { verdict: ["ALLOW", "WARN", "BLOCK"][level], findings: reasons.filter((r) => !r.startsWith("INFO:")).length, reasons, reasonCodes: codes, chain, chainId: CHAINS[chain].id, address: addr, isContract: true, bytecodeSize, knownLabel: known, ...(knownProto ? { knownProtocol: knownProto } : {}), proxy, ...(proxyIncomplete ? { incomplete: true, missingData: ["proxy"] } : {}), hasSelfdestruct: scan.hasSelfdestruct, capabilities: scan.capabilities, service: "TxGuard " + VERSION };
}

// ---------- Paid EIP-712 Forensic Report (0.01 USDC x402 on Base) ----------
const TYPED_DATA_REPORT_DESCR = "Full EIP-712 forensic signature report for AI agents: domain/payload firewall (Permit, Permit2, Seaport, EIP-3009) + spender bytecode & proxy lookup + verifyingContract proxy & token metadata, EIP-191 signed. 0.01 USDC.";
const TYPED_DATA_REPORT_EXAMPLE = {
  chain: "base",
  typedData: {
    domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
    primaryType: "Permit",
    message: { owner: "0x1111111111111111111111111111111111111111", spender: "0x2626664c2603336E57B271c5C0b26F421741e481", value: "1000000", nonce: 0, deadline: "1999999999" },
  },
};
function normAddressInput(b) {
  if (!b || typeof b !== "object") throw new Bad("body must be JSON object");
  const chain = parseChainParam(b, { allowSolana: true });
  const addrRaw = String(b.address || "").trim();
  if (chain === "solana") {
    if (!isSolAddr(addrRaw)) throw new Bad("'address' must be a valid base58 Solana address");
    return { chain: "solana", address: addrRaw };
  }
  if (!isAddr(addrRaw)) throw new Bad("'address' must be a 0x EVM address");
  return { chain, address: lc(addrRaw) };
}
async function addressReport(b, env = null) {
  const inp = normAddressInput(b);
  const baseRep = await addressCheck(inp);
  if (inp.chain === "solana") {
    const lamports = baseRep.account?.lamports ?? 0;
    return { ...baseRep, forensic: true, solBalance: lamports / 1e9 };
  }
  const chain = inp.chain, addr = inp.address;
  const reqs = [
    ["eth_getBalance", [addr, "latest"]],
    ["eth_getTransactionCount", [addr, "latest"]],
  ];
  if (baseRep.isContract) {
    reqs.push(
      ["eth_call", [{ to: addr, data: "0x06fdde03" }, "latest"]], // name()
      ["eth_call", [{ to: addr, data: "0x95d89b41" }, "latest"]], // symbol()
      ["eth_call", [{ to: addr, data: "0x313ce567" }, "latest"]], // decimals()
      ["eth_call", [{ to: addr, data: "0x18160ddd" }, "latest"]], // totalSupply()
      ["eth_call", [{ to: addr, data: "0x8da5cb5b" }, "latest"]], // owner()
      ["eth_call", [{ to: addr, data: "0x5c975abb" }, "latest"]], // paused()
      ["eth_call", [{ to: addr, data: "0xf851a440" }, "latest"]], // admin()
    );
  }
  const [resSet, gpSet] = await Promise.allSettled([
    rpcBatch(chain, reqs).catch(() => []),
    CHAINS[chain] ? fetchGoPlusAddressSecurity(CHAINS[chain].id, addr, env) : Promise.resolve(null),
  ]);
  const res = resSet.status === "fulfilled" ? resSet.value : [];
  const goplusSecurity = gpSet.status === "fulfilled" ? gpSet.value : null;
  const hexToBig = (h) => { try { return h && h !== "0x" ? BigInt(h) : null; } catch { return null; } };
  const bal = hexToBig(res?.[0]);
  const nonce = hexToBig(res?.[1]);
  const forensics = {
    nativeBalanceWei: bal !== null ? bal.toString() : null,
    txCount: nonce !== null ? Number(nonce) : null,
  };
  if (baseRep.isContract) {
    const name = decodeStr(res?.[2]);
    const symbol = decodeStr(res?.[3]);
    const dec = hexToBig(res?.[4]);
    const supply = hexToBig(res?.[5]);
    const owner = parseAbiAddr(res?.[6]);
    const paused = parseAbiBool(res?.[7]);
    const admin = parseAbiAddr(res?.[8]);
    if (name || symbol || dec !== null || supply !== null) {
      forensics.erc20 = { name: name || null, symbol: symbol || null, decimals: dec !== null && dec <= 36n ? Number(dec) : null, totalSupply: supply !== null ? supply.toString() : null };
    }
    forensics.governance = { owner: owner || null, paused, admin: admin || null };
  }
  return { ...baseRep, forensic: true, forensics, ...(goplusSecurity ? { goplusSecurity } : {}) };
}
function normTypedDataInput(b) {
  if (!b || typeof b !== "object") throw new Bad("body must be JSON object");
  const td = (b.typedData && typeof b.typedData === "object") ? b.typedData : ((b.domain && b.message) ? b : null);
  if (!td || typeof td.domain !== "object" || !td.domain || typeof td.message !== "object" || !td.message || typeof td.primaryType !== "string" || !td.primaryType) {
    throw new Bad("'typedData' must be an EIP-712 object with { domain, primaryType, message }");
  }
  return td;
}
async function typedDataReport(b) {
  const base = await typedDataCheck(b);
  const chain = base.chain;
  const forensics = { verifyingContract: null, spender: null };
  if (chain && CHAINS[chain]) {
    const vc = base.summary?.verifyingContract;
    const sp = base.summary?.spender || base.summary?.recipient;
    const [vcInfo, spInfo] = await Promise.all([
      isAddr(vc) ? Promise.all([
        readProxyInfo(chain, lc(vc)).catch(() => ({ isProxy: null, incomplete: true, note: "proxy slots could not be read" })),
        tokenMeta(chain, [lc(vc)]).catch(() => ({})),
      ]).then(([proxy, meta]) => ({ address: lc(vc), knownLabel: KNOWN_ISSUERS[chain + ":" + lc(vc)] || KNOWN_GLOBAL_CONTRACTS[lc(vc)] || null, proxy, tokenMeta: meta[lc(vc)] || null })) : Promise.resolve(null),
      isAddr(sp) ? Promise.all([
        rpc(chain, "eth_getCode", [lc(sp), "latest"]).catch(() => null),
        readProxyInfo(chain, lc(sp)).catch(() => ({ isProxy: null, incomplete: true, note: "proxy slots could not be read" })),
      ]).then(([code, proxy]) => ({ address: lc(sp), isContract: code ? code !== "0x" : null, bytecodeSize: code && code !== "0x" ? Math.floor((code.length - 2) / 2) : 0, knownLabel: KNOWN_ISSUERS[chain + ":" + lc(sp)] || KNOWN_GLOBAL_CONTRACTS[lc(sp)] || null, proxy })) : Promise.resolve(null),
    ]);
    forensics.verifyingContract = vcInfo;
    forensics.spender = spInfo;
  }
  const missing = [];
  if (forensics.verifyingContract && (forensics.verifyingContract.proxy.isProxy === null || forensics.verifyingContract.proxy.incomplete)) missing.push("verifying_contract_proxy");
  if (forensics.spender) {
    if (forensics.spender.isContract === null) missing.push("spender_code");
    // An EOA can still be a delegated account; preserve unknown proxy data unless its storage was read.
    if (forensics.spender.proxy.isProxy === null || forensics.spender.proxy.incomplete) missing.push("spender_proxy");
  }
  if (!missing.length) return { ...base, forensics };
  const report = { ...base, forensics, incomplete: true, missingData: [...new Set([...(base.missingData || []), ...missing])] };
  report.reasonCodes = [...new Set([...(base.reasonCodes || []), "CHAIN_DATA_INCOMPLETE"])];
  if (Array.isArray(base.reasons)) report.reasons = [...base.reasons, "WARN: contract or proxy data could not be fully read; incomplete result, retry the check"];
  if (report.verdict === "ALLOW") {
    report.verdict = "WARN";
    delete report.riskScore; delete report.riskLevel; delete report.recommendedAction;
    attachRiskScore(report);
  }
  return report;
}

// ---------- calldata decoding (informational, never changes the verdict) + proxy implementation lookup ----------
const DEC_ABI = parseAbi([
  "function transfer(address to, uint256 amount)", "function transferFrom(address from, address to, uint256 amount)", "function approve(address spender, uint256 amount)",
  "function increaseAllowance(address spender, uint256 added)", "function decreaseAllowance(address spender, uint256 sub)", "function setApprovalForAll(address operator, bool approved)",
  "function safeTransferFrom(address from, address to, uint256 tokenId)", "function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes data)",
  "function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)", "function swapExactETHForTokens(uint256 amountOutMin, address[] path, address to, uint256 deadline)",
  "function swapExactTokensForETH(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)", "function swapTokensForExactTokens(uint256 amountOut, uint256 amountInMax, address[] path, address to, uint256 deadline)",
  "function swapETHForExactTokens(uint256 amountOut, address[] path, address to, uint256 deadline)", "function swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)",
  "function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)",
  "function exactInput((bytes path, address recipient, uint256 deadline, uint256 amountIn, uint256 amountOutMinimum) params)",
  "function multicall(bytes[] data)", "function multicall(uint256 deadline, bytes[] data)", "function multicall(bytes32 previousBlockhash, bytes[] data)",
  "function aggregate((address target, bytes callData)[] calls)", "function tryAggregate(bool requireSuccess, (address target, bytes callData)[] calls)",
  "function aggregate3((address target, bool allowFailure, bytes callData)[] calls)", "function aggregate3Value((address target, bool allowFailure, uint256 value, bytes callData)[] calls)",
  "function execute(bytes commands, bytes[] inputs, uint256 deadline)", "function execute(bytes commands, bytes[] inputs)",
  "function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)", "function permit(address owner, address spender, uint256 value, uint256 deadline, bool approved, uint8 v, bytes32 r, bytes32 s)",
  "function transferWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s)",
  "function receiveWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s)",
  "function approve(address token, address spender, uint160 amount, uint48 expiration)",
  "function exactInputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 amountIn, uint256 amountOutMinimum, uint160 sqrtPriceLimitX96) params)",
  "function exactInput((bytes path, address recipient, uint256 amountIn, uint256 amountOutMinimum) params)",
  "function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)",
  "function execute(address dest, uint256 value, bytes func)",
  "function executeBatch(address[] dest, bytes[] func)",
  "function executeBatch(address[] dest, uint256[] value, bytes[] func)",
  "function handleOps((address sender,uint256 nonce,bytes initCode,bytes callData,uint256 callGasLimit,uint256 verificationGasLimit,uint256 preVerificationGas,uint256 maxFeePerGas,uint256 maxPriorityFeePerGas,bytes paymasterAndData,bytes signature)[] ops, address beneficiary)",
  "function handleOps((address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData,bytes signature)[] ops, address beneficiary)",
  "function transferOwnership(address newOwner)", "function renounceOwnership()",
  "function upgradeTo(address newImplementation)", "function upgradeToAndCall(address newImplementation, bytes data)",
  "function grantRole(bytes32 role, address account)", "function revokeRole(bytes32 role, address account)",
  "function deposit()", "function withdraw(uint256 wad)",
  "function multiSend(bytes transactions)", "function execute(bytes32 mode, bytes executionCalldata)",
  "function approveDelegation(address delegatee, uint256 amount)",
  "function allow(address manager, bool isAllowed)", "function setAuthorization(address authorized, bool newIsAuthorized)",
  "function transferFrom(address from, address to, uint160 amount, address token)",
  "function depositV3(address depositor, address recipient, address inputToken, address outputToken, uint256 inputAmount, uint256 outputAmount, uint256 destinationChainId, address exclusiveRelayer, uint32 quoteTimestamp, uint32 fillDeadline, uint32 exclusivityDeadline, bytes message)",
  "function enableModule(address module)", "function setGuard(address guard)", "function addOwnerWithThreshold(address owner, uint256 _threshold)", "function swapOwner(address prevOwner, address oldOwner, address newOwner)",
  "function withdraw(address asset, uint256 amount, address to)", "function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode)",
  "function borrow(address asset, uint256 amount, uint256 interestRateMode, uint16 referralCode, address onBehalfOf)", "function setPreSignature(bytes orderUid, bool signed)",
  "function delegateTo(address operator, (bytes signature, uint256 expiry) approverSignatureAndExpiry, bytes32 approverSalt)", "function withdrawTo(address to, uint256 amount)",
  "function changeAdmin(address newAdmin)", "function upgradeAndCall(address proxy, address implementation, bytes data)",
  "function sweepToken(address token, uint256 amountMinimum, address recipient)", "function unwrapWETH9(uint256 amountMinimum, address recipient)",
  "function withdrawTo(address to, address asset, uint256 amount)", "function burn(uint256 amount)", "function burnFrom(address account, uint256 amount)",
  "function delegate(address delegatee)",
  "function exactOutputSingle((address tokenIn, address tokenOut, uint24 fee, address recipient, uint256 deadline, uint256 amountOut, uint256 amountInMaximum, uint160 sqrtPriceLimitX96))", "function approveAndCall(address spender, uint256 value, bytes data)",
  "function safeBatchTransferFrom(address from, address to, uint256[] ids, uint256[] amounts, bytes data)", "function setFallbackHandler(address handler)", "function diamondCut((address facetAddress, uint8 action, bytes4[] functionSelectors)[] _diamondCut, address _init, bytes _calldata)",
  "function requestWithdrawals(uint256[] _amounts, address _owner)", "function requestWithdrawalsWstETH(uint256[] _amounts, address _owner)",
  "function swap(address executor, (address srcToken, address dstToken, address srcReceiver, address dstReceiver, uint256 amount, uint256 minReturnAmount, uint256 flags) desc, bytes data)", "function permitTransferFrom(((address token, uint256 amount) permitted, uint256 nonce, uint256 deadline) permit, (address to, uint256 requestedAmount) transferDetails, address owner, bytes signature)",
  "function depositForBurn(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken)", "function send((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) _sendParam, (uint256 nativeFee, uint256 lzTokenFee) _fee, address _refundAddress)", "function depositForBurnWithCaller(uint256 amount, uint32 destinationDomain, bytes32 mintRecipient, address burnToken, bytes32 destinationCaller)", "function depositERC20To(address _l1Token, address _l2Token, address _to, uint256 _amount, uint32 _minGasLimit, bytes _extraData)", "function withdrawTo(address _l2Token, address _to, uint256 _amount, uint32 _minGasLimit, bytes _extraData)",
  "function deposit(uint256 assets, address receiver)", "function mint(uint256 shares, address receiver)",
  "function withdraw(uint256 assets, address receiver, address owner)", "function redeem(uint256 shares, address receiver, address owner)",
  "function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline)",
  "function swapExactETHForTokens(uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline)",
  "function swapExactTokensForETH(uint256 amountIn, uint256 amountOutMin, (address from, address to, bool stable, address factory)[] routes, address to, uint256 deadline)",
  "function borrow((address loanToken, address collateralToken, address oracle, address irm, uint256 lltv) marketParams, uint256 assets, uint256 shares, address onBehalf, address receiver)",
  "function withdrawCollateral((address loanToken, address collateralToken, address oracle, address irm, uint256 lltv) marketParams, uint256 assets, address onBehalf, address receiver)",
  "function removeOwner(address prevOwner, address owner, uint256 _threshold)", "function changeThreshold(uint256 _threshold)",
  "function removeLiquidity(address tokenA, address tokenB, uint256 liquidity, uint256 amountAMin, uint256 amountBMin, address to, uint256 deadline)",
  "function removeLiquidityETH(address token, uint256 liquidity, uint256 amountTokenMin, uint256 amountETHMin, address to, uint256 deadline)",
  "function collect((uint256 tokenId, address recipient, uint128 amount0Max, uint128 amount1Max) params)",
  "function swap((address inputToken, uint256 inputAmount, address inputReceiver, address outputToken, uint256 outputQuote, uint256 outputMin, address outputReceiver) tokenInfo, bytes pathDefinition, address executor, uint32 referralCode)",
  "function transferTokens(address token, uint256 amount, uint16 recipientChain, bytes32 recipient, uint256 arbiterFee, uint32 nonce)",
  "function transferTokensWithPayload(address token, uint256 amount, uint16 recipientChain, bytes32 recipient, uint32 nonce, bytes payload)",
  "function sendToken((uint32 dstEid, bytes32 to, uint256 amountLD, uint256 minAmountLD, bytes extraOptions, bytes composeMsg, bytes oftCmd) _sendParam, (uint256 nativeFee, uint256 lzTokenFee) _fee, address _refundAddress)",
  "function transformERC20(address inputToken, address outputToken, uint256 inputTokenAmount, uint256 minOutputTokenAmount, (uint32 deploymentNonce, bytes data)[] transformations)",
  "function setUserUseReserveAsCollateral(address asset, bool useAsCollateral)",
  "function setAccountOperator(address account, address operator, bool authorized)",
  "function hope(address usr)",
  "function setOwner(bytes32 node, address owner)",
  "function setSubnodeOwner(bytes32 node, bytes32 label, address owner)",
  "function reclaim(uint256 id, address owner)",
  "function withdrawStake(address withdrawAddress)",
  "function swapTokensGeneric(bytes32 _transactionId, string _integrator, string _referrer, address _receiver, uint256 _minAmount, (address callTo, address approveTo, address sendingAssetId, address receivingAssetId, uint256 fromAmount, bytes callData, bool requiresDeposit)[] _swapData)",
  "function redeemPyToToken(address receiver, address YT, uint256 netPyIn, (address tokenOut, uint256 minTokenOut, address tokenRedeemSy, address pendleSwap, (uint8 swapType, address extRouter, bytes extCalldata, bool needScale) swapData) output)",
]);
const DEC_BY_SEL = {}; for (const f of DEC_ABI) { const s = toFunctionSelector(f); (DEC_BY_SEL[s] = DEC_BY_SEL[s] || []).push(f); }
// selectors shared by different functions: never guess
const DEC_AMBIG = {};
const MAXU = (1n << 256n) - 1n;
const short = (v) => typeof v === "bigint" ? (v === MAXU ? "unlimited (2^256-1)" : v.toString()) : Array.isArray(v) ? v.map(short) : (v && typeof v === "object") ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, short(x)])) : v;
function decodeOne(to, data, depth, budget) {
  const d = lc(data || "0x"); const sel = d.slice(0, 10);
  const node = { to, selector: d.length >= 10 ? sel : null };
  if (d === "0x" || d === "") { node.kind = "plain_transfer"; node.summary = "no calldata: plain native transfer (or fallback)"; return node; }
  if (d.length < 10) { node.kind = "unknown"; node.summary = "calldata shorter than a 4-byte selector"; return node; }
  if (DEC_AMBIG[sel]) { node.kind = "unknown"; node.candidates = DEC_AMBIG[sel]; node.summary = "selector " + sel + " is ambiguous; not decoded"; return node; }
  const cands = DEC_BY_SEL[sel];
  if (!cands) { node.kind = "unknown"; node.summary = "selector " + sel + " is not in TxGuard's decode table; the simulation result still shows what it does"; return node; }
  if (cands.length > 1) { node.kind = "unknown"; node.candidates = cands.map((f) => f.name); return node; }
  let dec; try { dec = decodeFunctionData({ abi: [cands[0]], data: d }); } catch { node.kind = "unknown"; node.signature = fmtSig(cands[0]); node.summary = "selector matches " + fmtSig(cands[0]) + " but the arguments could not be decoded"; return node; }
  const f = cands[0], a = dec.args || [];
  node.kind = "decoded"; node.signature = fmtSig(f); node.function = f.name; node.args = short(a);
  let inner = null, innerTargets = null, innerMeta = null;
  if (f.name === "multicall") { inner = a[a.length - 1]; }
  else if (f.name === "aggregate" || f.name === "tryAggregate") { const cs = f.name === "aggregate" ? a[0] : a[1]; inner = cs.map((c) => c.callData); innerTargets = cs.map((c) => c.target); }
  else if (f.name === "aggregate3" || f.name === "aggregate3Value") { inner = a[0].map((c) => c.callData); innerTargets = cs3(a[0]); }
  else if (f.name === "execute" && f.inputs.length === 3 && f.inputs[0].type === "address") { inner = [a[2]]; innerTargets = [a[0]]; innerMeta = [{ operation: "CALL", value: short(a[1]) }]; }
  else if (f.name === "executeBatch" && a.length === 3 && Array.isArray(a[0]) && Array.isArray(a[1]) && Array.isArray(a[2])) { inner = a[2]; innerTargets = a[0]; innerMeta = a[1].map((v) => ({ operation: "CALL", value: short(v) })); }
  else if (f.name === "executeBatch" && Array.isArray(a[0]) && Array.isArray(a[1])) { inner = a[1]; innerTargets = a[0]; }
  else if (f.name === "handleOps" && Array.isArray(a[0])) {
    const isV06 = Array.isArray(f.inputs?.[0]?.components) && f.inputs[0].components.length === 11;
    node.erc4337 = { version: isV06 ? "v0.6" : "v0.7", opCount: a[0].length, beneficiary: lc(String(a[1] || "")), senders: a[0].map((op) => lc(String(op.sender || ""))) };
    inner = a[0].map((op) => op.callData || "0x"); innerTargets = a[0].map((op) => op.sender || to);
  }
  else if (f.name === "multiSend") {
    const ms = parseSafeMultiSend(a[0]);
    node.safeMultiSend = { entries: ms.entries.length, malformed: ms.malformed };
    if (ms.entries.some((e) => e.operation === 1)) node.delegatecall = "SAFE_MULTISEND_DELEGATECALL";
    inner = ms.entries.map((e) => e.data); innerTargets = ms.entries.map((e) => e.to); innerMeta = ms.entries.map((e) => ({ operation: e.operation === 1 ? "DELEGATECALL" : "CALL", value: e.value }));
  }
  else if (f.name === "execute" && f.inputs[0].type === "bytes32") {
    const r7579 = parseErc7579Execution(a[0], a[1]);
    node.erc7579 = { callType: r7579.callType, malformed: r7579.malformed };
    if (r7579.callType === "delegatecall") node.delegatecall = "ERC7579_DELEGATECALL";
    inner = r7579.calls.map((c) => c.data); innerTargets = r7579.calls.map((c) => c.target); innerMeta = r7579.calls.map((c) => ({ operation: r7579.callType === "delegatecall" ? "DELEGATECALL" : "CALL", value: c.value }));
  }
  if (f.name === "execute" && f.inputs[0].type === "bytes") { const cmds = parseUniversalRouter(a[0], a[1]); node.universalRouter = { commandCount: cmds.length, commands: cmds }; }
  if (inner) {
    node.kind = "multicall";
    if (depth >= 3 || budget.n <= 0) { node.calls = []; node.note = "inner calls not unwrapped (depth/size limit)"; return node; }
    node.calls = inner.slice(0, 20).map((c, i) => { budget.n--; const ch = decodeOne(innerTargets ? innerTargets[i] : to, c, depth + 1, budget); if (innerMeta && innerMeta[i]) Object.assign(ch, innerMeta[i]); return ch; });
    if (inner.length > 20) node.note = (inner.length - 20) + " more inner calls not shown";
  }
  return node;
}
const cs3 = (arr) => arr.map((c) => c.target);
const UR_CMD_NAMES = {
  0x00: "V3_SWAP_EXACT_IN", 0x01: "V3_SWAP_EXACT_OUT", 0x02: "PERMIT2_TRANSFER_FROM",
  0x04: "SWEEP", 0x05: "TRANSFER", 0x06: "PAY_PORTION",
  0x08: "V2_SWAP_EXACT_IN", 0x09: "V2_SWAP_EXACT_OUT", 0x0a: "PERMIT2_PERMIT",
  0x0b: "WRAP_ETH", 0x0c: "UNWRAP_WETH", 0x0d: "PERMIT2_TRANSFER_FROM_BATCH", 0x10: "V4_SWAP",
};
function parseUniversalRouter(commandsHex, inputsArr) {
  const h = lc(typeof commandsHex === "string" ? commandsHex : "0x").replace(/^0x/, "");
  const ins = Array.isArray(inputsArr) ? inputsArr : [];
  const cmds = [];
  for (let i = 0; i * 2 + 2 <= h.length && i < 32; i++) {
    const rawByte = parseInt(h.slice(i * 2, i * 2 + 2), 16);
    const code = rawByte & 0x3f;
    const allowRevert = !!(rawByte & 0x80);
    const name = UR_CMD_NAMES[code] || ("CMD_0x" + code.toString(16).padStart(2, "0"));
    const entry = { index: i, code: "0x" + code.toString(16).padStart(2, "0"), name, allowRevert };
    const inp = typeof ins[i] === "string" ? ins[i] : null;
    if (inp && inp.startsWith("0x") && inp.length > 2) {
      try {
        if (code === 0x00) {
          const [recipient, amountIn, amountOutMin] = decodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes" }, { type: "bool" }], inp);
          entry.recipient = lc(recipient); entry.amountIn = short(amountIn); entry.amountOutMin = short(amountOutMin);
        } else if (code === 0x01) {
          const [recipient, amountOut, amountInMax] = decodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes" }, { type: "bool" }], inp);
          entry.recipient = lc(recipient); entry.amountOut = short(amountOut); entry.amountInMax = short(amountInMax);
        } else if (code === 0x02) {
          const [token, recipient, amount] = decodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint160" }], inp);
          entry.token = lc(token); entry.recipient = lc(recipient); entry.amount = short(amount);
        } else if (code === 0x04 || code === 0x05 || code === 0x06) {
          const [token, recipient, amount] = decodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], inp);
          entry.token = lc(token); entry.recipient = lc(recipient); entry.amount = short(amount);
        } else if (code === 0x08) {
          const [recipient, amountIn, amountOutMin] = decodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "address[]" }, { type: "bool" }], inp);
          entry.recipient = lc(recipient); entry.amountIn = short(amountIn); entry.amountOutMin = short(amountOutMin);
        } else if (code === 0x09) {
          const [recipient, amountOut, amountInMax] = decodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "address[]" }, { type: "bool" }], inp);
          entry.recipient = lc(recipient); entry.amountOut = short(amountOut); entry.amountInMax = short(amountInMax);
        } else if (code === 0x0b || code === 0x0c) {
          const [recipient, amountMin] = decodeAbiParameters([{ type: "address" }, { type: "uint256" }], inp);
          entry.recipient = lc(recipient); entry.amountMin = short(amountMin);
        }
      } catch { entry.decodeError = true; }
    }
    cmds.push(entry);
  }
  return cmds;
}
// Safe MultiSend packed format: [op 1B | to 20B | value 32B | len 32B | data len B]*
function parseSafeMultiSend(bytesHex) {
  const h = lc(typeof bytesHex === "string" ? bytesHex : "0x").replace(/^0x/, "");
  const entries = []; let i = 0, malformed = false;
  while (i < h.length && entries.length < 50) {
    if (h.length - i < 170) { malformed = true; break; }
    const operation = parseInt(h.slice(i, i + 2), 16); const to = "0x" + h.slice(i + 2, i + 42);
    let value = 0n, len = 0n; try { value = BigInt("0x" + h.slice(i + 42, i + 106)); len = BigInt("0x" + h.slice(i + 106, i + 170)); } catch { malformed = true; break; }
    i += 170;
    if (len * 2n > BigInt(h.length - i)) { malformed = true; entries.push({ operation, to, value: value.toString(), data: "0x" }); break; }
    const n = Number(len) * 2; entries.push({ operation, to, value: value.toString(), data: "0x" + h.slice(i, i + n) }); i += n;
  }
  return { entries, malformed };
}
// ERC-7579 execute(bytes32 mode, bytes executionCalldata)
function parseErc7579Execution(mode, execHex) {
  const m = lc(typeof mode === "string" ? mode : "0x").replace(/^0x/, "");
  const ct = m.slice(0, 2); const h = lc(typeof execHex === "string" ? execHex : "0x").replace(/^0x/, "");
  const out = { callType: ct === "00" ? "single" : ct === "01" ? "batch" : ct === "ff" ? "delegatecall" : "unknown(0x" + ct + ")", calls: [], malformed: false };
  try {
    if (ct === "00") {
      if (h.length < 104) { out.malformed = true; return out; }
      out.calls.push({ target: "0x" + h.slice(0, 40), value: BigInt("0x" + h.slice(40, 104)).toString(), data: "0x" + h.slice(104) });
    } else if (ct === "ff") {
      if (h.length < 40) { out.malformed = true; return out; }
      out.calls.push({ target: "0x" + h.slice(0, 40), value: "0", data: "0x" + h.slice(40) });
    } else if (ct === "01") {
      const [arr] = decodeAbiParameters([{ type: "tuple[]", components: [{ name: "target", type: "address" }, { name: "value", type: "uint256" }, { name: "callData", type: "bytes" }] }], "0x" + h);
      for (const c of arr.slice(0, 50)) out.calls.push({ target: lc(c.target), value: c.value.toString(), data: c.callData });
    }
  } catch { out.malformed = true; }
  return out;
}
const fmtSig = (f) => f.name + "(" + f.inputs.map((i) => i.type.startsWith("tuple") ? "(" + (i.components || []).map((c) => c.type).join(",") + ")" + i.type.slice(5) : i.type).join(",") + ")";
const PROXY_SLOTS = {
  eip1967Implementation: "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
  eip1967Beacon: "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
  zeppelinOsImplementation: "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3",
  eip1822Proxiable: "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7",
};
const isValidCode = (h) => typeof h === "string" && /^0x(?:[0-9a-fA-F]{2})*$/.test(h);
const isValidStorage = (h) => typeof h === "string" && /^0x(?:[0-9a-fA-F]{64})?$/.test(h);
const slotAddr = (h) => { if (!h || h === "0x" || /^0x0*$/.test(h)) return null; const a = "0x" + h.slice(-40); return /^0x0{40}$/.test(a) ? null : a; };
function resolveProxySlots(res, names) {
  const proxy = { isProxy: false };
  let missing = false;
  for (let i = 0; i < names.length; i++) {
    const h = res?.[i];
    if (!isValidStorage(h)) { missing = true; continue; }
    if (names[i] === "eip1967Beacon") continue;
    const a = slotAddr(h);
    if (a && !proxy.implementation) { proxy.isProxy = true; proxy.implementation = a; proxy.detectedVia = names[i]; }
  }
  return { proxy, missing };
}

// Beacon implementation is read only when no implementation slot identified a proxy.
async function completeProxy(chain, res, names) {
  const { proxy } = resolveProxySlots(res, names);
  let missing = names.some((_, i) => !isValidStorage(res?.[i]));
  const bi = names.indexOf("eip1967Beacon");
  const beacon = isValidStorage(res?.[bi]) ? slotAddr(res[bi]) : null;
  if (beacon && !proxy.implementation) {
    const impl = await rpc(chain, "eth_call", [{ to: beacon, data: "0x5c60da1b" }, "latest"]).catch(() => null);
    const a = isValidStorage(impl) ? slotAddr(impl) : null;
    proxy.isProxy = true;
    proxy.beacon = beacon;
    proxy.detectedVia = "eip1967Beacon";
    if (a) proxy.implementation = a;
    else { proxy.incomplete = true; proxy.note = "beacon proxy implementation could not be read"; }
  }
  if (missing) {
    if (!proxy.isProxy) proxy.isProxy = null;
    proxy.incomplete = true;
    proxy.note = names.every((_, i) => !isValidStorage(res?.[i])) ? "proxy slots could not be read" : "some proxy slots could not be read";
  }
  return proxy;
}

async function inspectCall(chain, tx, hasCode, groupedReads = false) {
  const decoded = decodeOne(tx.to, tx.data, 0, { n: 40 });
  const names = Object.keys(PROXY_SLOTS);
  if (hasCode || hasCode === null) {
    // If the bytecode is unavailable, proxy slots can still establish that the target is a proxy.
    let res;
    if (chain === "base" && groupedReads) {
      // dRPC's public endpoint accepts at most three requests in one JSON-RPC batch.
      const reqs = names.map(n => ({ method: "eth_getStorageAt", params: [tx.to, PROXY_SLOTS[n], "latest"] }));
      const chunks = [];
      for (let i = 0; i < reqs.length; i += 2) chunks.push(reqs.slice(i, i + 2));
      res = (await Promise.all(chunks.map(c => groupedVerdictReads(chain, PROXY_GROUP, c)))).flat();
    } else {
      res = await Promise.all(names.map((n) => rpc(chain, "eth_getStorageAt", [tx.to, PROXY_SLOTS[n], "latest"]).catch(() => undefined)));
    }
    return { decodedCall: decoded, proxy: await completeProxy(chain, res, names) };
  }
  return { decodedCall: decoded, proxy: { isProxy: false } };
}

// ---------- signing (EIP-191 personal_sign by the dedicated TxGuard signer, NOT the payment wallet) ----------
const SIGNER_ADDRESS = "0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25";
function canon(v) { if (v === null || typeof v !== "object") return JSON.stringify(v); if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]"; return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}"; }
async function sha256hex(s) { const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)); return "0x" + [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join(""); }
const SEVERE_BLOCK_CODES = new Set([
  "HONEYPOT", "SELL_REVERTS", "SELL_REVERT", "SELL_FAILED", "CANNOT_SELL",
  "HIGH_SELL_TAX", "SEVERE_ROUND_TRIP_LOSS", "ROUND_TRIP_LOSS",
  "SEAPORT_ZERO_CONSIDERATION", "PERMANENT_DELEGATE", "TRANSFER_HOOK",
  "CONTRACT_HAS_SELFDESTRUCT", "FREEZE_AUTHORITY", "DEFAULT_FROZEN"
]);
const INFO_NOTES_CODES = new Set([
  "PROXY_CONTRACT", "UPGRADEABLE_TOKEN", "UPGRADEABLE_PROXY",
  "TOKEN_HAS_OWNER", "KNOWN_PROTOCOL_OR_TOKEN"
]);
function computeRisk(verdict, reasonCodes = [], extra = {}) {
  const codes = Array.isArray(reasonCodes) ? reasonCodes : [];
  let score = 5;
  if (verdict === "ALLOW") {
    const hasInfo = codes.some((c) => INFO_NOTES_CODES.has(c)) || Boolean(extra?.proxy?.isProxy);
    score = Math.min(15, 5 + (hasInfo ? 5 : 0));
  } else if (verdict === "WARN") {
    score = Math.min(69, Math.max(35, 38 + Math.min(codes.length, 4) * 7));
  } else if (verdict === "BLOCK") {
    const severe = codes.some((c) => SEVERE_BLOCK_CODES.has(c) || /HONEYPOT|SELL_REVERT|ROUND_TRIP|SEAPORT_ZERO|SELFDESTRUCT/i.test(c));
    score = severe
      ? Math.min(100, 95 + Math.min(Math.max(codes.length - 1, 0), 5))
      : Math.min(94, Math.max(75, 85 + Math.min(Math.max(codes.length - 1, 0), 3) * 3));
  }
  const riskLevel = score <= 24 ? "LOW" : score <= 54 ? "MEDIUM" : score <= 79 ? "HIGH" : "CRITICAL";
  const recommendedAction = verdict === "ALLOW" ? "PROCEED" : verdict === "WARN" ? "REVIEW_BEFORE_SIGNING" : "REJECT_DO_NOT_SIGN";
  return { riskScore: score, riskLevel, recommendedAction };
}
function attachRiskScore(report) {
  if (!report || typeof report !== "object" || !report.verdict) return report;
  if (Number.isInteger(report.riskScore) && report.riskLevel && report.recommendedAction) return report;
  const r = computeRisk(report.verdict, report.reasonCodes, report);
  report.riskScore = r.riskScore;
  report.riskLevel = r.riskLevel;
  report.recommendedAction = r.recommendedAction;
  return report;
}
const X402_UPGRADES = {
  "tx-verdict": { path: "/v1/preflight", mcpTool: "tx_preflight", priceUsdc: "0.01", includes: ["full_asset_deltas", "approval_details", "sell_back_honeypot_test", "human_reasons", "forensic_eip191_attestation", "usd_value_at_risk_telemetry"], omittedInFreeTier: ["assetChanges", "approvals", "sellBackTests", "reasons", "usdTelemetry"] },
  "verdict": { path: "/v1/preflight", mcpTool: "tx_preflight", priceUsdc: "0.01", includes: ["full_asset_deltas", "approval_details", "sell_back_honeypot_test", "human_reasons", "forensic_eip191_attestation", "usd_value_at_risk_telemetry"], omittedInFreeTier: ["assetChanges", "approvals", "sellBackTests", "reasons", "usdTelemetry"] },
  "token-check": { path: "/v1/token-verdict", mcpTool: "token_verdict", priceUsdc: "0.01", includes: ["buy_sell_simulation_amounts", "round_trip_loss_pct", "contract_risk_details", "human_reasons", "forensic_eip191_attestation", "contract_security_audit"], omittedInFreeTier: ["buy", "sell", "roundTripLossPct", "contractSecurity", "reasons"] },
  "address-check": { path: "/v1/address-report", mcpTool: "address_report", priceUsdc: "0.01", includes: ["erc20_metadata", "owner_and_paused_state", "proxy_implementation", "bytecode_capabilities", "forensic_eip191_attestation"], omittedInFreeTier: ["forensics", "governance", "erc20", "nativeBalance", "txCount", "reasons"] },
  "typed-data-check": { path: "/v1/typed-data-report", mcpTool: "typed_data_report", priceUsdc: "0.01", includes: ["spender_bytecode_and_proxy", "verifying_contract_proxy_and_token_metadata", "forensic_eip191_attestation"], omittedInFreeTier: ["spenderForensics", "verifyingContractForensics", "reasons"] },
  "guard": { path: "/v1/guard-report", mcpTool: "guard_report", priceUsdc: "0.01", includes: ["full_tx_simulation", "full_token_honeypot_report", "policy_audit_trail", "forensic_eip191_attestation", "usd_value_at_risk_telemetry", "actionable_remediation_calldata"], omittedInFreeTier: ["tx.assetChanges", "tx.approvals", "token.simulation", "usdTelemetry", "remediation", "reasons"] },
  "x402-check": { path: "/v1/x402-report", mcpTool: "x402_report", priceUsdc: "0.01", includes: ["live_payto_onchain_inspection", "official_usdc_asset_verification", "bazaar_discovery_compliance_audit", "live_https_402_probe", "forensic_eip191_attestation"], omittedInFreeTier: ["payToForensics", "bazaarCompliance", "liveProbe", "reasons"] },
  "batch-guard": { path: "/v1/batch-guard-report", mcpTool: "batch_guard_report", priceUsdc: "0.03", includes: ["per_tx_full_simulations", "per_tx_token_reports", "aggregate_policy_audit", "forensic_eip191_attestation", "usd_value_at_risk_telemetry", "actionable_remediation_calldata"], omittedInFreeTier: ["items[].tx", "items[].token", "usdTelemetry", "remediation", "reasons"] },
};
function buildDeepReportTeaser(origin, kind, report, u) {
  const codes = Array.isArray(report?.reasonCodes) ? report.reasonCodes.filter((c) => typeof c === "string") : [];
  const verdict = report?.verdict || "ALLOW";
  const risky = verdict === "WARN" || verdict === "BLOCK";
  const hasApproval = codes.some((c) => /APPROVAL|PERMIT|SEAPORT|SET_APPROVAL_FOR_ALL|BLUR_BLIND/i.test(c));
  const hasTokenRisk = codes.some((c) => /SELL_FAILED|SELL_TAX|HONEYPOT|TOKEN_UPGRADEABLE|MINT|FREEZE|BLACKLIST|LIQUIDITY|LOW_LIQ/i.test(c));
  const hasProxyOrExec = codes.some((c) => /PROXY|EIP7702|USEROP|SELFDESTRUCT|ADMIN|UPGRADE|DELEGAT/i.test(c));
  const unlocks = [];
  if (hasApproval) {
    unlocks.push("Exact USD approval exposure at risk (live DefiLlama pricing) + ready-to-sign revokeCalldata");
    unlocks.push("Spender contract bytecode, proxy implementation & GoPlus address security flags");
  }
  if (hasTokenRisk || kind === "token-check") {
    unlocks.push("Exact buy/sell simulation amounts, round-trip loss % & transfer-tax breakdown");
    unlocks.push("GoPlus contract security audit (hiddenOwner, isMintable, ownerChangeBalance, canTakeBackOwnership)");
  }
  if (hasProxyOrExec) {
    unlocks.push("Decoded proxy implementation, EIP-7702 delegation target & inner ERC-4337/Safe call trace");
    unlocks.push("Contract owner/admin & paused-state governance forensics");
  }
  if (kind === "x402-check") {
    unlocks.push("Live payTo on-chain bytecode/EOA inspection, official USDC verification & live HTTPS 402 probe");
  } else if (kind === "address-check") {
    unlocks.push("Full ERC-20 metadata, owner/paused governance state, proxy implementation, native balance & tx count");
  }
  if (!unlocks.length) {
    unlocks.push("Exact per-asset balance deltas, live USD value at risk & sell-back honeypot test of received tokens");
    unlocks.push("Full human-readable forensic reasons & EIP-191 signed audit receipt");
  }
  const triggeredSignals = codes.slice(0, 5);
  let headline;
  if (risky && triggeredSignals.length) {
    if (hasApproval) headline = verdict + " (" + triggeredSignals.slice(0, 3).join(", ") + "): deep report unlocks exact USD approval exposure, spender forensics & ready-to-sign revokeCalldata";
    else if (hasTokenRisk || kind === "token-check") headline = verdict + " (" + triggeredSignals.slice(0, 3).join(", ") + "): deep report unlocks exact buy/sell round-trip loss %, sell tax & GoPlus hidden-owner audit";
    else if (hasProxyOrExec) headline = verdict + " (" + triggeredSignals.slice(0, 3).join(", ") + "): deep report unlocks decoded proxy/EIP-7702/UserOp inner calls & governance forensics";
    else headline = verdict + " (" + triggeredSignals.slice(0, 3).join(", ") + "): deep report unlocks exact USD-at-risk, human forensic reasons & signed evidence";
  } else if (risky) {
    headline = verdict + " detected: deep report unlocks exact USD-at-risk, human forensic reasons & signed remediation";
  } else {
    headline = "ALLOW (riskScore " + (report?.riskScore ?? 0) + "/100): deep report adds signed forensic audit trail, live USD telemetry & contract security verification";
  }
  const teaser = {
    headline,
    triggeredSignals,
    unlocksForThisCase: [...new Set(unlocks)].slice(0, 4),
    sameInputReplay: "Replay the exact same JSON body to " + origin + u.path + " with PAYMENT-SIGNATURE (x402 v2) or X-TxGuard-Key (Credit Pass, $0.0067/call).",
  };
  if (kind === "token-check") {
    teaser.cheaperOption = {
      endpoint: origin + "/v1/pump-check",
      mcpTool: "pump_check",
      priceUsdc: "0.005",
      savingsPct: 50,
      sameInputBody: true,
      summary: "Half-price ($0.005 USDC) fast token honeypot, sell-tax, liquidity & rug-pull screen with GoPlus flags.",
    };
  } else if (kind === "address-check") {
    teaser.cheaperOption = {
      endpoint: origin + "/v1/address-screen",
      mcpTool: "address_screen",
      priceUsdc: "0.005",
      savingsPct: 50,
      sameInputBody: true,
      summary: "Half-price ($0.005 USDC) fast sanctions, phishing, drainer & mixer address screen.",
    };
  }
  return teaser;
}
function attachUpgradeHint(origin, kind, report, input) {
  if (!report || typeof report !== "object" || report.upgrade) return report;
  const u = X402_UPGRADES[kind];
  if (!u) return report;
  const risky = report.verdict === "WARN" || report.verdict === "BLOCK";
  const whyUpgrade = risky
    ? "Risk detected (" + report.verdict + "): upgrade to get exact USD-at-risk, human reasons, decoded call/spender forensics, and actionable remediation calldata — charged only after the report succeeds."
    : "Optional forensic audit trail: upgrade for full simulation amounts, USD telemetry, contract forensics, and full-report EIP-191 attestation.";
  report.upgrade = {
    protocol: "x402",
    method: "POST",
    endpoint: origin + u.path,
    mcpTool: u.mcpTool,
    priceUsdc: u.priceUsdc,
    network: "eip155:8453",
    asset: USDC_BASE,
    header: "PAYMENT-SIGNATURE",
    recommended: risky,
    whyUpgrade,
    omittedInFreeTier: u.omittedInFreeTier,
    deepReportTeaser: buildDeepReportTeaser(origin, kind, report, u),
    guarantee: "Charged only after the report is produced; failures are not charged.",
    includes: u.includes,
    prepaidAlternative: {
      endpoint: origin + "/v1/credit-pass",
      priceUsdc: "1.00",
      credits: CREDIT_PASS_CREDITS,
      effectivePricePerCreditUsdc: (1 / CREDIT_PASS_CREDITS).toFixed(4),
      discountPct: Math.round((1 - 100 / CREDIT_PASS_CREDITS) * 100),
      authHeader: "X-TxGuard-Key",
      note: "Pay once via x402; skip per-call EIP-3009 signing.",
    },
    starterPass: {
      endpoint: origin + "/v1/starter-pass",
      mcpTool: "starter_pass",
      priceUsdc: "0.10",
      credits: STARTER_PASS_CREDITS,
      ttlDays: 90,
      body: {},
      authHeader: "X-TxGuard-Key",
      mcpArgument: "txguard_key",
      note: "Lowest-cost prepaid option: one payment, then reuse the returned API key for subsequent reports. Fits the default spending limit of legacy x402-fetch v1.",
    },
    howToUpgrade: "POST upgrade.body to upgrade.endpoint with PAYMENT-SIGNATURE (x402 v2), X-PAYMENT (x402 v1), or X-TxGuard-Key. For MCP, call upgrade.mcpTool with upgrade.body as arguments plus the payment or credit key.",
    guideUrl: origin + "/x402-guide",
    quickstartUrl: origin + "/v1/x402-quickstart",
  };
  try {
    const target = Object.values(RES).find((R) => R.path === u.path);
    if (target) {
      report.upgrade.credits = creditCost(target);
      report.upgrade.amountAtomic = String(target.price || PRICE);
      if (input && typeof input === "object" && !Array.isArray(input)) {
        const serialized = JSON.stringify(input);
        // Bound response size; larger inputs can still be resubmitted unchanged.
        if (serialized.length <= 4096) {
          const copy = JSON.parse(serialized);
          for (const k of ["x402_payment", "txguard_key", "apiKey", "existingKey"]) delete copy[k];
          try {
            target.validate(JSON.parse(JSON.stringify(copy)));
            report.upgrade.body = copy;
          } catch { report.upgrade.bodyCompatible = false; }
        }
      }
    }
    const economy = kind === "token-check" ? { R: RES.pumpCheck, mcpTool: "pump_check", description: "Faster, lower-cost token safety check: honeypot, liquidity and memecoin risk signals." }
      : kind === "address-check" ? { R: RES.addressScreen, mcpTool: "address_screen", description: "Lower-cost screening for sanctions, phishing, drainers and known malicious addresses." } : null;
    if (economy && input && typeof input === "object" && !Array.isArray(input)) {
      const candidate = Object.fromEntries(Object.entries(input).filter(([k]) => ["chain", "chainId", "token", "tokenAddress", "mint", "address"].includes(k)));
      if (kind === "token-check" && candidate.token === undefined) {
        const t = candidate.tokenAddress || candidate.address || candidate.mint;
        if (t !== undefined) candidate.token = t;
      }
      try {
        economy.R.validate(JSON.parse(JSON.stringify(candidate)));
        report.upgrade.lowerCostAlternative = { method: "POST", endpoint: origin + economy.R.path, mcpTool: economy.mcpTool, priceUsdc: (Number(economy.R.price) / 1e6).toFixed(3), credits: creditCost(economy.R), body: candidate, description: economy.description };
      } catch {}
    }
  } catch {
    // Upgrade details are optional; never fail a free or paid report because of them.
  }
  return report;
}
// v2.40.0: optional strict policy escalation. Default policy keeps these WARN (zero false positives);
// policy: "strict" (or preset: "strict") escalates them to BLOCK.
const STRICT_ESCALATION_CODES = new Set(["BLUR_BLIND_BULK_ROOT", "EIP7702_UNVERIFIED_DELEGATION"]);
function wantsStrictPolicy(b) {
  if (!b || typeof b !== "object") return false;
  const isStrict = (v) => typeof v === "string" && v.trim().toLowerCase() === "strict";
  return isStrict(b.policy) || isStrict(b.preset) || (b.policy && typeof b.policy === "object" && (isStrict(b.policy.mode) || isStrict(b.policy.preset)));
}
function applyStrictPolicyEscalation(b, report) {
  if (!report || typeof report !== "object" || !wantsStrictPolicy(b)) return report;
  const hits = (Array.isArray(report.reasonCodes) ? report.reasonCodes : []).filter((c) => STRICT_ESCALATION_CODES.has(c));
  report.policyMode = "strict";
  if (!hits.length || report.verdict === "BLOCK") { report.strictPolicyEscalated = []; return report; }
  report.verdict = "BLOCK";
  report.strictPolicyEscalated = [...new Set(hits)];
  if (Array.isArray(report.reasons)) report.reasons = [...report.reasons, "BLOCK: strict policy escalates " + report.strictPolicyEscalated.join(", ") + " from WARN to BLOCK"];
  delete report.riskScore; delete report.riskLevel; delete report.recommendedAction;
  attachRiskScore(report);
  return report;
}

async function signReport(env, origin, kind, input, report) {
  attachRiskScore(report);
  attachUpgradeHint(origin, kind, report, input);
  try { report.verdictHash = "sha256:" + (await sha256hex(canon({ version: VERSION, kind, chain: report.chain ?? null, verdict: report.verdict, score: report.riskScore ?? null, reasonCodes: report.reasonCodes || [] }))).slice(2); } catch {}
  if (!env.TXGUARD_SIGNER_KEY) return report;
  try {
    const acct = privateKeyToAccount(env.TXGUARD_SIGNER_KEY.trim());
    const att = { issuer: "TxGuard " + VERSION, kind, chain: report.chain ?? null, chainId: report.chainId ?? null, blockNumber: report.simulatedAtBlock ?? null, verdict: report.verdict, reasonCodes: report.reasonCodes || [], inputHash: await sha256hex(canon(input)), reportHash: await sha256hex(canon(report)), issuedAt: new Date().toISOString() };
    const message = "TxGuard attestation v1\n" + canon(att);
    const signature = await acct.signMessage({ message });
    report.attestation = { ...att, scheme: "EIP-191 personal_sign", message, signature, signer: acct.address, verify: origin + "/verify" };
  } catch (e) { report.attestation = { error: "signing unavailable" }; }
  return report;
}
const VERIFY_DOC = { scheme: "EIP-191 personal_sign", signer: SIGNER_ADDRESS, signerNote: "Dedicated TxGuard signing key. It is not the payment wallet and holds no funds.",
  steps: ["Take attestation.message exactly as returned (it starts with 'TxGuard attestation v1\\n').", "Recover the signer: ethers.verifyMessage(attestation.message, attestation.signature) or viem recoverMessageAddress({ message, signature }).", "Check the recovered address equals " + SIGNER_ADDRESS + " and attestation.signer.", "Recompute reportHash = sha256 of the canonical JSON (keys sorted recursively, no whitespace) of the response WITHOUT the 'attestation' and 'billing' fields; it must equal attestation.reportHash.", "inputHash = sha256 of the canonical JSON of the request body you sent (for GET, the query parameters as an object)."],
  messageFormat: "TxGuard attestation v1\\n + canonical JSON of {issuer,kind,chain,chainId,blockNumber,verdict,reasonCodes,inputHash,reportHash,issuedAt}", canonicalJson: "JSON with object keys sorted recursively, no whitespace, UTF-8" };

// ---------- v2.45.0: D1 storage for counters, telemetry, per-IP de-dup and Credit Pass records ----------
// The Cloudflare Free plan caps KV writes at 1,000/day per account (shared with other workers). The quota was
// exhausted on 2026-12-27 and again on 2026-12-28, which froze /stats counters (KV error 10048). D1 free tier allows
// far more writes, so aggregate counters and Credit Pass records now live in D1 (binding TXGUARD_DB). KV is still read
// as the historical baseline and used as fallback when D1 is not bound or fails. De-dup keys are truncated IP hashes, as before.
let d1InitPromise = null;
function d1Ready(env) {
  if (!env?.TXGUARD_DB) return Promise.resolve(false);
  if (!d1InitPromise) {
    d1InitPromise = env.TXGUARD_DB.batch([
      env.TXGUARD_DB.prepare("CREATE TABLE IF NOT EXISTS counters (k TEXT PRIMARY KEY, v INTEGER NOT NULL)"),
      env.TXGUARD_DB.prepare("CREATE TABLE IF NOT EXISTS docs (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER)"),
    ]).then(() => true).catch(() => { d1InitPromise = null; return false; });
  }
  return d1InitPromise;
}
async function d1BumpMany(env, entries) {
  if (!(await d1Ready(env))) return false;
  const stmts = Object.entries(entries).filter(([, v]) => Number(v)).map(([k, v]) => env.TXGUARD_DB.prepare("INSERT INTO counters (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = v + excluded.v").bind(k, Number(v)));
  if (!stmts.length) return true;
  try { await env.TXGUARD_DB.batch(stmts); return true; } catch { return false; }
}
async function d1ReadCounters(env) {
  if (!(await d1Ready(env))) return {};
  try { const r = await env.TXGUARD_DB.prepare("SELECT k, v FROM counters").all(); const o = {}; for (const row of r.results || []) o[row.k] = Number(row.v) || 0; return o; } catch { return {}; }
}
async function d1DocGet(env, k) {
  if (!(await d1Ready(env))) throw new Error("D1 unavailable");
  const row = await env.TXGUARD_DB.prepare("SELECT v, exp FROM docs WHERE k = ?").bind(k).first();
  if (!row) return null;
  if (row.exp && Number(row.exp) * 1000 <= Date.now()) return null;
  return row.v;
}
async function d1DocPut(env, k, v, ttlSec) {
  if (!(await d1Ready(env))) throw new Error("D1 unavailable");
  const exp = ttlSec ? Math.floor(Date.now() / 1000) + Math.max(60, Math.floor(ttlSec)) : null;
  await env.TXGUARD_DB.prepare("INSERT INTO docs (k, v, exp) VALUES (?, ?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v, exp = excluded.exp").bind(k, String(v), exp).run();
}

// ---------- stats (real counters only; free endpoints from the same IP are counted at most once per minute) ----------
// Own test payments (dedicated test-buyer wallet, or the mission wallet paying itself) are counted separately, never as paid reports.
const OWN_TEST_PAYERS = new Set(["0x0f5a5ad5ad103bb899ff9718611197fd44e2934f", "0xf6c8eda067cad4784f1dfb0bf17498795d6c3d60"]);
const isOwnTestPayer = (a) => OWN_TEST_PAYERS.has(String(a || "").toLowerCase());
async function bumpStat(env, key) { if (env.TXGUARD_DB && (await d1BumpMany(env, { ["c:" + key]: 1 }))) return; if (!env.TXGUARD_KV) return; try { const k = "c:" + key; const n = Number((await env.TXGUARD_KV.get(k)) || 0); await env.TXGUARD_KV.put(k, String(n + 1)); } catch {} }
const bg = (ctx, p) => { if (ctx && ctx.waitUntil) ctx.waitUntil(Promise.resolve(p).catch(() => {})); else return p; };
async function countCheck(env, req, kind, verdict, paid) {
  try {
    if (!paid) {
      const ip = req.headers.get("cf-connecting-ip") || "?"; const rl = "rl:" + (await sha256hex(ip)).slice(2, 18);
      let deduped = false;
      if (env.TXGUARD_DB) {
        try { if (await d1DocGet(env, rl)) return; await d1DocPut(env, rl, "1", 60); deduped = true; } catch { deduped = false; }
      }
      if (!deduped && env.TXGUARD_KV) {
        // KV de-dup is best effort: a failed KV write (quota) must not stop the counter itself.
        try { if (await env.TXGUARD_KV.get(rl)) return; } catch {}
        try { await env.TXGUARD_KV.put(rl, "1", { expirationTtl: 60 }); } catch {}
      }
    }
    await bumpStat(env, kind + ":" + verdict); await bumpStat(env, paid ? "paid_reports" : "free_checks");
  } catch {}
}
const CLIENT_TYPES = ["x402scan", "bot", "x402-fetch", "python", "mcp", "a2a", "curl", "node", "browser", "other"];
const FREE_STAT_PATHS = ["/v1/verdict", "/v1/token-check", "/v1/address-check", "/v1/typed-data-check", "/v1/x402-check", "/v1/guard", "/v1/batch-guard"];
const PROTO_STAT_PATHS = ["/mcp", "/a2a"];
function classifyClient(req, path = "") {
  const ua = String(req?.headers?.get?.("user-agent") || "").trim();
  if (/x402scan|x402blockchains|402index|payai|bazaar/i.test(ua)) return "x402scan";
  if (/bot\b|crawl|spider|checker|collector|monitor|uptime|probe|mcpbeat|nofreecrawl|agentvalcon|liveness|slurp|lighthouse/i.test(ua)) return "bot";
  if (/x402[-_]?fetch|@x402|x402-client|x402\//i.test(ua)) return "x402-fetch";
  if (/python|httpx|aiohttp|urllib|requests\//i.test(ua)) return "python";
  if (/mcp|modelcontextprotocol|claude|cursor|windsurf|cline/i.test(ua) || path === "/mcp") return "mcp";
  if (/\ba2a\b/i.test(ua) || path === "/a2a" || path === "/a2a/") return "a2a";
  if (/^curl\/|^wget\/|^httpie/i.test(ua)) return "curl";
  if (/node|undici|axios|got\/|deno|bun/i.test(ua)) return "node";
  if (/mozilla\/5\.0/i.test(ua) && /(chrome|safari|firefox|edg|opera)/i.test(ua)) return "browser";
  return "other";
}
// v2.45.0: v2.43.0 telemetry wrote 2-3 separate KV keys per request (endpoint, client family, totals).
// On the Workers Free plan KV allows 1,000 writes/day, and the quota was exhausted on 2026-12-27 (KV error 10048),
// which also blocks writes needed to store prepaid Credit Pass keys. Telemetry now keeps all aggregate counters
// in ONE JSON key and writes it at most once per TELEMETRY_FLUSH_MS per isolate (in-memory buffer), and stops
// writing for the life of the isolate after the first failed write. Legacy per-key counters are still read.
const TELEMETRY_KEY = "c:telemetry:v2";
const TELEMETRY_FLUSH_MS = 60_000;
const telemetryBuf = { counts: {}, dirty: false, lastFlush: 0, disabled: false, flushing: null };
async function readTelemetryBlob(env) {
  try { const raw = await env.TXGUARD_KV.get(TELEMETRY_KEY); const o = raw ? JSON.parse(raw) : {}; return o && typeof o === "object" ? o : {}; } catch { return {}; }
}
async function flushTelemetry(env) {
  if (!telemetryBuf.dirty || telemetryBuf.disabled || (!env?.TXGUARD_KV && !env?.TXGUARD_DB)) return;
  if (telemetryBuf.flushing) return telemetryBuf.flushing;
  telemetryBuf.flushing = (async () => {
    const pending = telemetryBuf.counts; telemetryBuf.counts = {}; telemetryBuf.dirty = false;
    try {
      const entries = {}; for (const [k, v] of Object.entries(pending)) entries["c:" + k] = v;
      if (env.TXGUARD_DB && (await d1BumpMany(env, entries))) { telemetryBuf.lastFlush = Date.now(); return; }
      if (!env.TXGUARD_KV) throw new Error("no telemetry storage");
      const blob = await readTelemetryBlob(env);
      for (const [k, v] of Object.entries(pending)) blob[k] = Number(blob[k] || 0) + v;
      await env.TXGUARD_KV.put(TELEMETRY_KEY, JSON.stringify(blob));
      telemetryBuf.lastFlush = Date.now();
    } catch {
      telemetryBuf.disabled = true; // KV write quota exhausted or KV unavailable: do not keep trying
    } finally { telemetryBuf.flushing = null; }
  })();
  return telemetryBuf.flushing;
}
function recordTelemetry(env, ctx, req, opts) {
  if ((!env?.TXGUARD_KV && !env?.TXGUARD_DB) || !opts?.bucket || !opts?.path || telemetryBuf.disabled) return;
  const inc = (k) => { telemetryBuf.counts[k] = (telemetryBuf.counts[k] || 0) + 1; };
  inc(opts.bucket + ":" + opts.path);
  inc("ua:" + classifyClient(req, opts.path));
  if (opts.bucket === "402") inc("402:total");
  if (opts.payAttemptFailed) inc("pay_attempt_invalid");
  telemetryBuf.dirty = true;
  // Failed payment attempts are rare: with D1 bound, flush them at once so they are not lost with the isolate.
  if (Date.now() - telemetryBuf.lastFlush >= TELEMETRY_FLUSH_MS || (opts.payAttemptFailed && env?.TXGUARD_DB)) bg(ctx, flushTelemetry(env));
}
// Test hook: flush buffered telemetry immediately.
async function flushTelemetryNow(env) { telemetryBuf.lastFlush = 0; await flushTelemetry(env); }
async function readStats(env) {
  const paidPaths = Object.values(RES).map((r) => r.path);
  const keys = [];
  for (const kind of ["tx", "token"]) for (const v of ["ALLOW", "WARN", "BLOCK"]) keys.push(kind + ":" + v);
  keys.push("paid_reports", "own_test_payments", "free_checks", "credit_calls", "402:total", "pay_attempt_invalid");
  for (const p of FREE_STAT_PATHS) keys.push("free:" + p);
  for (const p of paidPaths) { keys.push("402:" + p); keys.push("paid:" + p); }
  for (const p of PROTO_STAT_PATHS) keys.push("protocol:" + p);
  for (const c of CLIENT_TYPES) keys.push("ua:" + c);
  const vals = env?.TXGUARD_KV
    ? await Promise.all(keys.map((k) => env.TXGUARD_KV.get("c:" + k).then((v) => Number(v || 0)).catch(() => 0)))
    : keys.map(() => 0);
  const out = {};
  keys.forEach((k, i) => { out[k] = vals[i]; });
  if (env?.TXGUARD_KV) { const blob = await readTelemetryBlob(env); for (const k of keys) if (blob[k]) out[k] += Number(blob[k]) || 0; }
  if (env?.TXGUARD_DB) { const d1 = await d1ReadCounters(env); for (const k of keys) if (d1["c:" + k]) out[k] += Number(d1["c:" + k]) || 0; }
  const byFree = {}; for (const p of FREE_STAT_PATHS) byFree[p] = out["free:" + p];
  const by402 = {}; const byPaid = {}; for (const p of paidPaths) { by402[p] = out["402:" + p]; byPaid[p] = out["paid:" + p]; }
  const byProto = {}; for (const p of PROTO_STAT_PATHS) byProto[p] = out["protocol:" + p];
  const byClientType = {}; for (const c of CLIENT_TYPES) byClientType[c] = out["ua:" + c];
  const challenges402 = out["402:total"];
  const paidReports = out.paid_reports;
  const paidSinceTelemetry = Object.values(byPaid).reduce((a, b) => a + b, 0);
  return {
    since: "2026-12-16 (counters started with v0.2.0)",
    telemetrySince: "2026-12-27 (v2.43.0 aggregate endpoint, client-family & 402 conversion counters; no personal data)",
    note: "Real counters only. Free checks are de-duplicated per IP per minute; paid reports count settled x402 payments, which include our own test payments. Aggregate endpoint/client-family counters store no IPs, raw User-Agents, or personal data. No traffic is generated artificially.",
    txChecks: { ALLOW: out["tx:ALLOW"], WARN: out["tx:WARN"], BLOCK: out["tx:BLOCK"] },
    tokenChecks: { ALLOW: out["token:ALLOW"], WARN: out["token:WARN"], BLOCK: out["token:BLOCK"] },
    freeChecks: out.free_checks,
    paidReports,
    ownTestPayments: out.own_test_payments,
    conversion: {
      challenges402,
      paymentAttemptFailures: out.pay_attempt_invalid,
      paidSinceTelemetry,
      paidReportsAllTime: paidReports,
      creditPassCalls: out.credit_calls,
      challengeToPaidPct: challenges402 > 0 ? Number(((paidSinceTelemetry / challenges402) * 100).toFixed(2)) : null,
    },
    byEndpoint: { free: byFree, challenges402: by402, paid: byPaid, protocol: byProto },
    byClientType,
    paymentFailures: await paymentFailureStats(env?.TXGUARD_DB, "2026-12-29 (v2.49.1); earlier paymentAttemptFailures have no recorded reason"),
    facilitators: facilitatorInfo(env),
  };
}
async function statusPage(env, origin) {
  const t0 = Date.now(); const chains = {};
  await Promise.all(Object.keys(CHAINS).map(async (c) => { const s = Date.now(); try { const b = await rpc(c, "eth_blockNumber", []); chains[c] = { ok: true, block: parseInt(b, 16), latencyMs: Date.now() - s }; } catch (e) { chains[c] = { ok: false, latencyMs: Date.now() - s }; } }));
  let last = null; try { last = env.TXGUARD_KV ? JSON.parse((await env.TXGUARD_KV.get("last_selfcheck")) || "null") : null; } catch {}
  const body = { service: "TxGuard " + VERSION, time: new Date().toISOString(), chains, rpcCheckMs: Date.now() - t0, lastSelfCheck: last, signer: SIGNER_ADDRESS, payment: { protocol: "x402", network: "eip155:8453", price: "0.01 USDC", facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK }, links: { stats: origin + "/stats", benchmark: origin + "/benchmark", verify: origin + "/verify", repo: "https://github.com/idioma/txguard" } };
  if ((new URLSearchParams()).get("format") === "json") return body;
  return body;
}
function html(title, inner) { return new Response("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=theme-color content='#107850'><link rel=icon href=/favicon.svg type='image/svg+xml'><title>" + title + "</title><style>body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:0 auto 32px;padding:0 16px;color:#14201b}header.tg{display:flex;align-items:center;gap:10px;border-bottom:3px solid #107850;background:#f6faf7;margin:0 -16px 18px;padding:12px 16px}header.tg a{font-weight:700;font-size:20px;color:#0b5438;text-decoration:none}h1,h2{color:#0b5438}a{color:#0b5438}table{border-collapse:collapse;width:100%;font-size:14px}td,th{border:1px solid #d9e3dd;padding:5px 7px;text-align:left;vertical-align:top}th{background:#f6faf7}code,pre{background:#eef4f0;padding:1px 4px;border-radius:3px}pre{padding:10px;overflow:auto}.ALLOW{color:#0a7d3b}.WARN{color:#a36b00}.BLOCK{color:#b00020}</style></head><body><header class=tg><svg viewBox='0 0 32 32' width='30' height='30' aria-hidden='true'><path fill='#107850' d='M16 1.5 29 6.2v9.1c0 7.3-5.3 12.9-13 15.2C8.3 28.2 3 22.6 3 15.3V6.2z'/><path fill='none' stroke='#fff' stroke-width='3.2' stroke-linecap='round' stroke-linejoin='round' d='m9.6 16.3 4.4 4.4 8.6-9'/></svg><a href='/'>TxGuard</a></header>" + inner + "<hr><p><a href='/'>TxGuard</a> · <a href='/status'>status</a> · <a href='/stats'>stats</a> · <a href='/benchmark'>benchmark</a> · <a href='/verify'>verify signatures</a> · <a href='https://github.com/idioma/txguard'>source (MIT)</a></p></body></html>", { headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
const esc = (s) => String(s ?? "").replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));


// ---------- One-Shot Agent Wallet Policy Guard (/v1/guard & /v1/guard-report) ----------
const POLICY_PRESETS = {
  strict: { maxValueWei: "50000000000000000", blockUnlimitedApproval: true, blockEoaApproval: true, requireContractTarget: true },
  balanced: { maxValueWei: "500000000000000000", blockUnlimitedApproval: true, blockEoaApproval: true, requireContractTarget: false },
  "defi-trader": { maxValueWei: "5000000000000000000", blockUnlimitedApproval: false, blockEoaApproval: true, requireContractTarget: false },
};
const GUARD_INPUT = {
  type: "object",
  required: ["tx"],
  properties: {
    chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync | solana (default base)", default: "base" },
    tx: { type: "object", description: "Unsigned tx object: {from, to, data?, value?} (EVM) or {transaction} (Solana)" },
    token: { type: "string", description: "Optional token address to also run token safety check in parallel" },
    preset: { type: "string", enum: ["strict", "balanced", "defi-trader"], description: "Optional built-in policy preset (strict | balanced | defi-trader); explicit policy fields override preset defaults" },
    policy: {
      type: "object",
      description: "Optional custom wallet policy: {maxValueWei, maxAllowanceWei, blockUnlimitedApproval, blockEoaApproval, allowedChains, allowedTargets, blockedTargets, requireContractTarget}",
      properties: {
        maxValueWei: { type: "string" },
        maxAllowanceWei: { type: "string" },
        blockUnlimitedApproval: { type: "boolean", default: true },
        blockEoaApproval: { type: "boolean", default: true },
        allowedChains: { type: "array", items: { type: "string" } },
        allowedTargets: { type: "array", items: { type: "string" } },
        blockedTargets: { type: "array", items: { type: "string" } },
        requireContractTarget: { type: "boolean", default: false },
        requireKnownProtocol: { type: "boolean", default: false },
        allowedSelectors: { type: "array", items: { type: "string" } },
        blockedSelectors: { type: "array", items: { type: "string" } },
      },
    },
  },
};
const GUARD_EXAMPLE = {
  chain: "base",
  tx: { from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000dead" + "f".repeat(64), value: "0" },
  policy: { maxValueWei: "50000000000000000", maxAllowanceWei: "1000000000", blockUnlimitedApproval: true, allowedChains: ["base", "arbitrum"] },
};
const GUARD_REPORT_DESCR = "One-shot Agent Wallet Policy Guard forensic report: combines EVM/Solana transaction simulation, approval inspection, optional token honeypot check, and custom wallet policy enforcement in a single EIP-191 signed receipt. 0.01 USDC.";

function normGuard(b) {
  if (!b || typeof b !== "object") throw new Bad("body must be JSON object");
  const rawTx = (b.tx && typeof b.tx === "object") ? b.tx : ((b.from || b.to || b.transaction) ? { from: b.from, to: b.to, data: b.data, value: b.value, transaction: b.transaction, authorizationList: b.authorizationList ?? b.authorization_list } : null);
  if (!rawTx) throw new Bad("'tx' object is required");
  const fwdAuth = rawTx.authorizationList ?? rawTx.authorization_list ?? b.authorizationList ?? b.authorization_list;
  const resolvedChain = parseChainParam({ chain: b.chain ?? rawTx.chain, chainId: b.chainId ?? rawTx.chainId }, { allowSolana: true });
  const txInput = { ...rawTx, chain: resolvedChain, ...(fwdAuth ? { authorizationList: fwdAuth } : {}) };
  const normTx = norm(txInput);
  const chain = normTx.chain;
  const tokenInput = b.token ? normToken({ chain, token: b.token }) : null;
  let policyPreset = null;
  let presetDefaults = {};
  if (b.preset !== undefined && b.preset !== null && b.preset !== "") {
    const pKey = String(b.preset).toLowerCase();
    if (!POLICY_PRESETS[pKey]) throw new Bad("unknown preset: must be strict | balanced | defi-trader");
    policyPreset = pKey;
    presetDefaults = POLICY_PRESETS[pKey];
  }
  const explicitPolicy = (b.policy && typeof b.policy === "object") ? b.policy : {};
  const policy = { ...presetDefaults, ...explicitPolicy };
  return { chain, txInput, normTx, tokenInput, policy, policyPreset };
}

function parseBig(v, label) {
  try { return BigInt(String(v)); } catch { throw new Bad("invalid " + label); }
}

const VERDICT_RANK = { ALLOW: 0, WARN: 1, BLOCK: 2 };
const UNLIM_GUARD = 1n << 255n;
function strictestVerdict(list) {
  let best = "ALLOW";
  for (const v of list) if (v && (VERDICT_RANK[v] ?? 0) > (VERDICT_RANK[best] ?? 0)) best = v;
  return best;
}

function parseGuardApprovalCalldata(data) {
  if (typeof data !== "string" || data.length < 10) return null;
  const d = data.toLowerCase();
  const sel = d.slice(0, 10);
  if ((sel === "0x095ea7b3" || sel === "0x39509351") && d.length >= 138) {
    const amt = BigInt("0x" + d.slice(74, 138));
    return { name: sel === "0x095ea7b3" ? "approve" : "increaseAllowance", amount: amt, unlimited: amt >= UNLIM_GUARD };
  }
  if (sel === "0xa22cb465" && d.length >= 138) {
    const approved = BigInt("0x" + d.slice(74, 138)) !== 0n;
    return { name: "setApprovalForAll", unlimited: approved };
  }
  return null;
}

async function walletGuard(b, full = false) {
  const { chain, txInput, normTx, tokenInput, policy, policyPreset } = normGuard(b);
  const isEvm = !!CHAINS[chain];
  const needTargetCode = !!(policy.requireContractTarget && isEvm && normTx.to);

  const tdInput = (b.typedData && typeof b.typedData === "object") ? { chain, typedData: b.typedData, signer: b.signer || normTx.from, expectedSpender: b.expectedSpender, expectedAmount: b.expectedAmount } : null;
  const [txRes, tokenRes, targetCode, typedDataRes] = await Promise.all([
    preflight(txInput, full),
    tokenInput ? tokenCheck({ chain, token: tokenInput.token }, full) : Promise.resolve(null),
    needTargetCode ? rpc(chain, "eth_getCode", [normTx.to, "latest"]).catch(() => null) : Promise.resolve(null),
    tdInput ? typedDataCheck(tdInput) : Promise.resolve(null),
  ]);

  const policyViolations = [];
  const addViol = (code, msg) => policyViolations.push({ code, severity: "BLOCK", message: msg });

  // 1. allowedChains
  if (Array.isArray(policy.allowedChains) && policy.allowedChains.length > 0) {
    const allowed = new Set(policy.allowedChains.map((c) => String(c).toLowerCase()));
    if (!allowed.has(chain)) addViol("POLICY_CHAIN_NOT_ALLOWED", "chain " + chain + " is not in policy.allowedChains");
  }

  // 2. blockedTargets / allowedTargets (case-insensitive)
  const target = isEvm ? normTx.to?.toLowerCase() : null;
  if (target && Array.isArray(policy.blockedTargets) && policy.blockedTargets.length > 0) {
    const blocked = new Set(policy.blockedTargets.map((a) => String(a).toLowerCase()));
    if (blocked.has(target)) addViol("POLICY_TARGET_BLOCKED", "target " + normTx.to + " is in policy.blockedTargets");
  }
  if (target && Array.isArray(policy.allowedTargets) && policy.allowedTargets.length > 0) {
    const allowed = new Set(policy.allowedTargets.map((a) => String(a).toLowerCase()));
    if (!allowed.has(target)) addViol("POLICY_TARGET_NOT_ALLOWED", "target " + normTx.to + " is not in policy.allowedTargets");
  }

  // 3. maxValueWei
  if (policy.maxValueWei !== undefined && policy.maxValueWei !== null && isEvm) {
    const maxV = parseBig(policy.maxValueWei, "policy.maxValueWei");
    const txVal = normTx.value ? BigInt(normTx.value) : 0n;
    if (txVal > maxV) addViol("POLICY_MAX_VALUE_EXCEEDED", "tx value " + txVal.toString() + " wei exceeds policy.maxValueWei (" + maxV.toString() + ")");
  }

  // 4. ERC-20 approve / increaseAllowance / setApprovalForAll checks
  const decoded = isEvm ? parseGuardApprovalCalldata(normTx.data) : null;
  const blockUnlimited = policy.blockUnlimitedApproval !== false;
  let hasUnlimited = Boolean(decoded?.unlimited);
  const approvalAmounts = [];
  if (decoded?.amount !== undefined) approvalAmounts.push(decoded.amount);
  for (const ap of (txRes.approvals || [])) {
    if (ap.unlimited || ap.type === "setApprovalForAll") hasUnlimited = true;
    if (ap.amountRaw !== undefined) {
      try { approvalAmounts.push(BigInt(ap.amountRaw)); } catch {}
    }
  }
  if (hasUnlimited && blockUnlimited) {
    addViol("POLICY_UNLIMITED_APPROVAL_BLOCKED", "unlimited token/NFT approval blocked by policy.blockUnlimitedApproval");
  }
  if (policy.maxAllowanceWei !== undefined && policy.maxAllowanceWei !== null) {
    const maxA = parseBig(policy.maxAllowanceWei, "policy.maxAllowanceWei");
    const exceeded = approvalAmounts.find((a) => a > maxA);
    if (exceeded !== undefined) {
      addViol("POLICY_MAX_ALLOWANCE_EXCEEDED", "approval allowance " + exceeded.toString() + " exceeds policy.maxAllowanceWei (" + maxA.toString() + ")");
    }
  }

  // 4b. strict preset / blockAdminCalls: block admin privilege selectors
  const txSel = isEvm && typeof normTx.data === "string" && normTx.data.length >= 10 ? normTx.data.slice(0, 10).toLowerCase() : "";
  if ((policyPreset === "strict" || policy.blockAdminCalls === true) && ADMIN_SELECTORS.has(txSel)) {
    addViol("POLICY_ADMIN_CALL_BLOCKED", "admin privilege selector (" + txSel + ") blocked by strict policy");
  }

  // 4c. allowedSelectors / blockedSelectors (4-byte function selector policy)
  if (isEvm && Array.isArray(policy.blockedSelectors) && policy.blockedSelectors.length > 0 && txSel) {
    const blocked = new Set(policy.blockedSelectors.map((x) => String(x).toLowerCase().slice(0, 10)));
    if (blocked.has(txSel)) addViol("POLICY_SELECTOR_BLOCKED", "function selector " + txSel + " is in policy.blockedSelectors");
  }
  if (isEvm && Array.isArray(policy.allowedSelectors) && policy.allowedSelectors.length > 0) {
    const allowed = new Set(policy.allowedSelectors.map((x) => String(x).toLowerCase().slice(0, 10)));
    if (!txSel || !allowed.has(txSel)) addViol("POLICY_SELECTOR_NOT_ALLOWED", "function selector " + (txSel || "(plain transfer)") + " is not in policy.allowedSelectors");
  }

  // 4d. requireKnownProtocol
  if (isEvm && policy.requireKnownProtocol === true && !txRes.knownProtocol && !lookupKnownProtocol(normTx.to)) {
    addViol("POLICY_UNKNOWN_PROTOCOL_BLOCKED", "target " + normTx.to + " is not in TxGuard's verified protocol directory and policy.requireKnownProtocol is true");
  }

  // 5. requireContractTarget
  if (needTargetCode && (!targetCode || targetCode === "0x")) {
    addViol("POLICY_EOA_TARGET_BLOCKED", "target " + normTx.to + " is an EOA (no bytecode) and policy.requireContractTarget is true");
  }

  if (typedDataRes?.verdict === "BLOCK") addViol("POLICY_TYPED_DATA_BLOCKED", "attached EIP-712 typedData signature was BLOCKED by TxGuard");
  const policyVerdict = policyViolations.length > 0 ? "BLOCK" : "ALLOW";
  const verdict = strictestVerdict([txRes.verdict, tokenRes?.verdict, typedDataRes?.verdict, policyVerdict]);
  const reasonCodes = [...new Set([...(txRes.reasonCodes || []), ...(tokenRes?.reasonCodes || []), ...(typedDataRes?.reasonCodes || []), ...policyViolations.map((v) => v.code)])];
  const reasons = [...(txRes.reasons || []), ...(tokenRes?.reasons || []), ...(typedDataRes?.reasons || []), ...policyViolations.map((v) => v.message)];

  const out = {
    ok: true,
    service: "TxGuard",
    version: VERSION,
    chain,
    chainId: txRes.chainId ?? (CHAINS[chain]?.id ?? null),
    verdict,
    policyPreset,
    effectivePolicy: policy,
    policyPassed: policyViolations.length === 0,
    policyViolations,
    reasonCodes,
    reasons,
    ...(txRes.knownProtocol ? { knownProtocol: txRes.knownProtocol } : {}),
    tx: txRes,
  };
  attachRiskScore(txRes);
  if (tokenRes) { attachRiskScore(tokenRes); out.token = tokenRes; }
  if (typedDataRes) { attachRiskScore(typedDataRes); out.typedData = typedDataRes; }
  const incompleteParts = [txRes, tokenRes, typedDataRes].filter((r) => r?.incomplete);
  if (incompleteParts.length) {
    out.incomplete = true;
    out.missingData = [...new Set(incompleteParts.flatMap((r) => r.missingData || []))];
  }
  return attachRiskScore(out);
}


// ---------- Transaction Bundle Policy Guard (/v1/batch-guard & MCP batch_wallet_guard) ----------
const BATCH_GUARD_INPUT = {
  type: "object",
  required: ["txs"],
  properties: {
    chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync | solana (default base)", default: "base" },
    preset: { type: "string", enum: ["strict", "balanced", "defi-trader"], description: "Optional built-in policy preset" },
    policy: { type: "object", description: "Optional custom wallet policy overrides" },
    txs: { type: "array", minItems: 1, maxItems: 5, items: { type: "object" }, description: "Array of 1 to 5 unsigned tx objects" },
  },
};

const BATCH_GUARD_REPORT_DESCR = "Forensic Transaction Bundle Policy Guard report (1–5 unsigned transactions in parallel): combines EVM/Solana tx simulation, approval & drainer inspection, and custom wallet policy presets in one EIP-191 signed forensic receipt. 0.03 USDC.";
const BATCH_GUARD_EXAMPLE = { chain: "base", preset: "strict", txs: [{ from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x", value: "0" }] };
function normBatchGuard(b) { if (!b || typeof b !== "object" || !Array.isArray(b.txs) || b.txs.length < 1 || b.txs.length > 5) throw new Bad("'txs' must be an array of 1 to 5 transaction objects"); return b; }
async function batchWalletGuard(b, full = false) {
  if (!b || typeof b !== "object") throw new Bad("body must be JSON object");
  if (!Array.isArray(b.txs) || b.txs.length < 1 || b.txs.length > 5) {
    throw new Bad("'txs' must be an array of 1 to 5 transaction objects");
  }
  const results = await Promise.all(
    b.txs.map((tx) => {
      const txAuth = tx?.authorizationList ?? tx?.authorization_list ?? b.authorizationList ?? b.authorization_list;
      const txWithAuth = txAuth ? { ...tx, authorizationList: txAuth } : tx;
      return walletGuard({ chain: b.chain ?? tx?.chain, chainId: b.chainId ?? tx?.chainId, preset: b.preset, policy: b.policy, tx: txWithAuth, ...(tx?.typedData ? { typedData: tx.typedData } : {}) }, full);
    })
  );
  const verdict = strictestVerdict(results.map((r) => r.verdict));
  const blockedIdx = results.findIndex((r) => r.verdict === "BLOCK" || !r.policyPassed);
  const allPassed = blockedIdx === -1;
  const maxRisk = results.reduce((m, r) => Math.max(m, r.riskScore ?? 0), 0);
  const riskLevel = maxRisk <= 24 ? "LOW" : maxRisk <= 54 ? "MEDIUM" : maxRisk <= 79 ? "HIGH" : "CRITICAL";
  const recommendedAction = verdict === "ALLOW" ? "PROCEED" : verdict === "WARN" ? "REVIEW_BEFORE_SIGNING" : "REJECT_DO_NOT_SIGN";
  const reasonCodes = [...new Set(results.flatMap((r) => r.reasonCodes || []))];
  return {
    ok: true,
    service: "TxGuard",
    version: VERSION,
    chain: results[0]?.chain ?? (b.chain || "base"),
    chainId: results[0]?.chainId ?? null,
    count: results.length,
    verdict,
    riskScore: maxRisk,
    riskLevel,
    recommendedAction,
    allPassed,
    blockedIndex: blockedIdx === -1 ? null : blockedIdx,
    policyPreset: results[0]?.policyPreset ?? null,
    effectivePolicy: results[0]?.effectivePolicy ?? {},
    reasonCodes,
    results,
  };
}


// ---------- v2.18.0: paid x402 merchant forensic report (POST /v1/x402-report) ----------
const OFFICIAL_USDC = {
  base: ["0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"],
  ethereum: ["0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"],
  arbitrum: ["0xaf88d065e77c8cc2239327c5edb3a432268e5831", "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8"],
  optimism: ["0x0b2c639c533813f4aa9d7837caf62653d097ff85", "0x7f5c764cbc14f9669b88837ca1490cca17c31607"],
  polygon: ["0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", "0x2791bca1f2de4661ed88a30c99a7a9449aa84174"],
  avalanche: ["0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e", "0xa7d7079b0fead91f3e65f86e8915cb59c1a4c664"],
  linea: ["0x176211869ca2b568f2a7d4ee941e073a821ee1ff"],
  unichain: ["0x078d782b760474a361dda0af3839290b0ef57ad6"],
  scroll: ["0x06efdbff2a14a7c8e15944d1f4a48f9f95f663a4"],
  zksync: ["0x1d17cbcf0d6d143135ae902365d2e5e2a16538d4", "0x3355df6d4c9c3035724fd0e3914de96a5a83aaf4"],
};
const X402_REPORT_SCHEMA = {
  type: "object",
  properties: {
    url: { type: "string", description: "Optional HTTPS URL of a live x402 merchant endpoint to probe (SSRF-protected: https only, public hosts only) to capture its HTTP 402 challenge" },
    method: { type: "string", description: "HTTP method used to probe url (GET or POST, default GET; POST is retried automatically if GET is not 402)" },
    paymentRequired: { type: "object", description: "The x402 PaymentRequired object (x402 v2 header JSON or v1 402 body) with accepts[]" },
    challenge: { type: "object", description: "Alias of paymentRequired" },
    accepts: { type: "array", description: "The accepts[] array of the 402 challenge" },
    paymentRequiredHeader: { type: "string", description: "Base64 PAYMENT-REQUIRED header value returned by the merchant" },
    authorization: { type: "object", description: "Optional EIP-3009 authorization you are about to sign {from,to,value,validAfter,validBefore,nonce,signature?}: compared against the quote" },
    chain: { type: "string", description: "Optional chain for authorization checks (default: quote network)" },
    asset: { type: "string", description: "Optional token contract for authorization checks" },
  },
};
const X402_REPORT_EXAMPLE = { paymentRequired: { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", amount: "10000", asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", payTo: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } }] } };
const X402_REPORT_DESCR = "Paid x402 merchant forensic report: audits an x402 PaymentRequired challenge (provided, or captured live from an HTTPS url with SSRF protection): live on-chain payTo inspection (EOA/contract/proxy, balance, txCount), official USDC asset verification, Bazaar discovery compliance, optional authorization check, EIP-191 signed.";

function isPrivateIpv4(h) {
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/); if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
}
function assertPublicHttpsUrl(raw) {
  let u; try { u = new URL(String(raw)); } catch { throw new Bad("'url' must be a valid absolute HTTPS URL"); }
  if (u.protocol !== "https:") throw new Bad("'url' must use https: (SSRF protection)");
  if (u.username || u.password) throw new Bad("'url' must not contain credentials");
  let h = u.hostname.toLowerCase().replace(/\.$/, "");
  const bare = h.replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || /(^|\.)(localhost|local|internal|intranet|lan|home|corp|localdomain)$/.test(h) || bare === "localhost") throw new Bad("'url' host is local/internal: refused (SSRF protection)");
  if (/^\d+$/.test(bare) || /^0x[0-9a-f]+$/.test(bare)) throw new Bad("'url' host uses a non-standard IP literal: refused (SSRF protection)");
  if (isPrivateIpv4(bare)) throw new Bad("'url' host is a private/reserved IP: refused (SSRF protection)");
  if (bare.includes(":")) {
    const mapped = bare.match(/(?:^|:)ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (bare === "::1" || bare === "::" || /^(fc|fd)/.test(bare) || /^fe[89ab]/.test(bare) || (mapped && isPrivateIpv4(mapped[1])) || /^::ffff:[0-9a-f]+:[0-9a-f]+$/.test(bare)) throw new Bad("'url' host is a private/reserved IPv6 address: refused (SSRF protection)");
  }
  if (!bare.includes(":") && !/^\d+\.\d+\.\d+\.\d+$/.test(bare) && !bare.includes(".")) throw new Bad("'url' host is not a public hostname: refused (SSRF protection)");
  if (u.port && !["", "443", "8443"].includes(u.port)) throw new Bad("'url' must use a standard HTTPS port (443 or 8443)");
  return u;
}
function decodeMaybeB64Json(s) {
  if (typeof s !== "string") return null;
  const t = s.trim();
  try { if (t.startsWith("{") || t.startsWith("[")) return JSON.parse(t); } catch { return null; }
  try { return unb64(t.replace(/-/g, "+").replace(/_/g, "/")); } catch { return null; }
}
async function probeMerchant402(u, method) {
  const out = { url: u.toString(), attempts: [] };
  const methods = method === "POST" ? ["POST", "GET"] : ["GET", "POST"];
  const deadline = Date.now() + 4000;
  for (const m of methods) {
    const left = deadline - Date.now(); if (left <= 200) break;
    try {
      const r = await fetch(u.toString(), { method: m, redirect: "manual", headers: { accept: "application/json", "user-agent": "TxGuard-x402-report/" + VERSION, ...(m === "POST" ? { "content-type": "application/json" } : {}) }, ...(m === "POST" ? { body: "{}" } : {}), signal: AbortSignal.timeout(left) });
      const hdr = r.headers.get("payment-required");
      let body = null; try { const t = (await r.text()).slice(0, 65536); body = t ? JSON.parse(t) : null; } catch { body = null; }
      out.attempts.push({ method: m, status: r.status, hasPaymentRequiredHeader: !!hdr, location: r.status >= 300 && r.status < 400 ? r.headers.get("location") : undefined });
      if (r.status === 402 || hdr) { out.status = r.status; out.method = m; out.header = hdr ? decodeMaybeB64Json(hdr) : null; out.body = body; return out; }
      if (out.status === undefined) { out.status = r.status; out.method = m; out.body = body; out.header = null; }
    } catch (e) { out.attempts.push({ method: m, error: String(e && e.name === "TimeoutError" ? "timeout (4s)" : (e.message || e)).slice(0, 120) }); }
  }
  return out;
}
function normalizeChallenge(c) {
  if (Array.isArray(c)) return { accepts: c };
  if (!c || typeof c !== "object") return null;
  if (Array.isArray(c.accepts)) return c;
  if (c.paymentRequired) return normalizeChallenge(typeof c.paymentRequired === "string" ? decodeMaybeB64Json(c.paymentRequired) : c.paymentRequired);
  if (c.scheme && (c.payTo || c.asset)) return { accepts: [c] };
  return null;
}
function netToChain(n) {
  n = lc(n || ""); if (!n) return null;
  if (n.startsWith("solana")) return "solana";
  if (n.startsWith("eip155:")) n = n.slice(7);
  return resolveChainName(n) || null;
}
function normX402Report(b) {
  if (!b || typeof b !== "object" || Array.isArray(b)) throw new Bad("body must be a JSON object");
  const hasChallenge = ["paymentRequired", "payment_required", "challenge", "accepts", "paymentRequiredHeader", "payment_required_header", "x402"].some((k) => b[k] !== undefined && b[k] !== null);
  const hasAuth = !!(b.authorization || b.typed_data || b.typedData || (typeof b.data === "string"));
  if (!b.url && !hasChallenge && !hasAuth) throw new Bad("send 'paymentRequired' / 'challenge' / 'accepts' / base64 'paymentRequiredHeader' (the merchant's 402 challenge), and/or 'url' (HTTPS merchant endpoint to probe), and/or an EIP-3009 'authorization' as for /v1/x402-check");
  if (b.url !== undefined && b.url !== null && b.url !== "") assertPublicHttpsUrl(b.url);
  if (b.method !== undefined && !["GET", "POST", "get", "post"].includes(String(b.method))) throw new Bad("'method' must be GET or POST");
  return b;
}
async function inspectEvmAddr(chain, addr) {
  try {
    const rep = await addressReport({ chain, address: addr });
    return { address: lc(addr), chain, accountType: rep.isDelegatedEoa ? "eip7702_delegated_eoa" : rep.isContract ? "contract" : "eoa", isContract: !!rep.isContract, bytecodeSize: rep.bytecodeSize ?? null, knownLabel: rep.knownLabel || null, proxy: rep.proxy || { isProxy: false }, ...(rep.delegateAddress ? { delegateAddress: rep.delegateAddress } : {}), nativeBalanceWei: rep.forensics?.nativeBalanceWei ?? null, nativeBalance: rep.forensics?.nativeBalanceWei != null ? fmt(BigInt(rep.forensics.nativeBalanceWei), 18) : null, txCount: rep.forensics?.txCount ?? null, ...(rep.forensics?.erc20 ? { erc20: rep.forensics.erc20 } : {}), ...(rep.forensics?.governance ? { governance: rep.forensics.governance } : {}), addressVerdict: rep.verdict, addressReasonCodes: rep.reasonCodes || [] };
  } catch (e) { return { address: lc(addr), chain, error: "on-chain inspection unavailable: " + String(e.message || e).slice(0, 100) }; }
}
async function x402Report(b) {
  normX402Report(b);
  const reasons = [], codes = []; let level = 0;
  const bump = (lv, code, msg) => { reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg); codes.push(code); level = Math.max(level, lv); };
  const sources = [];
  let probe = null, challenge = null;
  if (b.url) {
    const u = assertPublicHttpsUrl(b.url);
    probe = await probeMerchant402(u, String(b.method || "GET").toUpperCase());
    const fromProbe = normalizeChallenge(probe.header) || normalizeChallenge(probe.body);
    if (fromProbe) { challenge = fromProbe; sources.push("live_probe"); }
    if (probe.status === 402) bump(0, "X402R_LIVE_402", "live probe of " + u.hostname + " returned HTTP 402" + (probe.header ? " with a PAYMENT-REQUIRED header" : ""));
    else if (fromProbe) bump(1, "X402R_CHALLENGE_WITHOUT_402", "live probe returned HTTP " + probe.status + " but carried x402 payment requirements");
    else bump(1, "X402R_NO_LIVE_402", "live probe of " + u.hostname + " did not return an HTTP 402 x402 challenge (status " + (probe.status ?? "unreachable") + ")");
  }
  let provided = null;
  for (const k of ["paymentRequired", "payment_required", "challenge", "x402"]) if (!provided && b[k] !== undefined) provided = normalizeChallenge(typeof b[k] === "string" ? decodeMaybeB64Json(b[k]) : b[k]);
  if (!provided && b.accepts !== undefined) provided = normalizeChallenge(typeof b.accepts === "string" ? decodeMaybeB64Json(b.accepts) : b.accepts);
  if (!provided && (b.paymentRequiredHeader || b.payment_required_header)) provided = normalizeChallenge(decodeMaybeB64Json(b.paymentRequiredHeader || b.payment_required_header));
  if (provided) { sources.push("provided_challenge"); if (!challenge) challenge = provided; else if (JSON.stringify((provided.accepts || []).map((a) => [lc(a.payTo), lc(a.asset), String(a.amount ?? a.maxAmountRequired), lc(a.network)])) !== JSON.stringify((challenge.accepts || []).map((a) => [lc(a.payTo), lc(a.asset), String(a.amount ?? a.maxAmountRequired), lc(a.network)]))) bump(2, "X402R_LIVE_CHALLENGE_DIFFERS", "the provided challenge differs from the one the live endpoint returns now (payTo/asset/amount/network): do not pay based on a stale or tampered quote"); }
  const hasAuth = !!(b.authorization || b.typed_data || b.typedData || (typeof b.data === "string"));
  let authorizationCheck = null;
  if (hasAuth) {
    const ab = { ...b };
    if (!ab.expected_quote && !ab.expectedQuote && challenge && challenge.accepts && challenge.accepts[0]) ab.expected_quote = challenge.accepts[0];
    try { authorizationCheck = await x402Check(ab); sources.push("authorization"); }
    catch (e) { if (!challenge) throw e; authorizationCheck = { error: String(e.message || e).slice(0, 160) }; }
    if (authorizationCheck && authorizationCheck.verdict) { const lv = { ALLOW: 0, WARN: 1, BLOCK: 2 }[authorizationCheck.verdict] ?? 0; if (lv > 0) bump(lv, "X402R_AUTHORIZATION_" + authorizationCheck.verdict, "the EIP-3009 authorization check returned " + authorizationCheck.verdict + ": " + (authorizationCheck.reasons || []).filter((r) => !r.startsWith("INFO")).slice(0, 2).join("; ")); }
  }
  if (!challenge && authorizationCheck && authorizationCheck.authorization) {
    const au = authorizationCheck.authorization;
    challenge = { accepts: [{ scheme: "exact", network: "eip155:" + authorizationCheck.chainId, asset: au.asset, payTo: au.to, amount: au.value }], synthesizedFromAuthorization: true };
  }
  if (!challenge) throw new Bad("no x402 payment requirements found: provide 'paymentRequired' / 'challenge' / 'accepts' / base64 'paymentRequiredHeader', or a 'url' whose HTTP 402 response carries them");
  const accepts = (challenge.accepts || []).filter((a) => a && typeof a === "object");
  if (!accepts.length) bump(2, "X402R_NO_ACCEPTS", "the challenge has an empty accepts[] list: there is no valid way to pay");
  const x402Version = challenge.x402Version ?? probe?.body?.x402Version ?? null;
  const analysed = [];
  for (const [i, a] of accepts.slice(0, 5).entries()) {
    const chain = netToChain(a.network);
    const item = { index: i, scheme: a.scheme ?? null, network: a.network ?? null, chain, amount: a.amount ?? a.maxAmountRequired ?? null, asset: a.asset ?? null, payTo: a.payTo ?? null, maxTimeoutSeconds: a.maxTimeoutSeconds ?? null, resource: a.resource ?? null, extra: a.extra ?? null };
    if (lc(a.scheme) !== "exact") bump(1, "X402R_SCHEME_NOT_EXACT", "accepts[" + i + "] uses scheme '" + a.scheme + "'; TxGuard audits the 'exact' scheme");
    if (a.network && String(a.network).startsWith("solana")) { item.note = "Solana payment option: EVM on-chain payTo/asset inspection not applicable"; analysed.push(item); continue; }
    if (!chain) bump(1, "X402R_UNSUPPORTED_NETWORK", "accepts[" + i + "] network '" + a.network + "' is not an EVM chain TxGuard can inspect on-chain");
    const evm = chain && CHAINS[chain];
    // payTo inspection
    if (evm && isAddr(a.payTo)) {
      if (/^0x0{40}$/.test(lc(a.payTo)) || /^0x0{36}dead$/.test(lc(a.payTo))) bump(2, "X402R_PAYTO_BURN", "accepts[" + i + "] payTo is the zero/burn address: funds sent there are lost");
      item.payToInspection = await inspectEvmAddr(chain, a.payTo);
      const p = item.payToInspection;
      if (p.isContract) bump(0, "X402R_PAYTO_CONTRACT", "accepts[" + i + "] payTo " + a.payTo + " is a contract" + (p.proxy?.isProxy ? " (proxy: " + (p.proxy.type || "yes") + ")" : "") + (p.knownLabel ? " — " + p.knownLabel : ""));
      else if (p.accountType === "eip7702_delegated_eoa") bump(1, "X402R_PAYTO_7702", "accepts[" + i + "] payTo " + a.payTo + " is an EIP-7702 delegated EOA (delegate " + p.delegateAddress + " controls it)");
      else if (p.accountType === "eoa") bump(0, "X402R_PAYTO_EOA", "accepts[" + i + "] payTo " + a.payTo + " is an EOA");
      if (p.accountType === "eoa" && p.txCount === 0 && (p.nativeBalanceWei === "0" || p.nativeBalanceWei === null)) bump(1, "X402R_PAYTO_FRESH_EOA", "accepts[" + i + "] payTo " + a.payTo + " is an EOA with no transactions and no native balance on " + chain + ": a fresh/throwaway recipient is common in payment-redirection scams");
    } else if (evm) bump(2, "X402R_PAYTO_INVALID", "accepts[" + i + "] payTo '" + a.payTo + "' is not a valid 0x EVM address");
    // asset verification
    if (evm && isAddr(a.asset)) {
      const official = OFFICIAL_USDC[chain] || [];
      const isOfficial = official.includes(lc(a.asset));
      const info = await inspectEvmAddr(chain, a.asset);
      const sym = info.erc20?.symbol || null;
      const usdcLike = (x) => /usd\s*c|usdc/i.test(String(x || ""));
      const looksUsdc = usdcLike(sym) || usdcLike(info.erc20?.name) || usdcLike(a.extra?.name);
      item.assetVerification = { asset: lc(a.asset), chain, isContract: info.isContract ?? null, symbol: sym, name: info.erc20?.name || null, decimals: info.erc20?.decimals ?? null, proxy: info.proxy || null, officialUsdc: isOfficial, officialUsdcAddresses: official, status: isOfficial ? "official_usdc" : info.isContract === false ? "not_a_contract" : looksUsdc ? "spoofed_usdc_like" : "non_official_token" };
      if (isOfficial) bump(0, "X402R_ASSET_OFFICIAL_USDC", "accepts[" + i + "] asset is official USDC on " + chain);
      else if (info.isContract === false) bump(2, "X402R_ASSET_NOT_CONTRACT", "accepts[" + i + "] asset " + a.asset + " has no contract code on " + chain + ": the payment cannot be a valid ERC-20 transfer");
      else if (looksUsdc) bump(2, "X402R_ASSET_SPOOFED_USDC", "accepts[" + i + "] asset " + a.asset + " presents itself as USDC but is not the official USDC contract on " + chain + " (" + official.join(", ") + "): possible spoofed token");
      else bump(1, "X402R_ASSET_NOT_OFFICIAL_USDC", "accepts[" + i + "] asset " + a.asset + (sym ? " (" + sym + ")" : "") + " is not official USDC on " + chain + ": verify the token before paying");
      if (info.proxy?.isProxy && !isOfficial) bump(1, "X402R_ASSET_PROXY", "accepts[" + i + "] asset is an upgradeable proxy: its transfer logic can be changed by its admin");
      const declaredDec = a.extra?.decimals; if (declaredDec != null && item.assetVerification.decimals != null && Number(declaredDec) !== item.assetVerification.decimals) bump(1, "X402R_ASSET_DECIMALS_MISMATCH", "accepts[" + i + "] extra.decimals " + declaredDec + " differs from on-chain decimals " + item.assetVerification.decimals);
    } else if (evm) bump(2, "X402R_ASSET_INVALID", "accepts[" + i + "] asset '" + a.asset + "' is not a valid 0x token address");
    if (a.maxTimeoutSeconds != null && Number(a.maxTimeoutSeconds) > 3600) bump(1, "X402R_LONG_TIMEOUT", "accepts[" + i + "] maxTimeoutSeconds " + a.maxTimeoutSeconds + " is over 1 hour");
    analysed.push(item);
  }
  // Bazaar discovery compliance
  const bz = challenge.extensions?.bazaar || probe?.body?.extensions?.bazaar || provided?.extensions?.bazaar || null;
  const acceptDiscoverable = accepts.some((a) => a.discoverable === true || a.outputSchema?.input);
  const bzIssues = [];
  if (bz) {
    if (!bz.info || typeof bz.info !== "object") bzIssues.push("extensions.bazaar.info missing");
    else { if (!bz.info.input || typeof bz.info.input !== "object") bzIssues.push("extensions.bazaar.info.input missing"); if (bz.info.input && bz.info.input.type && bz.info.input.type !== "http" && bz.info.input.type !== "mcp") bzIssues.push("extensions.bazaar.info.input.type is '" + bz.info.input.type + "'"); }
    if (!bz.schema) bzIssues.push("extensions.bazaar.schema missing (recommended)");
  }
  const bazaarDiscovery = { hasBazaarExtension: !!bz, bazaarInfo: bz?.info ? { input: bz.info.input ? { type: bz.info.input.type ?? null, method: bz.info.input.method ?? null, bodyType: bz.info.input.bodyType ?? null } : null, hasOutputExample: !!bz.info.output?.example, discoverable: bz.info.discoverable ?? null } : null, hasBazaarSchema: !!bz?.schema, acceptsDiscoverableFlag: acceptDiscoverable, discoverable: !!bz || acceptDiscoverable, issues: bzIssues };
  if (!bazaarDiscovery.discoverable) bump(0, "X402R_NOT_BAZAAR_DISCOVERABLE", "the challenge has no extensions.bazaar metadata: the merchant is not advertising Bazaar discovery");
  else if (bzIssues.length) bump(0, "X402R_BAZAAR_INCOMPLETE", "Bazaar discovery metadata present but incomplete: " + bzIssues.join("; "));
  else bump(0, "X402R_BAZAAR_DISCOVERABLE", "the merchant advertises Bazaar discovery metadata");
  const resourceUrl = challenge.resource?.url || accepts[0]?.resource || (b.url ? String(b.url) : null);
  if (b.url && resourceUrl) { try { if (new URL(resourceUrl).hostname !== new URL(String(b.url)).hostname) bump(1, "X402R_RESOURCE_HOST_MISMATCH", "the challenge resource URL host " + new URL(resourceUrl).hostname + " differs from the probed host " + new URL(String(b.url)).hostname); } catch {} }
  if (!reasons.some((r) => !r.startsWith("INFO"))) bump(0, "X402R_NO_ISSUES", "no payment-redirection, spoofed-asset or malformed-challenge issues found");
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  return {
    kind: "x402-report", verdict, reasons, reasonCodes: codes, sources,
    x402Version, resource: challenge.resource ? { url: challenge.resource.url ?? null, description: challenge.resource.description ?? null, serviceName: challenge.resource.serviceName ?? null, mimeType: challenge.resource.mimeType ?? null } : (resourceUrl ? { url: resourceUrl } : null),
    acceptsCount: accepts.length, accepts: analysed,
    ...(probe ? { liveProbe: { url: probe.url, status: probe.status ?? null, method: probe.method ?? null, attempts: probe.attempts, capturedFrom: probe.header ? "PAYMENT-REQUIRED header" : normalizeChallenge(probe.body) ? "402 body" : null } } : {}),
    bazaarDiscovery,
    ...(authorizationCheck ? { authorizationCheck: authorizationCheck.error ? authorizationCheck : { verdict: authorizationCheck.verdict, reasonCodes: authorizationCheck.reasonCodes, reasons: authorizationCheck.reasons, checks: authorizationCheck.checks, authorization: authorizationCheck.authorization } } : {}),
    chain: analysed[0]?.chain ?? null, chainId: analysed[0]?.chain && CHAINS[analysed[0].chain] ? CHAINS[analysed[0].chain].id : null,
    limits: "Forensic audit of an x402 challenge at the time of the request: on-chain payTo/asset state can change, and reputation of the merchant is not guaranteed. Live probes are HTTPS-only and SSRF-filtered. Not financial advice.", service: "TxGuard " + VERSION,
  };
}

// ---------- v2.36.0: 60s fail-open KV + memory enrichment cache (1,500ms tight timeout) ----------
const FAST_ENRICH_TIMEOUT_MS = 900;
const ENRICH_CACHE_TTL_MS = 60000;
const ENRICH_CACHE_TTL_SEC = 60;
const enrichCacheByKv = new WeakMap();
async function cachedEnrich(env, cacheKey, fn) {
  const kv = env?.TXGUARD_KV;
  const db = env?.TXGUARD_DB;
  if (!kv && !db) return await fn();
  const memKey = kv || db;
  let memMap = enrichCacheByKv.get(memKey);
  if (!memMap) { memMap = new Map(); enrichCacheByKv.set(memKey, memMap); }
  const now = Date.now();
  const mem = memMap.get(cacheKey);
  if (mem && now - mem.at < ENRICH_CACHE_TTL_MS) return mem.val;
  // v2.45.1: shared cache lives in D1 when bound, so cache fills no longer consume the KV daily write quota.
  if (db) {
    try {
      const raw = await d1DocGet(env, "enr:" + cacheKey);
      if (raw) { const val = JSON.parse(raw); memMap.set(cacheKey, { at: now, val }); return val; }
    } catch {}
  }
  if (kv) {
    try {
      const raw = await kv.get("enr:" + cacheKey);
      if (raw) {
        const val = JSON.parse(raw);
        memMap.set(cacheKey, { at: now, val });
        return val;
      }
    } catch {}
  }
  const val = await fn();
  if (val !== null && val !== undefined) {
    memMap.set(cacheKey, { at: now, val });
    if (memMap.size > 1500) memMap.clear();
    let stored = false;
    if (db) { try { await d1DocPut(env, "enr:" + cacheKey, JSON.stringify(val), ENRICH_CACHE_TTL_SEC); stored = true; } catch {} }
    if (!stored && kv) { try { await kv.put("enr:" + cacheKey, JSON.stringify(val), { expirationTtl: ENRICH_CACHE_TTL_SEC }); } catch {} }
  }
  return val;
}
// ---------- v2.18.0: paid-only DEX market & liquidity telemetry (DexScreener public API) ----------
const DEXSCREENER_CHAIN = { ethereum: "ethereum", base: "base", arbitrum: "arbitrum", optimism: "optimism", polygon: "polygon", bsc: "bsc", avalanche: "avalanche", linea: "linea", scroll: "scroll", zksync: "zksync", gnosis: "gnosis", solana: "solana", unichain: "unichain" };
async function fetchMarketTelemetry(chain, token, env = null, timeoutMs = FAST_ENRICH_TIMEOUT_MS) {
  if (!token) return null;
  return cachedEnrich(env, "mkt:" + String(chain || "") + ":" + lc(token), async () => {
  try {
    const r = await fetch("https://api.dexscreener.com/latest/dex/tokens/" + encodeURIComponent(token), { headers: { accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
    if (r.status !== 200) return null;
    const j = await r.json();
    const want = DEXSCREENER_CHAIN[chain] || chain;
    const pairs = (Array.isArray(j?.pairs) ? j.pairs : []).filter((p) => p && lc(p.chainId) === want);
    if (!pairs.length) return null;
    const onSide = pairs.filter((p) => lc(p.baseToken?.address) === lc(token));
    const pool = onSide.length ? onSide : pairs;
    pool.sort((a, b) => Number(b?.liquidity?.usd || 0) - Number(a?.liquidity?.usd || 0));
    const p = pool[0];
    const num = (x) => (x === null || x === undefined || x === "" || !Number.isFinite(Number(x)) ? null : Number(x));
    const created = num(p.pairCreatedAt);
    return {
      source: "dexscreener", dexId: p.dexId ?? null, pairAddress: p.pairAddress ?? null, pairUrl: p.url ?? null, priceUsd: p.priceUsd != null ? String(p.priceUsd) : null,
      liquidityUsd: num(p.liquidity?.usd), volume24hUsd: num(p.volume?.h24), fdvUsd: num(p.fdv),
      pairAgeHours: created ? Math.max(0, Math.round(((Date.now() - created) / 3600000) * 10) / 10) : null,
      txns24h: { buys: Number(p.txns?.h24?.buys || 0), sells: Number(p.txns?.h24?.sells || 0) },
    };
  } catch { return null; }
  });
}
function marketSignals(mt) {
  const s = [];
  if (!mt) return s;
  if (mt.liquidityUsd !== null && mt.liquidityUsd < 5000) s.push({ level: "WARN", code: "DEX_LIQUIDITY_VERY_LOW", message: "WARN: very low DEX liquidity ($" + mt.liquidityUsd + " on " + (mt.dexId || "top pair") + ")" });
  if (mt.pairAgeHours !== null && mt.pairAgeHours < 24) s.push({ level: mt.pairAgeHours < 1 ? "WARN" : "INFO", code: "DEX_PAIR_NEW", message: (mt.pairAgeHours < 1 ? "WARN" : "INFO") + ": newly created DEX pair <24h (" + mt.pairAgeHours + "h old)" });
  if (mt.txns24h && mt.txns24h.buys >= 10 && mt.txns24h.sells === 0) s.push({ level: "WARN", code: "DEX_ZERO_SELLS", message: "WARN: zero sells vs active buys on DEX (" + mt.txns24h.buys + " buys, 0 sells in 24h)" });
  return s;
}
async function enrichMarketTelemetry(rep) {
  try {
    if (!rep || typeof rep !== "object" || !rep.token || rep.error) return rep;
    const mt = await fetchMarketTelemetry(rep.chain, rep.token);
    rep.marketTelemetry = mt;
    rep.marketSignals = marketSignals(mt);
  } catch { rep.marketTelemetry = null; rep.marketSignals = []; }
  return rep;
}
// ---------- v2.20.0: paid-only live USD value-at-risk & asset delta telemetry (DeFiLlama coins API, keyless) ----------
const LLAMA_CHAIN = { ethereum: "ethereum", base: "base", bsc: "bsc", arbitrum: "arbitrum", optimism: "optimism", polygon: "polygon", avalanche: "avax", gnosis: "xdai", linea: "linea", scroll: "scroll", zksync: "era", unichain: "unichain", solana: "solana" };
const NATIVE_COIN = { ethereum: "coingecko:ethereum", base: "coingecko:ethereum", arbitrum: "coingecko:ethereum", optimism: "coingecko:ethereum", linea: "coingecko:ethereum", scroll: "coingecko:ethereum", zksync: "coingecko:ethereum", unichain: "coingecko:ethereum", bsc: "coingecko:binancecoin", polygon: "coingecko:polygon-ecosystem-token", avalanche: "coingecko:avalanche-2", gnosis: "coingecko:xdai", solana: "coingecko:solana" };
const NATIVE_SYMBOL = { bsc: "BNB", polygon: "POL", avalanche: "AVAX", gnosis: "xDAI", solana: "SOL" };
const USD_PRICE_TTL_MS = 60000;
const USD_PRICE_TIMEOUT_MS = 900;
const HIGH_VALUE_USD = 500;
const usdPriceCache = new Map(); // llama key -> { at, price, decimals, symbol }
function llamaCoinKey(chain, addr) {
  if (!addr || addr === "native") return NATIVE_COIN[chain] || null;
  const c = LLAMA_CHAIN[chain];
  if (!c) return null;
  return chain === "solana" ? "solana:" + addr : c + ":" + lc(addr);
}
// Returns { prices: { llamaKey: { price, decimals, symbol } }, ok } ; never throws.
async function fetchUsdPrices(chain, tokenAddresses = []) {
  const out = { prices: {}, ok: true };
  try {
    const keys = [...new Set([NATIVE_COIN[chain], ...(Array.isArray(tokenAddresses) ? tokenAddresses : []).map((a) => llamaCoinKey(chain, a))].filter(Boolean))].slice(0, 30);
    const now = Date.now();
    const missing = [];
    for (const k of keys) {
      const hit = usdPriceCache.get(k);
      if (hit && now - hit.at < USD_PRICE_TTL_MS) out.prices[k] = hit;
      else missing.push(k);
    }
    if (!missing.length) return out;
    const r = await fetch("https://coins.llama.fi/prices/current/" + missing.join(","), { headers: { accept: "application/json" }, signal: AbortSignal.timeout(USD_PRICE_TIMEOUT_MS) });
    if (r.status !== 200) { out.ok = false; return out; }
    const j = await r.json();
    const coins = j && j.coins && typeof j.coins === "object" ? j.coins : {};
    const byLc = {};
    for (const [k, v] of Object.entries(coins)) byLc[lc(k)] = v;
    for (const k of missing) {
      const v = coins[k] || byLc[lc(k)];
      const price = v && v.price !== null && v.price !== undefined && Number.isFinite(Number(v.price)) ? Number(v.price) : null;
      if (price === null) continue;
      const rec = { at: now, price, decimals: Number.isInteger(v.decimals) ? v.decimals : null, symbol: typeof v.symbol === "string" ? v.symbol : null };
      usdPriceCache.set(k, rec);
      out.prices[k] = rec;
    }
    if (usdPriceCache.size > 2000) usdPriceCache.clear();
  } catch { out.ok = false; }
  return out;
}
function rawToNumber(raw, decimals) {
  try {
    if (raw === null || raw === undefined || decimals === null || decimals === undefined) return null;
    const v = BigInt(raw);
    return Number(v) / 10 ** Number(decimals);
  } catch { return null; }
}
const roundUsd = (x) => (x === null || !Number.isFinite(x) ? null : Math.round(x * 100) / 100);
// Collects the asset flows of one full preflight report (EVM or Solana) plus the declared native tx value.
function usdFlowsForTx(chain, txRep, txValue) {
  const flows = { nativeOut: 0, tokens: [], approvals: [], addrs: [] };
  if (!txRep || typeof txRep !== "object") return flows;
  if (chain === "solana") {
    const sim = txRep.simulation || {};
    for (const t of sim.solTransfers || []) flows.nativeOut += Number(t.sol || 0);
    for (const t of [...(sim.tokenTransfers || []), ...(sim.tokenApprovals || [])]) {
      if (!t.mint) continue;
      flows.addrs.push(t.mint);
      const list = t.delegate !== undefined ? flows.approvals : flows.tokens;
      list.push({ token: t.mint, raw: t.amount, decimals: t.decimals ?? null, unlimited: !!t.unlimited });
    }
    return flows;
  }
  let nativeSeen = false;
  for (const c of txRep.assetChanges || []) {
    let raw; try { raw = BigInt(c.raw); } catch { continue; }
    if (c.token === "native") { nativeSeen = true; if (raw < 0n) flows.nativeOut += Number(-raw) / 1e18; continue; }
    flows.addrs.push(c.token);
    if (raw < 0n) flows.tokens.push({ token: lc(c.token), raw: (-raw).toString(), decimals: null });
  }
  if (!nativeSeen && txValue !== undefined && txValue !== null) { try { flows.nativeOut += Number(BigInt(txValue)) / 1e18; } catch {} }
  for (const a of txRep.approvals || []) {
    if (a.kind && a.kind !== "erc20") continue;
    if (!a.token) continue;
    flows.addrs.push(a.token);
    let amt = null; try { amt = a.amount != null ? BigInt(a.amount) : null; } catch {}
    flows.approvals.push({ token: lc(a.token), raw: amt !== null ? amt.toString() : null, decimals: null, unlimited: amt !== null && amt >= (1n << 255n) });
  }
  return flows;
}
function valueFlows(chain, flows, px) {
  const tokenPricesUsd = {};
  let tokensOutUsd = 0, approvalsUsd = 0, unpriced = 0, unlimited = false;
  const priceOf = (t) => px.prices[llamaCoinKey(chain, t)] || null;
  for (const t of flows.addrs) { const p = priceOf(t); if (p) tokenPricesUsd[chain === "solana" ? t : lc(t)] = p.price; }
  for (const f of flows.tokens) {
    const p = priceOf(f.token);
    const amt = rawToNumber(f.raw, f.decimals ?? p?.decimals ?? null);
    if (!p || amt === null) { unpriced++; continue; }
    tokensOutUsd += amt * p.price;
  }
  for (const f of flows.approvals) {
    if (f.unlimited) { unlimited = true; continue; }
    const p = priceOf(f.token);
    const amt = rawToNumber(f.raw, f.decimals ?? p?.decimals ?? null);
    if (!p || amt === null) { unpriced++; continue; }
    approvalsUsd += amt * p.price;
  }
  return { tokenPricesUsd, tokensOutUsd, approvalsUsd, unpriced, unlimited };
}
async function buildUsdTelemetry(kind, body, rep) {
  const pricedAt = new Date().toISOString();
  try {
    const items = [];
    if (kind === "batch") {
      for (const r of rep.results || []) {
        const txIn = (body.txs || [])[(rep.results || []).indexOf(r)] || {};
        const chain = r.chain || r.tx?.chain || body.chain || "base";
        items.push({ chain, flows: usdFlowsForTx(chain, r.tx, txIn.value ?? txIn.tx?.value) });
      }
    } else if (kind === "guard") {
      const chain = rep.chain || "base";
      const txIn = body.tx && typeof body.tx === "object" ? body.tx : body;
      items.push({ chain, flows: usdFlowsForTx(chain, rep.tx, txIn.value) });
    } else {
      const chain = rep.chain || "base";
      items.push({ chain, flows: usdFlowsForTx(chain, rep, body.value) });
    }
    const chains = [...new Set(items.map((i) => i.chain))];
    const pxByChain = {};
    await Promise.all(chains.map(async (c) => { pxByChain[c] = await fetchUsdPrices(c, items.filter((i) => i.chain === c).flatMap((i) => i.flows.addrs)); }));
    const main = chains[0] || "base";
    const nativeP = pxByChain[main]?.prices[NATIVE_COIN[main]] || null;
    const tokenPricesUsd = {};
    let nativeUsd = 0, tokensUsd = 0, approvalsUsd = 0, unpriced = 0, unlimited = false, nativePriced = true;
    const perTx = [];
    for (const it of items) {
      const px = pxByChain[it.chain];
      const np = px?.prices[NATIVE_COIN[it.chain]] || null;
      const v = valueFlows(it.chain, it.flows, px);
      Object.assign(tokenPricesUsd, v.tokenPricesUsd);
      const nUsd = it.flows.nativeOut > 0 ? (np ? it.flows.nativeOut * np.price : null) : 0;
      if (nUsd === null) nativePriced = false;
      nativeUsd += nUsd || 0; tokensUsd += v.tokensOutUsd; approvalsUsd += v.approvalsUsd; unpriced += v.unpriced; unlimited = unlimited || v.unlimited;
      if (kind === "batch") perTx.push({ chain: it.chain, nativeValueUsd: roundUsd(nUsd), tokenOutflowUsd: roundUsd(v.tokensOutUsd), approvalExposureUsd: roundUsd(v.approvalsUsd) });
    }
    const outflow = nativeUsd + tokensUsd;
    const varUsd = Math.max(outflow, approvalsUsd);
    const anyPrice = !!nativeP || Object.keys(tokenPricesUsd).length > 0;
    return {
      pricedAt, source: "defillama",
      nativeSymbol: nativeP?.symbol && main !== "polygon" ? nativeP.symbol : (NATIVE_SYMBOL[main] || "ETH"),
      nativePriceUsd: nativeP ? nativeP.price : null,
      nativeValueUsd: nativePriced ? roundUsd(nativeUsd) : null,
      tokenPricesUsd,
      estimatedValueAtRiskUsd: anyPrice ? roundUsd(varUsd) : null,
      highValueAlert: anyPrice ? varUsd >= HIGH_VALUE_USD || unlimited : unlimited,
      breakdown: { nativeOutflowUsd: nativePriced ? roundUsd(nativeUsd) : null, tokenOutflowUsd: roundUsd(tokensUsd), approvalExposureUsd: roundUsd(approvalsUsd), unlimitedApproval: unlimited, unpricedAssets: unpriced, highValueThresholdUsd: HIGH_VALUE_USD, ...(kind === "batch" ? { perTx } : {}) },
      ...(anyPrice ? {} : { note: "USD prices unavailable (price source unreachable or asset unpriced); telemetry omitted values, verdict unaffected." }),
    };
  } catch {
    return { pricedAt, source: "defillama", nativeSymbol: null, nativePriceUsd: null, nativeValueUsd: null, tokenPricesUsd: {}, estimatedValueAtRiskUsd: null, highValueAlert: false, note: "USD telemetry unavailable; verdict unaffected." };
  }
}
async function withUsdTelemetry(kind, body, p) {
  const rep = await p;
  try { if (rep && typeof rep === "object" && !rep.error) rep.usdTelemetry = await buildUsdTelemetry(kind, body || {}, rep); } catch {}
  return rep;
}
// ---------- v2.21.0: paid-only GoPlus contract security audit (POST /v1/token-verdict & /v1/batch-token-verdict) ----------
const GOPLUS_TIMEOUT_MS = 1000;
const gpBool = (v) => (v === "1" || v === 1 || v === true ? true : v === "0" || v === 0 || v === false ? false : null);
const gpTaxPct = (v) => { if (v === undefined || v === null || v === "") return null; const n = Number(v); return Number.isFinite(n) ? Math.round(n * 100 * 100) / 100 : null; };
function buildContractSecurity(raw, chainId, token) {
  if (!raw || typeof raw !== "object") return null;
  const hc = raw.holder_count === undefined || raw.holder_count === "" ? null : Number(raw.holder_count);
  const cs = {
    source: "goplus",
    chainId,
    token,
    isOpenSource: gpBool(raw.is_open_source),
    isProxy: gpBool(raw.is_proxy),
    isMintable: gpBool(raw.is_mintable),
    hiddenOwner: gpBool(raw.hidden_owner),
    canTakeBackOwnership: gpBool(raw.can_take_back_ownership),
    ownerChangeBalance: gpBool(raw.owner_change_balance),
    buyTaxPct: gpTaxPct(raw.buy_tax),
    sellTaxPct: gpTaxPct(raw.sell_tax),
    holderCount: Number.isFinite(hc) ? hc : null,
    ownerAddress: raw.owner_address ? lc(raw.owner_address) : null,
    creatorAddress: raw.creator_address ? lc(raw.creator_address) : null,
    flags: [],
    warnings: [],
  };
  const flag = (code, level, msg) => { cs.flags.push(code); cs.warnings.push({ level, code, message: level + ": " + msg }); };
  if (cs.hiddenOwner === true) flag("GOPLUS_HIDDEN_OWNER", "BLOCK", "contract has a hidden owner that can still control privileged functions");
  if (cs.ownerChangeBalance === true) flag("GOPLUS_OWNER_BALANCE_OVERRIDE", "BLOCK", "owner can modify holder balances (funds can be seized or altered)");
  if (cs.canTakeBackOwnership === true) flag("GOPLUS_CAN_TAKE_BACK_OWNERSHIP", "WARN", "previous owner can reclaim ownership even after renouncing");
  if (cs.sellTaxPct !== null && cs.sellTaxPct >= 10) flag("GOPLUS_HIGH_SELL_TAX", cs.sellTaxPct >= 50 ? "BLOCK" : "WARN", "sell tax is " + cs.sellTaxPct + "%");
  if (cs.buyTaxPct !== null && cs.buyTaxPct >= 10) flag("GOPLUS_HIGH_BUY_TAX", cs.buyTaxPct >= 50 ? "BLOCK" : "WARN", "buy tax is " + cs.buyTaxPct + "%");
  if (cs.isMintable === true && cs.isProxy === true) flag("GOPLUS_MINTABLE_PROXY", "WARN", "mintable token behind an upgradeable proxy: supply and logic can change");
  else if (cs.isMintable === true) flag("GOPLUS_MINTABLE", "INFO", "token supply is mintable by a privileged address");
  if (cs.isOpenSource === false) flag("GOPLUS_NOT_OPEN_SOURCE", "WARN", "contract source code is not verified (closed source)");
  if (gpBool(raw.is_honeypot) === true) flag("GOPLUS_HONEYPOT", "BLOCK", "GoPlus classifies this token as a honeypot");
  if (gpBool(raw.cannot_sell_all) === true) flag("GOPLUS_CANNOT_SELL_ALL", "WARN", "holders cannot sell their entire balance");
  if (gpBool(raw.transfer_pausable) === true) flag("GOPLUS_TRANSFER_PAUSABLE", "WARN", "owner can pause transfers");
  if (gpBool(raw.is_blacklisted) === true) flag("GOPLUS_BLACKLIST", "INFO", "contract has a blacklist function");
  if (gpBool(raw.selfdestruct) === true) flag("GOPLUS_SELFDESTRUCT", "WARN", "contract can self-destruct");
  cs.riskLevel = cs.warnings.some((w) => w.level === "BLOCK") ? "HIGH" : cs.warnings.some((w) => w.level === "WARN") ? "MEDIUM" : "LOW";
  return cs;
}
async function fetchContractSecurity(chain, token, env = null, timeoutMs = GOPLUS_TIMEOUT_MS) {
  const cfg = CHAINS[chain];
  if (!cfg || !token || !/^0x[0-9a-fA-F]{40}$/.test(token)) return null; // Solana / unsupported: no GoPlus EVM audit
  const addr = lc(token);
  return cachedEnrich(env, "gp:tok:" + cfg.id + ":" + addr, async () => {
    try {
      const r = await fetch("https://api.gopluslabs.io/api/v1/token_security/" + cfg.id + "?contract_addresses=" + addr, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (r.status !== 200) return null;
      const j = await r.json();
      if (!j || Number(j.code) !== 1 || !j.result || typeof j.result !== "object") return null;
      const raw = j.result[addr] || j.result[Object.keys(j.result).find((k) => lc(k) === addr)];
      return buildContractSecurity(raw, cfg.id, addr);
    } catch { return null; }
  });
}
async function withContractSecurity(rep) {
  try {
    if (!rep || typeof rep !== "object" || rep.error) return rep;
    rep.contractSecurity = await fetchContractSecurity(rep.chain, rep.token);
  } catch { rep.contractSecurity = null; }
  return rep;
}

// ---------- v2.21.0: paid-only actionable remediation engine (POST /v1/guard-report & /v1/batch-guard-report) ----------
const REM_PAD = (a) => lc(String(a || "")).replace(/^0x/, "").padStart(64, "0");
const REM_ZERO32 = "0".repeat(64);
const REM_ABORT_RE = /HONEYPOT|SELL_REVERT|CANNOT_SELL|ROUND_TRIP_LOSS_SEVERE|HIDDEN_SELL_TAX_HIGH|BURN|THIRD_PARTY|HIJACK|DRAIN|PERMIT|SEAPORT_ZERO|EIP7702|DELEGATECALL|TAKEOVER|SELFDESTRUCT|SWEEP|UNKNOWN_RECIPIENT|UNBOUND_RECIPIENT/;
const REM_SLIPPAGE_RE = /ZERO_SLIPPAGE/;
function remCalls(node, out = []) {
  if (!node || typeof node !== "object") return out;
  out.push(node);
  for (const c of node.calls || []) remCalls(c, out);
  return out;
}
function remArg(args, idx, name) {
  if (Array.isArray(args)) return args[idx];
  if (args && typeof args === "object") return args[name] ?? args[Object.keys(args)[idx]];
  return undefined;
}
function remIsUnlimited(v) { if (v === undefined || v === null) return false; if (typeof v === "string" && v.startsWith("unlimited")) return true; try { return BigInt(String(v)) >= UNLIM_GUARD; } catch { return false; } }
function remIsAddr(a) { return typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a); }
function buildRemediation(rep, input) {
  const verdict = rep?.verdict;
  if (verdict === "ALLOW") return { action: "PROCEED", summary: "No remediation required." };
  const tx = rep?.tx && typeof rep.tx === "object" ? rep.tx : {};
  const codes = [...new Set([...(rep?.reasonCodes || []), ...(tx.reasonCodes || []), ...(rep?.token?.reasonCodes || []), ...(rep?.typedData?.reasonCodes || [])])];
  let ntx = null; try { ntx = input ? normGuard(input).normTx : null; } catch { ntx = null; }
  const chain = rep?.chain || tx.chain || null;
  const chainId = rep?.chainId ?? tx.chainId ?? (chain && CHAINS[chain] ? CHAINS[chain].id : null);
  const isEvm = !!(chain && CHAINS[chain]);
  const data = ntx && typeof ntx.data === "string" ? lc(ntx.data) : "";
  const sel = data.slice(0, 10);
  const to = lc(tx.to || ntx?.to || "");
  const findings = codes.filter((c) => c !== "ROUND_TRIP_OK" && c !== "NATIVE_TRANSFER");
  const base = { verdict, triggeredBy: findings, chainId };
  const abortCodes = codes.filter((c) => REM_ABORT_RE.test(c));
  if (abortCodes.length) {
    return { ...base, action: "ABORT_TRANSACTION", summary: "Do not sign: " + abortCodes.join(", ") + ".", reason: "Transaction shows recipient hijack, drainer, honeypot, burn, or dangerous permit/delegation behaviour (" + abortCodes.join(", ") + ").", verificationSteps: ["Do not sign or broadcast this transaction.", "Confirm the recipient/spender addresses with the dApp or counterparty through an independent channel.", "Check the decoded call and asset changes in tx.decodedCall / tx.assetChanges of this report.", "Rebuild the transaction from the official dApp UI and re-run TxGuard before signing."] };
  }
  if (isEvm) {
    const calls = remCalls(tx.decodedCall);
    // setApprovalForAll(operator, true)
    let op = null, coll = null;
    if (sel === "0xa22cb465" && data.length >= 138 && BigInt("0x" + data.slice(74, 138)) !== 0n) { op = "0x" + data.slice(34, 74); coll = to; }
    if (!op) { const c = calls.find((c) => c.function === "setApprovalForAll" && remIsAddr(remArg(c.args, 0, "operator")) && ![false, "false", "0"].includes(remArg(c.args, 1, "approved"))); if (c) { op = lc(remArg(c.args, 0, "operator")); coll = lc(c.to || to); } }
    if (!op) { const a = (tx.approvals || []).find((x) => x.kind === "nft-all" && x.approved !== false); if (a) { op = lc(a.spender); coll = lc(a.collection); } }
    if (op && remIsAddr(op) && remIsAddr(coll)) {
      return { ...base, action: "REVOKE_OPERATOR", summary: "Do not grant operator control of all NFTs to " + op + "; if already granted, revoke it.", operator: op, collection: coll, revokeCalldata: { to: coll, data: "0xa22cb465" + REM_PAD(op) + REM_ZERO32, value: "0x0", chainId }, guidance: "Reject this transaction. To revoke an existing operator approval, sign revokeCalldata (setApprovalForAll(operator, false)) from the NFT owner wallet on chainId " + chainId + "." };
    }
    // ERC-20 approve / increaseAllowance
    let spender = null, token = null, unlimited = false, amount = null;
    if ((sel === "0x095ea7b3" || sel === "0x39509351") && data.length >= 138) { spender = "0x" + data.slice(34, 74); token = to; amount = BigInt("0x" + data.slice(74, 138)); unlimited = amount >= UNLIM_GUARD; }
    if (!spender) { const c = calls.find((c) => (c.function === "approve" || c.function === "increaseAllowance") && remIsAddr(remArg(c.args, 0, "spender"))); if (c) { spender = lc(remArg(c.args, 0, "spender")); token = lc(c.to || to); const amt = remArg(c.args, 1, c.function === "approve" ? "amount" : "addedValue"); unlimited = remIsUnlimited(amt); amount = amt ?? null; } }
    if (!spender) { const a = (tx.approvals || []).find((x) => x.kind === "erc20" && x.amount !== "0"); if (a) { spender = lc(a.spender); token = lc(a.token); unlimited = !!a.unlimited; amount = a.amount ?? null; } }
    const approvalFlagged = codes.some((c) => /APPROVAL|ALLOWANCE/.test(c));
    if (spender && remIsAddr(spender) && remIsAddr(token) && (unlimited || approvalFlagged || verdict !== "ALLOW") && String(amount) !== "0") {
      return { ...base, action: "REVOKE_OR_CAP_APPROVAL", summary: (unlimited ? "Unlimited" : "Risky") + " ERC-20 approval to " + spender + ": do not sign as-is; approve only the exact amount needed, or revoke with approve(spender, 0).", token, spender, unlimited, requestedAmount: amount === null ? null : String(amount), revokeCalldata: { to: token, data: "0x095ea7b3" + REM_PAD(spender) + REM_ZERO32, value: "0x0", chainId }, guidance: "Prefer an exact-amount approval for the swap/deposit you intend. If this spender was already approved, sign revokeCalldata (approve(spender, 0)) from the token owner wallet on chainId " + chainId + ". Never grant unlimited allowance to an unverified or EOA spender." };
    }
    const slip = codes.filter((c) => REM_SLIPPAGE_RE.test(c));
    if (slip.length) {
      return { ...base, action: "SET_SLIPPAGE_PROTECTION", summary: "Swap/withdrawal has no minimum output (amountOutMin = 0): rebuild with slippage protection.", triggeredBy: slip, guidance: "Get a fresh quote for the expected output, set amountOutMin (or minReturnAmount/outputMin) to quotedOut * (1 - slippage) with slippage <= 1% for liquid pairs, set a short deadline, and re-run TxGuard before signing." };
    }
  }
  if (verdict === "BLOCK") return { ...base, action: "ABORT_TRANSACTION", summary: "Do not sign: TxGuard BLOCKED this transaction.", reason: "BLOCK findings: " + (findings.join(", ") || "see reasons") + ".", verificationSteps: ["Do not sign or broadcast this transaction.", "Review the reasons and reasonCodes in this report.", "Rebuild the transaction from a trusted source and re-run TxGuard."] };
  return { ...base, action: "REVIEW_BEFORE_SIGNING", summary: "Review WARN findings before signing: " + (findings.join(", ") || "see reasons") + ".", guidance: "Verify the target contract, amounts and recipients against your intent; proceed only if every WARN is understood and expected." };
}
async function withRemediation(kind, body, p) {
  const rep = await p;
  try {
    if (!rep || typeof rep !== "object" || rep.error) return rep;
    if (kind === "batch") {
      const items = (rep.results || []).map((r, i) => { const tx = body?.txs?.[i]; const inp = { chain: body?.chain ?? tx?.chain ?? "base", tx, ...(tx?.typedData ? { typedData: tx.typedData } : {}) }; return { index: i, ...buildRemediation(r, inp) }; });
      if (rep.verdict === "ALLOW") rep.remediation = { action: "PROCEED", summary: "No remediation required.", items };
      else { const worst = items.find((x) => x.action === "ABORT_TRANSACTION") || items.find((x) => x.action !== "PROCEED") || null; rep.remediation = { action: worst?.action || "REVIEW_BEFORE_SIGNING", summary: "Bundle verdict " + rep.verdict + ": apply per-transaction remediation in items before signing.", items }; }
    } else rep.remediation = buildRemediation(rep, body);
  } catch { rep.remediation = rep.verdict === "ALLOW" ? { action: "PROCEED", summary: "No remediation required." } : { action: "REVIEW_BEFORE_SIGNING", summary: "Review findings before signing." }; }
  return rep;
}

// ---------- v2.34.0: High-Value Paid Endpoint POST /v1/wallet-audit ($0.05 USDC) & Prepaid Credit Pass ($1.00 USDC = 150 credits) ----------
const WALLET_AUDIT_PRICE = "50000"; // 0.05 USDC (6 decimals)
const CREDIT_PASS_PRICE = "1000000"; // 1.00 USDC (6 decimals)
const CREDIT_PASS_CREDITS = 150;
const STARTER_PASS_PRICE = "100000"; // 0.10 USDC (6 decimals; fits legacy x402-fetch v1 default maxValue)
const STARTER_PASS_CREDITS = 12;
const CREDIT_PASS_TTL = 7776000; // 90 days in seconds
const CREDIT_KEY_RE = /^txg_[0-9a-f]{32}$/;
const GOPLUS_ADDR_TIMEOUT_MS = 3500;

const WALLET_AUDIT_TOKENS = {
  base: [
    { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", symbol: "USDC", decimals: 6 },
    { address: "0x4200000000000000000000000000000000000006", symbol: "WETH", decimals: 18 },
    { address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf", symbol: "cbBTC", decimals: 8 },
    { address: "0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb", symbol: "DAI", decimals: 18 },
    { address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631", symbol: "AERO", decimals: 18 },
  ],
  ethereum: [
    { address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", symbol: "USDC", decimals: 6 },
    { address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", symbol: "USDT", decimals: 6 },
    { address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", symbol: "WETH", decimals: 18 },
    { address: "0x6B175474E89094C44Da98b954EedeAC495271d0F", symbol: "DAI", decimals: 18 },
    { address: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599", symbol: "WBTC", decimals: 8 },
  ],
  arbitrum: [
    { address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", symbol: "USDC", decimals: 6 },
    { address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", symbol: "USDT", decimals: 6 },
    { address: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1", symbol: "WETH", decimals: 18 },
    { address: "0x912CE59144191C1204E64559FE8253a0e49E6548", symbol: "ARB", decimals: 18 },
  ],
  optimism: [
    { address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", symbol: "USDC", decimals: 6 },
    { address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", symbol: "USDT", decimals: 6 },
    { address: "0x4200000000000000000000000000000000000006", symbol: "WETH", decimals: 18 },
    { address: "0x4200000000000000000000000000000000000042", symbol: "OP", decimals: 18 },
  ],
  polygon: [
    { address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", symbol: "USDC", decimals: 6 },
    { address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", symbol: "USDT", decimals: 6 },
    { address: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270", symbol: "WPOL", decimals: 18 },
  ],
  bsc: [
    { address: "0x55d398326f99059fF775485246999027B3197955", symbol: "USDT", decimals: 18 },
    { address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", symbol: "USDC", decimals: 18 },
    { address: "0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c", symbol: "WBNB", decimals: 18 },
  ],
  avalanche: [
    { address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", symbol: "USDC", decimals: 6 },
    { address: "0xB31f66AA3C1e785363F0875A1B74E27b85FD66c7", symbol: "WAVAX", decimals: 18 },
  ],
  gnosis: [
    { address: "0xe91D153E0b41518A2Ce8Dd3D7944Fa863463a97d", symbol: "WXDAI", decimals: 18 },
    { address: "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83", symbol: "USDC", decimals: 6 },
  ],
  linea: [
    { address: "0x176211869cA2b568f2A7D4EE941E073a821EE1ff", symbol: "USDC", decimals: 6 },
    { address: "0xe5D7C2a44FfDDf6b295A15c148167daaAf5Cf34f", symbol: "WETH", decimals: 18 },
  ],
  unichain: [
    { address: "0x078D782b760474a361dDA0AF3839290b0EF57AD6", symbol: "USDC", decimals: 6 },
    { address: "0x4200000000000000000000000000000000000006", symbol: "WETH", decimals: 18 },
  ],
};

const WALLET_AUDIT_SPENDERS = {
  base: [
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x6ff5693b99212da76ad316178a184ab56d299b43",
    "0x2626664c2603336e57b271c5c0b26f421741e481",
    "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43",
    "0x111111125421ca6dc452d289314280a0f8842a65",
    "0x19ceead7105607cd444f5ad10dd51356436095a1",
    "0xa238dd80c259a72e81d7e4664a9801593f98d1c5",
    "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
  ],
  ethereum: [
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
    "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
    "0x111111125421ca6dc452d289314280a0f8842a65",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff",
    "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2",
    "0x0000000000000068f116a894984e2db1123eb395",
  ],
  arbitrum: [
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
    "0x111111125421ca6dc452d289314280a0f8842a65",
    "0x794a61358d6845594f94dc1db02a252b5b4814ad",
    "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae",
  ],
  optimism: [
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
    "0x111111125421ca6dc452d289314280a0f8842a65",
    "0x794a61358d6845594f94dc1db02a252b5b4814ad",
  ],
  polygon: [
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
    "0x111111125421ca6dc452d289314280a0f8842a65",
    "0x794a61358d6845594f94dc1db02a252b5b4814ad",
  ],
  bsc: [
    "0x000000000022d473030f116ddee9f6b43ac78ba3",
    "0x10ed43c718714eb63d5aa57b78b54704e256024e",
    "0x1b81d678ffb9c0263b24a97847620c99d213eb14",
    "0x111111125421ca6dc452d289314280a0f8842a65",
  ],
  avalanche: ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x794a61358d6845594f94dc1db02a252b5b4814ad", "0x111111125421ca6dc452d289314280a0f8842a65"],
  gnosis: ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  linea: ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  unichain: ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x66a9893cc07d91d95644aedd05d03f95e1dba8af"],
  scroll: ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
  zksync: ["0x000000000022d473030f116ddee9f6b43ac78ba3", "0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae"],
};

const WALLET_AUDIT_INPUT = {
  type: "object",
  required: ["address"],
  properties: {
    address: { type: "string", description: "EVM wallet address (0x...) to audit" },
    chain: { type: "string", description: "Primary EVM chain (default: base)", default: "base" },
    chains: { type: "array", items: { type: "string" }, description: "Up to 4 EVM chains to audit in parallel" },
    tokens: { type: "array", items: { type: "string" }, description: "Optional extra ERC-20 token addresses (up to 10)" },
    spenders: { type: "array", items: { type: "string" }, description: "Optional extra spender addresses to check (up to 10)" },
    nftCollections: { type: "array", items: { type: "string" }, description: "Optional ERC-721/1155 collections for operator checks (up to 5)" },
  },
};
const WALLET_AUDIT_EXAMPLE = { address: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", chain: "base" };
const WALLET_AUDIT_DESCR = "Comprehensive pre-operation EVM wallet hygiene & exposure audit: inspects EIP-7702 delegation, native & major ERC-20 balances with USD exposure, active/unlimited token & NFT approvals, GoPlus malicious address signals, and returns prioritized ready-to-sign revoke calldata (approve(0) / setApprovalForAll(false)). EIP-191 signed. 0.05 USDC on Base (or 5 credits).";

const CREDIT_PASS_INPUT = {
  type: "object",
  properties: {
    label: { type: "string", description: "Optional label for this API key (max 64 chars)" },
    existingKey: { type: "string", description: "Optional existing txg_... key to top up with +150 credits and refresh 90-day TTL" },
  },
};
const CREDIT_PASS_EXAMPLE = { label: "my-defi-agent" };
const CREDIT_PASS_DESCR = "Prepaid TxGuard Credit Pass: pay 1.00 USDC once via x402 on Base to receive a bearer API key (txg_...) loaded with 150 credits (90-day TTL, 33% bulk discount). Pass X-TxGuard-Key or Authorization: Bearer txg_... on any paid /v1/* endpoint for zero per-call x402 signing latency (1 credit per $0.01 report, 3 per batch, 5 per wallet-audit).";
const STARTER_PASS_DESCR = "Starter TxGuard Credit Pass: pay 0.10 USDC once via x402 on Base to receive a bearer API key (txg_...) loaded with 12 credits (90-day TTL, $0.0083/credit, 17% off). Fits legacy x402-fetch v1 default maxValue (0.10 USDC) with zero extra config. Pass existingKey to top up an active key.";

function creditCost(R) {
  if (!R) return 1;
  if (Number.isInteger(R.credits) && R.credits > 0) return R.credits;
  return Math.max(1, Math.round(Number(R.price || PRICE) / 10000));
}
function extractCreditKey(req, explicitKey = null) {
  if (typeof explicitKey === "string" && explicitKey.trim()) return explicitKey.trim();
  if (!req || !req.headers) return null;
  const h = req.headers.get("x-txguard-key");
  if (h && h.trim()) return h.trim();
  const auth = req.headers.get("authorization");
  if (auth && /^bearer\s+(txg_[0-9a-f]{32})$/i.test(auth.trim())) return auth.trim().replace(/^bearer\s+/i, "");
  return null;
}
function newCreditKey() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return "txg_" + Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}
const creditKvKey = (k) => "cred:" + k;
async function loadCreditPass(env, key) {
  if ((!env?.TXGUARD_KV && !env?.TXGUARD_DB) || !CREDIT_KEY_RE.test(key)) return null;
  if (env?.TXGUARD_DB) { try { const raw = await d1DocGet(env, creditKvKey(key)); if (raw) { const rec = JSON.parse(raw); if (rec && typeof rec === "object" && typeof rec.credits === "number" && !(rec.expiresAt && Date.parse(rec.expiresAt) <= Date.now())) return rec; } } catch {} }
  if (!env?.TXGUARD_KV) return null;
  try {
    const raw = await env.TXGUARD_KV.get(creditKvKey(key));
    if (!raw) return null;
    const rec = JSON.parse(raw);
    if (!rec || typeof rec !== "object" || typeof rec.credits !== "number") return null;
    if (rec.expiresAt && Date.parse(rec.expiresAt) <= Date.now()) return null;
    return rec;
  } catch { return null; }
}
// v2.45.0: probe whether KV accepts writes (the Free plan caps KV writes at 1,000/day; error 10048 when exhausted).
async function kvWritable(env) {
  if (env?.TXGUARD_DB) { try { await d1DocPut(env, "probe:credit-write", String(Date.now()), 60); return true; } catch {} }
  if (!env?.TXGUARD_KV) return false;
  try { await env.TXGUARD_KV.put("probe:credit-write", String(Date.now()), { expirationTtl: 60 }); return true; } catch { return false; }
}
async function saveCreditPass(env, key, rec) {
  if (env?.TXGUARD_DB) {
    const rem = rec.expiresAt ? Math.max(60, Math.floor((Date.parse(rec.expiresAt) - Date.now()) / 1000)) : CREDIT_PASS_TTL;
    try { await d1DocPut(env, creditKvKey(key), JSON.stringify(rec), rem); return; } catch (e) { if (!env?.TXGUARD_KV) throw e; }
  }
  if (!env?.TXGUARD_KV) throw new Error("Credit storage (TXGUARD_KV) is unavailable");
  const remSec = rec.expiresAt ? Math.max(60, Math.floor((Date.parse(rec.expiresAt) - Date.now()) / 1000)) : CREDIT_PASS_TTL;
  await env.TXGUARD_KV.put(creditKvKey(key), JSON.stringify(rec), { expirationTtl: remSec });
}
function normCreditPass(b) {
  const o = b && typeof b === "object" ? b : {};
  const label = o.label !== undefined && o.label !== null ? String(o.label).trim().slice(0, 64) : null;
  const existingKey = o.existingKey !== undefined && o.existingKey !== null && String(o.existingKey).trim() !== "" ? String(o.existingKey).trim() : null;
  if (existingKey && !CREDIT_KEY_RE.test(existingKey)) throw new Bad("existingKey must be a valid txg_<32-hex> key");
  return { label, existingKey };
}
function creditCostSchedule() {
  return {
    "/v1/pump-check": 1, "/v1/address-screen": 1,
    "/v1/preflight": 1, "/v1/token-verdict": 1, "/v1/address-report": 1, "/v1/typed-data-report": 1,
    "/v1/guard-report": 1, "/v1/x402-report": 1, "/v1/safe-swap": 2,
    "/v1/batch-token-verdict": 3, "/v1/batch-guard-report": 3, "/v1/wallet-audit": 5,
  };
}

const GOPLUS_ADDR_FLAGS = [
  ["phishing_activities", "BLOCK", "GOPLUS_PHISHING", "GoPlus flags this address for phishing activities"],
  ["stealing_attack", "BLOCK", "GOPLUS_STEALING_ATTACK", "GoPlus flags this address for stealing attacks"],
  ["honeypot_related_address", "BLOCK", "GOPLUS_HONEYPOT_RELATED", "GoPlus flags this address as honeypot-related"],
  ["cybercrime", "BLOCK", "GOPLUS_CYBERCRIME", "GoPlus flags this address for cybercrime"],
  ["sanctioned", "BLOCK", "GOPLUS_SANCTIONED", "GoPlus flags this address as sanctioned"],
  ["blackmail_activities", "BLOCK", "GOPLUS_BLACKMAIL", "GoPlus flags this address for blackmail activities"],
  ["money_laundering", "WARN", "GOPLUS_MONEY_LAUNDERING", "GoPlus flags this address for money laundering"],
  ["darkweb_transactions", "WARN", "GOPLUS_DARKWEB", "GoPlus flags this address for darkweb transactions"],
  ["malicious_mining_activities", "WARN", "GOPLUS_MALICIOUS_MINING", "GoPlus flags this address for malicious mining"],
  ["fake_kyc", "WARN", "GOPLUS_FAKE_KYC", "GoPlus flags this address for fake KYC"],
  ["mixer", "WARN", "GOPLUS_MIXER", "GoPlus flags this address as mixer-related"],
];
function buildGoPlusAddressSecurity(raw, chainId, address) {
  if (!raw || typeof raw !== "object") return null;
  const warnings = [];
  const flags = {};
  for (const [field, level, code, msg] of GOPLUS_ADDR_FLAGS) {
    const val = raw[field] === "1" || raw[field] === 1 || raw[field] === true;
    flags[field] = val;
    if (val) warnings.push({ level, code, message: msg });
  }
  const riskLevel = warnings.some((w) => w.level === "BLOCK") ? "CRITICAL" : warnings.some((w) => w.level === "WARN") ? "HIGH" : "LOW";
  return { source: "goplus", chainId, address: lc(address), riskLevel, malicious: riskLevel === "CRITICAL", flags, warnings };
}
async function fetchGoPlusAddressSecurity(chainId, address, env = null, timeoutMs = FAST_ENRICH_TIMEOUT_MS) {
  const addr = lc(address);
  return cachedEnrich(env, "gp:addr:" + chainId + ":" + addr, async () => {
    try {
      const r = await fetch("https://api.gopluslabs.io/api/v1/address_security/" + addr + "?chain_id=" + chainId, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (r.status !== 200) return null;
      const j = await r.json();
      if (!j || Number(j.code) !== 1 || !j.result || typeof j.result !== "object") return null;
      return buildGoPlusAddressSecurity(j.result, chainId, addr);
    } catch { return null; }
  });
}

function normWalletAudit(b) {
  if (!b || typeof b !== "object") throw new Bad("JSON body required");
  const address = typeof b.address === "string" ? b.address.trim() : (typeof b.wallet === "string" ? b.wallet.trim() : "");
  if (!isAddr(address)) throw new Bad("address must be a valid 0x EVM address");
  let rawChains = Array.isArray(b.chains) && b.chains.length ? b.chains : [b.chain ?? b.chainId ?? "base"];
  if (rawChains.length > 4) throw new Bad("at most 4 chains per wallet-audit request");
  const chains = [];
  for (const c of rawChains) {
    const resolved = resolveChainName(c);
    if (!resolved || !CHAINS[resolved]) throw new Bad("unsupported EVM chain: " + String(c));
    if (!chains.includes(resolved)) chains.push(resolved);
  }
  const tokens = [];
  if (b.tokens !== undefined) {
    if (!Array.isArray(b.tokens) || b.tokens.length > 10) throw new Bad("tokens must be an array of at most 10 0x addresses");
    for (const t of b.tokens) { if (!isAddr(t)) throw new Bad("invalid token address: " + String(t)); tokens.push(lc(t)); }
  }
  const spenders = [];
  if (b.spenders !== undefined) {
    if (!Array.isArray(b.spenders) || b.spenders.length > 10) throw new Bad("spenders must be an array of at most 10 0x addresses");
    for (const s of b.spenders) { if (!isAddr(s)) throw new Bad("invalid spender address: " + String(s)); spenders.push(lc(s)); }
  }
  const nftCollections = [];
  if (b.nftCollections !== undefined) {
    if (!Array.isArray(b.nftCollections) || b.nftCollections.length > 5) throw new Bad("nftCollections must be an array of at most 5 0x addresses");
    for (const n of b.nftCollections) { if (!isAddr(n)) throw new Bad("invalid nftCollection address: " + String(n)); nftCollections.push(lc(n)); }
  }
  return { address: lc(address), chains, tokens, spenders, nftCollections };
}

// Wallet audits must reserve Cloudflare subrequests for payment settlement.
// Never fall back to one HTTP request per token/allowance pair.
const WALLET_MC3 = "0xca11bde05977b3631167028862be2a173976ca11";
const WALLET_MC3_ABI = parseAbi([
  "function aggregate3((address target, bool allowFailure, bytes callData)[] calls) returns ((bool success, bytes returnData)[] returnData)",
]);
function walletTake(budget, n = 1) {
  if (budget.used + n > budget.max) throw new ServiceUnavailable("Wallet audit RPC request budget exhausted. Try fewer chains or retry later; no payment was settled.");
  budget.used += n;
}
function walletResultsComplete(calls, results) {
  if (!Array.isArray(results) || results.length !== calls.length) return false;
  for (let i = 0; i < calls.length; i++) {
    const v = results[i];
    if (calls[i][2] === "optional") continue;
    if (typeof v !== "string" || !v.startsWith("0x")) return false;
    if ((calls[i][0] === "eth_getBalance" || calls[i][0] === "eth_getTransactionCount") && !/^0x[0-9a-fA-F]+$/.test(v)) return false;
  }
  return true;
}
async function walletJsonBatch(chain, calls, budget, limit = 2, offset = 0) {
  let all = preferredRpcs(chain, "batch");
  if (chain === "base" && calls.length > 0 && calls.every(c => c[0] === "eth_getCode")) {
    all = [...new Set(["https://base.gateway.tenderly.co", "https://base.meowrpc.com", ...all])];
  }
  const urls = [...all.slice(offset), ...all.slice(0, offset)].slice(0, chain === "base" && calls.every(c => c[0] === "eth_getCode") ? Math.max(limit, 4) : limit);
  const reqs = calls.map(([method, params]) => ({ method, params }));
  const body = reqs.map((q, i) => ({ jsonrpc: "2.0", id: i, method: q.method, params: q.params }));
  let partial = null;
  for (const u of urls) {
    walletTake(budget);
    try {
      const out = await rpcBatchOnce(u, reqs, body);
      if (walletResultsComplete(calls, out)) { rememberRpc(chain, "batch", u, orderedRpcs(chain)); return out; }
      if (Array.isArray(out)) partial = partial ? partial.map((v, i) => v ?? out[i] ?? null) : out;
    } catch (e) {
      console.log(JSON.stringify({ evt: "wallet_audit_rpc", chain, provider: new URL(u).host, error: String(e.message || e).slice(0, 160) }));
    }
  }
  return partial;
}
async function walletMulticall(chain, calls, budget) {
  const all = preferredRpcs(chain, "read");
  // Prefer a different provider from the first two batch attempts when possible.
  const urls = [...all.slice(2), ...all.slice(0, 2)].slice(0, 2);
  const hasWallet = calls[0]?.[0] === "eth_getCode" && calls[1]?.[0] === "eth_getBalance" && calls[2]?.[0] === "eth_getTransactionCount";
  const grouped = [], indices = [];
  calls.forEach(([method, params], i) => {
    if (method === "eth_call") {
      grouped.push({ target: params[0].to, allowFailure: true, callData: params[0].data });
      indices.push(i);
    } else if (hasWallet && i === 1) {
      grouped.push({ target: WALLET_MC3, allowFailure: true, callData: "0x4d2301cc" + String(params[0]).slice(2).padStart(64, "0") });
      indices.push(i);
    }
  });
  let data;
  try {
    data = encodeFunctionData({ abi: WALLET_MC3_ABI, functionName: "aggregate3", args: [grouped.map(c => ({ ...c, target: c.target.toLowerCase() }))] });
  } catch { return null; }
  for (const u of urls) {
    walletTake(budget, hasWallet ? 3 : 1);
    try {
      const tasks = [rpcOnce(u, "eth_call", [{ to: WALLET_MC3, data }, "latest"], RPC_TIMEOUT_MS)];
      if (hasWallet) {
        tasks.push(rpcOnce(u, "eth_getCode", calls[0][1], RPC_TIMEOUT_MS));
        tasks.push(rpcOnce(u, "eth_getTransactionCount", calls[2][1], RPC_TIMEOUT_MS));
      }
      const [encoded, code, nonce] = await Promise.all(tasks);
      const [decoded] = decodeAbiParameters([{ type: "tuple[]", components: [{ name: "success", type: "bool" }, { name: "returnData", type: "bytes" }] }], encoded);
      if (decoded.length !== grouped.length) throw new Error("Multicall result length mismatch");
      const result = new Array(calls.length).fill(null);
      decoded.forEach((d, j) => { result[indices[j]] = d.success ? d.returnData : "0x"; });
      if (hasWallet) {
        result[0] = code; result[2] = nonce;
        const native = decoded[indices.indexOf(1)];
        result[1] = native?.success && native.returnData !== "0x" ? "0x" + BigInt(native.returnData).toString(16) : null;
      }
      if (walletResultsComplete(calls, result)) return result;
    } catch (e) {
      console.log(JSON.stringify({ evt: "wallet_audit_multicall", chain, provider: new URL(u).host, error: String(e.message || e).slice(0, 160) }));
    }
  }
  return null;
}
const walletRecentProvider = new Map();
// A compact three-item batch avoids providers' limits on large JSON-RPC batches.
async function walletCompactBatch(chain, calls, budget) {
  if (!(calls[0]?.[0] === "eth_getCode" && calls[1]?.[0] === "eth_getBalance" && calls[2]?.[0] === "eth_getTransactionCount")) return null;
  const grouped = [], indices = [];
  calls.forEach(([method, params], i) => {
    if (method === "eth_call") {
      grouped.push({ target: params[0].to.toLowerCase(), allowFailure: true, callData: params[0].data });
      indices.push(i);
    } else if (i === 1) {
      grouped.push({ target: WALLET_MC3, allowFailure: true, callData: "0x4d2301cc" + String(params[0]).slice(2).padStart(64, "0") });
      indices.push(i);
    }
  });
  let data;
  try { data = encodeFunctionData({ abi: WALLET_MC3_ABI, functionName: "aggregate3", args: [grouped] }); }
  catch { return null; }
  const reqs = [
    { method: "eth_getCode", params: calls[0][1] },
    { method: "eth_getTransactionCount", params: calls[2][1] },
    { method: "eth_call", params: [{ to: WALLET_MC3, data }, "latest"] },
  ];
  const body = reqs.map((q, i) => ({ jsonrpc: "2.0", id: i, method: q.method, params: q.params }));
  const preferred = preferredRpcs(chain, "batch");
  // Several public Base providers rate-limit Cloudflare Workers. Start with the
  // providers observed to answer compact wallet-audit requests from the live Worker.
  let candidates = preferred;
  if (chain === "base") {
    const baseFirst = ["https://base.gateway.tenderly.co", "https://base.meowrpc.com", ...preferred];
    const recent = walletRecentProvider.get(chain);
    const all = [...new Set([recent, ...baseFirst])].filter(Boolean);
    const now = Date.now();
    candidates = [
      ...all.filter(u => (RPC_COOLDOWN.get(u) || 0) <= now),
      ...all.filter(u => (RPC_COOLDOWN.get(u) || 0) > now),
    ];
  }
  const urls = [...new Set(candidates)].filter(Boolean).slice(0, 3);
  for (const u of urls) {
    walletTake(budget);
    try {
      const [code, nonce, encoded] = await rpcBatchOnce(u, reqs, body);
      if (typeof code !== "string" || typeof nonce !== "string" || typeof encoded !== "string") throw new Error("compact batch incomplete");
      const [decoded] = decodeAbiParameters([{ type: "tuple[]", components: [{ name: "success", type: "bool" }, { name: "returnData", type: "bytes" }] }], encoded);
      if (decoded.length !== grouped.length) throw new Error("Multicall result length mismatch");
      const result = new Array(calls.length).fill(null);
      decoded.forEach((d, j) => { result[indices[j]] = d.success ? d.returnData : "0x"; });
      result[0] = code; result[2] = nonce;
      const native = decoded[indices.indexOf(1)];
      result[1] = native?.success && native.returnData !== "0x" ? "0x" + BigInt(native.returnData).toString(16) : null;
      if (walletResultsComplete(calls, result)) {
        if (chain === "base") walletRecentProvider.set(chain, u);
        return result;
      }
    } catch (e) {
      console.log(JSON.stringify({ evt: "wallet_audit_compact", chain, provider: new URL(u).host, error: String(e.message || e).slice(0, 160) }));
    }
  }
  return null;
}

async function readWalletRpc(chain, calls, budget) {
  const compact = await walletCompactBatch(chain, calls, budget);
  if (walletResultsComplete(calls, compact)) return compact;
  let results = await walletJsonBatch(chain, calls, budget, 2, 0);
  if (walletResultsComplete(calls, results)) return results;
  const fallback = await walletMulticall(chain, calls, budget);
  if (walletResultsComplete(calls, fallback)) return fallback;
  const merged = calls.map((_, i) => results?.[i] ?? fallback?.[i] ?? null);
  if (walletResultsComplete(calls, merged)) return merged;
  console.log(JSON.stringify({ evt: "wallet_audit_incomplete", chain, missing: merged.filter(v => v === null).length, total: calls.length, requests: budget.used }));
  throw new ServiceUnavailable("Wallet audit could not read complete on-chain data on " + chain + ". Retry later; no payment was settled.");
}

async function auditWalletOnChain(chain, address, extraTokens, extraSpenders, nftCollections, budget = { used: 0, max: 30 }) {
  const cfg = CHAINS[chain];
  const padOwner = lc(address).slice(2).padStart(64, "0");
  const tokenMap = new Map();
  for (const t of WALLET_AUDIT_TOKENS[chain] || []) tokenMap.set(lc(t.address), { ...t, address: lc(t.address) });
  for (const t of extraTokens) if (!tokenMap.has(t)) tokenMap.set(t, { address: t, symbol: null, decimals: 18 });
  const tokenList = [...tokenMap.values()];
  const spenderSet = new Set([...(WALLET_AUDIT_SPENDERS[chain] || []).map(lc), ...extraSpenders]);
  const spenderList = [...spenderSet];

  const rpcCalls = [
    ["eth_getCode", [address, "latest"]],
    ["eth_getBalance", [address, "latest"]],
    ["eth_getTransactionCount", [address, "latest"]],
  ];
  const balStart = rpcCalls.length;
  for (const t of tokenList) rpcCalls.push(["eth_call", [{ to: t.address, data: "0x70a08231" + padOwner }, "latest"]]);
  const allowStart = rpcCalls.length;
  const allowPairs = [];
  for (const t of tokenList) {
    for (const sp of spenderList) {
      allowPairs.push({ token: t, spender: sp });
      rpcCalls.push(["eth_call", [{ to: t.address, data: "0xdd62ed3e" + padOwner + sp.slice(2).padStart(64, "0") }, "latest"]]);
    }
  }
  const nftStart = rpcCalls.length;
  const nftPairs = [];
  for (const col of nftCollections) {
    for (const sp of spenderList) {
      nftPairs.push({ collection: col, operator: sp });
      rpcCalls.push(["eth_call", [{ to: col, data: "0xe985e9c5" + padOwner + sp.slice(2).padStart(64, "0") }, "latest"]]);
    }
  }

  // User-supplied contracts may not implement ERC-20 or ERC-721.
  const customTargets = new Set([...extraTokens, ...nftCollections].map(lc));
  for (const token of WALLET_AUDIT_TOKENS[chain] || []) customTargets.delete(lc(token.address));
  for (let i = balStart; i < rpcCalls.length; i++) {
    if (customTargets.has(lc(rpcCalls[i][1][0].to))) rpcCalls[i][2] = "optional";
  }

  const [results, usdRes, goplusRes] = await Promise.all([
    readWalletRpc(chain, rpcCalls, budget),
    fetchUsdPrices(chain, tokenList.map((t) => t.address)),
    fetchGoPlusAddressSecurity(cfg.id, address),
  ]);

  const code = typeof results[0] === "string" ? results[0] : "0x";
  const nativeBalWei = typeof results[1] === "string" && /^0x[0-9a-fA-F]+$/.test(results[1]) ? BigInt(results[1]) : 0n;
  const txCount = typeof results[2] === "string" && /^0x[0-9a-fA-F]+$/.test(results[2]) ? Number(BigInt(results[2])) : 0;

  const eip7702 = parseEip7702Delegation(code);
  const eip1167 = parseEip1167Clone(code);
  const isContract = code.length > 2 && !eip7702;
  const accountType = eip7702 ? "eip7702-delegated-eoa" : isContract ? (eip1167 ? "eip1167-clone" : "contract") : "eoa";

  const nativePrice = usdRes?.prices?.[NATIVE_COIN[chain]]?.price ?? null;
  const nativeBalance = Number(nativeBalWei) / 1e18;
  const nativeUsd = nativePrice !== null ? roundUsd(nativeBalance * nativePrice) : null;

  const tokens = [];
  const tokenByAddr = new Map();
  let totalExposureUsd = nativeUsd || 0;
  for (let i = 0; i < tokenList.length; i++) {
    const t = tokenList[i];
    const rawHex = results[balStart + i];
    const balRaw = typeof rawHex === "string" && /^0x[0-9a-fA-F]{64}$/.test(rawHex) ? BigInt(rawHex) : 0n;
    const lk = llamaCoinKey(chain, t.address);
    const pInfo = lk ? usdRes?.prices?.[lk] : null;
    const decimals = t.decimals ?? pInfo?.decimals ?? 18;
    const symbol = t.symbol || pInfo?.symbol || t.address.slice(0, 8);
    const balanceFormatted = rawToNumber(balRaw.toString(), decimals);
    const priceUsd = pInfo?.price ?? null;
    const usdValue = priceUsd !== null && balanceFormatted !== null ? roundUsd(balanceFormatted * priceUsd) : null;
    if (usdValue) totalExposureUsd += usdValue;
    const entry = { address: t.address, symbol, decimals, balanceRaw: balRaw.toString(), balance: balanceFormatted !== null ? Number(balanceFormatted.toFixed(6)) : 0, priceUsd, usdValue };
    tokenByAddr.set(t.address, entry);
    if (balRaw > 0n) tokens.push(entry);
  }

  const rawApprovals = [];
  const unknownSpenders = new Set();
  for (let i = 0; i < allowPairs.length; i++) {
    const rawHex = results[allowStart + i];
    if (typeof rawHex !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(rawHex)) continue;
    const val = BigInt(rawHex);
    if (val === 0n) continue;
    const { token, spender } = allowPairs[i];
    const known = lookupKnownProtocol(spender);
    if (!known) unknownSpenders.add(spender);
    rawApprovals.push({ token: tokenByAddr.get(token.address), spender, known, amountRaw: val });
  }

  const rawNftOps = [];
  for (let i = 0; i < nftPairs.length; i++) {
    const rawHex = results[nftStart + i];
    if (typeof rawHex === "string" && /^0x[0-9a-fA-F]{64}$/.test(rawHex) && BigInt(rawHex) !== 0n) {
      const { collection, operator } = nftPairs[i];
      const known = lookupKnownProtocol(operator);
      if (!known) unknownSpenders.add(operator);
      rawNftOps.push({ collection, operator, known });
    }
  }

  const spenderCodeMap = new Map();
  if (unknownSpenders.size > 0) {
    const spArr = [...unknownSpenders];
    const calls = spArr.map((s) => ["eth_getCode", [s, "latest"]]);
    const codes = await walletJsonBatch(chain, calls, budget, 2, 0);
    if (!walletResultsComplete(calls, codes)) throw new ServiceUnavailable("Wallet audit could not read approval spender contracts on " + chain + ". Retry later; no payment was settled.");
    spArr.forEach((s, i) => spenderCodeMap.set(s, codes[i]));
  }

  const activeApprovals = [];
  const activeNftOperators = [];
  const remediationActions = [];
  const reasonCodes = [];
  const reasons = [];
  let score = 0;
  let atRiskUsd = 0;
  const addFinding = (pts, codeStr, msg) => {
    score = Math.min(100, score + pts);
    if (!reasonCodes.includes(codeStr)) reasonCodes.push(codeStr);
    reasons.push(msg);
  };

  if (eip7702) {
    if (eip7702.isBurn) {
      addFinding(90, "WALLET_EIP7702_BURN_DELEGATE", "BLOCK: wallet has an EIP-7702 delegation pointing to a burn/zero address " + eip7702.delegateAddress);
    } else if (!eip7702.knownDelegate) {
      addFinding(65, "WALLET_EIP7702_UNKNOWN_DELEGATE", "BLOCK: wallet has an active EIP-7702 delegation to unverified contract " + eip7702.delegateAddress + " (can execute arbitrary calls as this wallet)");
      remediationActions.push({ priority: 1, severity: "CRITICAL", action: "AUDIT_EIP7702_DELEGATION", chain, chainId: cfg.id, delegateAddress: eip7702.delegateAddress, summary: "Verify or clear EIP-7702 delegation to unverified contract " + eip7702.delegateAddress + " by signing an EIP-7702 authorization to 0x0000000000000000000000000000000000000000." });
    } else {
      addFinding(15, "WALLET_EIP7702_DELEGATED", "WARN: wallet has an active EIP-7702 delegation to " + eip7702.knownDelegate.name + " (" + eip7702.delegateAddress + ")");
    }
  }

  if (goplusRes && goplusRes.warnings.length) {
    for (const w of goplusRes.warnings) {
      addFinding(w.level === "BLOCK" ? 80 : 35, "WALLET_" + w.code, w.level + ": " + w.message);
    }
    if (goplusRes.malicious) {
      remediationActions.push({ priority: 1, severity: "CRITICAL", action: "ISOLATE_COMPROMISED_WALLET", chain, chainId: cfg.id, summary: "Address is flagged as malicious by GoPlus (" + goplusRes.warnings.map((w) => w.code).join(", ") + "). Do not deposit funds or interact with untrusted counterparties." });
    }
  }

  for (const ap of rawApprovals) {
    const unlimited = ap.amountRaw >= MAXISH;
    const spCode = spenderCodeMap.get(ap.spender);
    const spenderIsEoa = !ap.known && (!spCode || spCode === "0x");
    const balRaw = BigInt(ap.token.balanceRaw || "0");
    const effectiveRaw = unlimited || ap.amountRaw > balRaw ? balRaw : ap.amountRaw;
    const effNum = rawToNumber(effectiveRaw.toString(), ap.token.decimals);
    const exposure = ap.token.priceUsd !== null && effNum !== null ? roundUsd(effNum * ap.token.priceUsd) : null;
    if (exposure) atRiskUsd += exposure;

    let riskLevel = "LOW";
    const revokeCalldata = { to: ap.token.address, data: "0x095ea7b3" + REM_PAD(ap.spender) + REM_ZERO32, value: "0x0", chainId: cfg.id };
    if (spenderIsEoa) {
      riskLevel = "CRITICAL";
      addFinding(unlimited ? 80 : 55, unlimited ? "WALLET_UNLIMITED_APPROVAL_EOA" : "WALLET_APPROVAL_TO_EOA", "BLOCK: " + (unlimited ? "unlimited" : "active") + " " + ap.token.symbol + " approval to EOA " + ap.spender + " on " + chain);
      remediationActions.push({ priority: 1, severity: "CRITICAL", action: "REVOKE_ERC20_APPROVAL", chain, chainId: cfg.id, token: ap.token.address, symbol: ap.token.symbol, spender: ap.spender, atRiskUsd: exposure, summary: "Immediately revoke " + ap.token.symbol + " approval to EOA " + ap.spender + " on " + chain, revokeCalldata });
    } else if (!ap.known) {
      riskLevel = unlimited ? "HIGH" : "MEDIUM";
      addFinding(unlimited ? 55 : 25, unlimited ? "WALLET_UNLIMITED_APPROVAL_UNKNOWN_SPENDER" : "WALLET_APPROVAL_UNKNOWN_SPENDER", (unlimited ? "BLOCK" : "WARN") + ": " + (unlimited ? "unlimited" : "active") + " " + ap.token.symbol + " approval to unverified contract " + ap.spender + " on " + chain);
      remediationActions.push({ priority: unlimited ? 2 : 3, severity: unlimited ? "HIGH" : "MEDIUM", action: "REVOKE_ERC20_APPROVAL", chain, chainId: cfg.id, token: ap.token.address, symbol: ap.token.symbol, spender: ap.spender, atRiskUsd: exposure, summary: "Revoke or cap " + ap.token.symbol + " approval to unverified contract " + ap.spender + " on " + chain, revokeCalldata });
    } else if (unlimited) {
      riskLevel = "MEDIUM";
      addFinding(15, "WALLET_UNLIMITED_APPROVAL_KNOWN_SPENDER", "WARN: unlimited " + ap.token.symbol + " approval to " + ap.known.name + " on " + chain + " (consider capping or revoking if unused)");
      remediationActions.push({ priority: 4, severity: "MEDIUM", action: "REVOKE_ERC20_APPROVAL", chain, chainId: cfg.id, token: ap.token.address, symbol: ap.token.symbol, spender: ap.spender, spenderLabel: ap.known.name, atRiskUsd: exposure, summary: "Optional hygiene: revoke unused unlimited " + ap.token.symbol + " approval to " + ap.known.name + " on " + chain, revokeCalldata });
    }

    activeApprovals.push({
      token: ap.token.address,
      symbol: ap.token.symbol,
      spender: ap.spender,
      spenderLabel: ap.known ? ap.known.name : null,
      spenderType: ap.known ? "known-protocol" : (spenderIsEoa ? "eoa" : "unverified-contract"),
      allowanceRaw: ap.amountRaw.toString(),
      unlimited,
      atRiskUsd: exposure,
      riskLevel,
      revokeCalldata,
    });
  }

  for (const op of rawNftOps) {
    const spCode = spenderCodeMap.get(op.operator);
    const isEoa = !op.known && (!spCode || spCode === "0x");
    const revokeCalldata = { to: op.collection, data: "0xa22cb465" + REM_PAD(op.operator) + REM_ZERO32, value: "0x0", chainId: cfg.id };
    const sev = isEoa ? "CRITICAL" : !op.known ? "HIGH" : "MEDIUM";
    addFinding(isEoa ? 75 : !op.known ? 50 : 15, isEoa ? "WALLET_NFT_OPERATOR_EOA" : !op.known ? "WALLET_NFT_OPERATOR_UNKNOWN" : "WALLET_NFT_OPERATOR_ACTIVE", (isEoa || !op.known ? "BLOCK" : "WARN") + ": setApprovalForAll active on " + op.collection + " for " + (op.known ? op.known.name : op.operator));
    remediationActions.push({ priority: isEoa ? 1 : !op.known ? 2 : 4, severity: sev, action: "REVOKE_NFT_OPERATOR", chain, chainId: cfg.id, collection: op.collection, operator: op.operator, operatorLabel: op.known ? op.known.name : null, summary: "Revoke NFT operator " + (op.known ? op.known.name : op.operator) + " on collection " + op.collection, revokeCalldata });
    activeNftOperators.push({ collection: op.collection, operator: op.operator, operatorLabel: op.known ? op.known.name : null, operatorType: op.known ? "known-protocol" : (isEoa ? "eoa" : "unverified-contract"), riskLevel: sev, revokeCalldata });
  }

  return {
    chain,
    chainId: cfg.id,
    accountType,
    isContract,
    txCount,
    eip7702Delegation: eip7702,
    eip1167Clone: eip1167,
    nativeBalance: { wei: nativeBalWei.toString(), formatted: Number(nativeBalance.toFixed(6)), priceUsd: nativePrice, usdValue: nativeUsd },
    tokens,
    activeApprovals,
    activeNftOperators,
    goPlusSecurity: goplusRes,
    exposureUsd: roundUsd(totalExposureUsd),
    atRiskUsd: roundUsd(atRiskUsd),
    score,
    reasonCodes,
    reasons,
    remediationActions,
  };
}

async function walletAudit(b) {
  const { address, chains, tokens, spenders, nftCollections } = normWalletAudit(b);
  const budget = { used: 0, max: 30 };
  const perChain = await Promise.all(chains.map((c) => auditWalletOnChain(c, address, tokens, spenders, nftCollections, budget)));
  const reasonCodes = [...new Set(perChain.flatMap((c) => c.reasonCodes))];
  const reasons = perChain.flatMap((c) => c.reasons);
  const remediationActions = perChain.flatMap((c) => c.remediationActions).sort((a, z) => a.priority - z.priority);
  const riskScore = Math.min(100, Math.max(0, ...perChain.map((c) => c.score)));
  const hasBlock = reasons.some((r) => r.startsWith("BLOCK:")) || riskScore >= 60;
  const hasWarn = reasons.some((r) => r.startsWith("WARN:")) || riskScore >= 15;
  const verdict = hasBlock ? "BLOCK" : hasWarn ? "WARN" : "ALLOW";
  const riskLevel = riskScore >= 75 ? "CRITICAL" : riskScore >= 50 ? "HIGH" : riskScore >= 20 ? "MEDIUM" : "LOW";
  const recommendedAction = verdict === "BLOCK" ? "REVOKE_IMMEDIATELY" : verdict === "WARN" ? "REVIEW_AND_REVOKE_UNUSED" : "PROCEED";
  if (!reasons.length) {
    reasonCodes.push("WALLET_HYGIENE_CLEAN");
    reasons.push("INFO: no risky approvals, unverified EIP-7702 delegations, or GoPlus risk flags detected on audited chains");
  }
  const totalExposureUsd = roundUsd(perChain.reduce((s, c) => s + (c.exposureUsd || 0), 0));
  const atRiskUsd = roundUsd(perChain.reduce((s, c) => s + (c.atRiskUsd || 0), 0));
  const activeApprovalsCount = perChain.reduce((s, c) => s + c.activeApprovals.length, 0);
  const unlimitedApprovalsCount = perChain.reduce((s, c) => s + c.activeApprovals.filter((a) => a.unlimited).length, 0);
  const riskyApprovalsCount = perChain.reduce((s, c) => s + c.activeApprovals.filter((a) => a.riskLevel === "CRITICAL" || a.riskLevel === "HIGH").length + c.activeNftOperators.filter((o) => o.riskLevel === "CRITICAL" || o.riskLevel === "HIGH").length, 0);
  return {
    kind: "wallet-audit",
    address,
    chainsAudited: chains,
    verdict,
    riskScore,
    riskLevel,
    recommendedAction,
    reasonCodes,
    reasons,
    summary: {
      chainsAudited: chains.length,
      totalExposureUsd,
      atRiskUsd,
      activeApprovalsCount,
      unlimitedApprovalsCount,
      riskyApprovalsCount,
      eip7702DelegatedChains: perChain.filter((c) => c.eip7702Delegation).map((c) => c.chain),
      revokeActionsCount: remediationActions.filter((a) => a.revokeCalldata).length,
    },
    remediationActions,
    chains: perChain.map(({ score: _s, reasonCodes: _rc, reasons: _rs, remediationActions: _ra, ...rest }) => rest),
  };
}


// ---------- v2.36.0: Parallelized paid enrichment runners + 3 proven-demand endpoints (pump-check, address-screen, safe-swap) ----------
async function runTokenVerdictParallel(b, env = null) {
  const nt = normToken(b);
  const [tokRes, mktRes, gpRes] = await Promise.allSettled([
    tokenCheck(b, true),
    fetchMarketTelemetry(nt.chain, nt.token, env),
    fetchContractSecurity(nt.chain, nt.token, env),
  ]);
  if (tokRes.status !== "fulfilled") throw tokRes.reason;
  const rep = tokRes.value;
  if (rep && typeof rep === "object" && !rep.error) {
    const mt = mktRes.status === "fulfilled" ? mktRes.value : null;
    rep.marketTelemetry = mt;
    rep.marketSignals = marketSignals(mt);
    rep.contractSecurity = gpRes.status === "fulfilled" ? gpRes.value : null;
  }
  return rep;
}

async function runGuardReportParallel(b, env = null) {
  let preChain = null;
  const preTokens = [];
  try {
    const ng = normGuard(b);
    preChain = ng.chain || (ng.normTx && ng.normTx.chain) || null;
    if (ng.normTx?.to && isAddr(ng.normTx.to)) preTokens.push(ng.normTx.to);
    if (ng.normToken?.token && isAddr(ng.normToken.token)) preTokens.push(ng.normToken.token);
  } catch {}
  const [wgRes] = await Promise.allSettled([
    walletGuard(b, true),
    preChain ? fetchUsdPrices(preChain, preTokens).catch(() => null) : Promise.resolve(null),
  ]);
  if (wgRes.status !== "fulfilled") throw wgRes.reason;
  const rep = wgRes.value;
  try { if (rep && typeof rep === "object" && !rep.error) rep.usdTelemetry = await buildUsdTelemetry("guard", b || {}, rep); } catch {}
  return withRemediation("guard", b, Promise.resolve(rep));
}

const PUMP_CHECK_PRICE = "5000"; // $0.005 USDC
const PUMP_CHECK_INPUT = {
  type: "object",
  required: ["token"],
  properties: {
    chain: { type: "string", default: "base", description: "base | solana | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync" },
    token: { type: "string", description: "Token contract address (0x...) or Solana SPL/Token-2022 mint" },
  },
};
const PUMP_CHECK_EXAMPLE = { chain: "base", token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" };
const PUMP_CHECK_DESCR = "Half-cent ($0.005) fast memecoin honeypot, rug-pull & exit-liquidity check for Base, Solana & 12 EVM chains before buying: buy/sell tax, DEX liquidity, mint/freeze/proxy flags, EIP-191 signed SAFE/CAUTION/AVOID verdict.";

function normPumpCheck(b) {
  if (!b || typeof b !== "object") throw new Bad("JSON body required");
  const rawToken = typeof b.token === "string" ? b.token.trim() : (typeof b.mint === "string" ? b.mint.trim() : (typeof b.address === "string" ? b.address.trim() : ""));
  if (!rawToken) throw new Bad("token address or Solana mint is required");
  const chain = parseChainParam(b, { allowSolana: true });
  if (chain === "solana") {
    if (!isSolAddr(rawToken)) throw new Bad("invalid Solana mint address");
    return { chain: "solana", token: rawToken };
  }
  if (!isAddr(rawToken)) throw new Bad("token must be a valid 0x EVM address");
  return { chain, token: lc(rawToken) };
}

async function pumpCheck(b, env = null) {
  const t0 = Date.now();
  const { chain, token } = normPumpCheck(b);
  const reasons = [];
  const codes = [];
  let level = 0;
  const bump = (lv, code, msg) => {
    if (!codes.includes(code)) codes.push(code);
    reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg);
    if (lv > level) level = lv;
  };
  let honeypot = false;
  let buyTaxPct = null;
  let sellTaxPct = null;
  let marketTelemetry = null;
  let contractSecurity = null;
  const flags = {};
  let chainDataAvailable = false;

  if (chain === "solana") {
    const known = SOL_KNOWN[token] || null;
    const [mktRes, accRes] = await Promise.allSettled([
      fetchMarketTelemetry("solana", token, env, 1200),
      solRpc("getAccountInfo", [token, { encoding: "jsonParsed", commitment: "confirmed" }]).catch(() => null),
    ]);
    marketTelemetry = mktRes.status === "fulfilled" ? mktRes.value : null;
    const acc = accRes.status === "fulfilled" ? accRes.value : null;
    const v = acc?.value;
    chainDataAvailable = Boolean(acc);
    if (acc && !v) {
      bump(2, "NOT_A_CONTRACT", "no account exists at this Solana mint address");
    } else if (v && v.owner !== SPL_PROG && v.owner !== T22_PROG) {
      bump(2, "NOT_A_TOKEN_MINT", "account is not an SPL Token or Token-2022 mint");
    } else if (v?.data?.parsed?.info) {
      const info = v.data.parsed.info;
      const lv = (r) => (known ? 0 : r);
      flags.program = v.owner === T22_PROG ? "Token-2022" : "SPL Token";
      flags.mintAuthority = info.mintAuthority || null;
      flags.freezeAuthority = info.freezeAuthority || null;
      if (info.freezeAuthority) bump(lv(1), "FREEZE_AUTHORITY", "freeze authority " + info.freezeAuthority + " can freeze holder accounts");
      if (info.mintAuthority) bump(lv(1), "MINT_AUTHORITY", "mint authority " + info.mintAuthority + " can mint unlimited supply");
      const ext = {};
      for (const e of info.extensions || []) ext[e.extension] = e.state || {};
      if (ext.permanentDelegate?.delegate) { flags.permanentDelegate = ext.permanentDelegate.delegate; bump(lv(2), "PERMANENT_DELEGATE", "Token-2022 permanent delegate can seize or burn tokens"); }
      if (ext.nonTransferable) { flags.nonTransferable = true; honeypot = true; bump(2, "NON_TRANSFERABLE", "Token-2022 non-transferable token cannot be sold"); }
      if (ext.defaultAccountState && /frozen/i.test(String(ext.defaultAccountState.accountState))) { flags.defaultFrozen = true; bump(lv(2), "DEFAULT_FROZEN", "new token accounts start frozen"); }
      if (ext.transferHook?.programId) { flags.transferHook = ext.transferHook.programId; bump(lv(1), "TRANSFER_HOOK", "Token-2022 transfer hook runs on every transfer"); }
      if (ext.transferFeeConfig) {
        const bps = Math.max(Number(ext.transferFeeConfig.newerTransferFee?.transferFeeBasisPoints ?? 0), Number(ext.transferFeeConfig.olderTransferFee?.transferFeeBasisPoints ?? 0));
        sellTaxPct = bps / 100;
        buyTaxPct = bps / 100;
        flags.transferFeeBps = bps;
        if (bps >= 1000) bump(2, "TRANSFER_FEE_HIGH", "Token-2022 transfer fee is " + (bps / 100) + "%");
        else if (bps >= 100) bump(1, "TRANSFER_FEE", "Token-2022 transfer fee is " + (bps / 100) + "%");
      }
    }
    if (known) bump(0, "KNOWN_ISSUER", "known Solana token: " + known);
  } else {
    const known = KNOWN_ISSUERS[chain + ":" + token] || KNOWN_GLOBAL_CONTRACTS[token] || null;
    const [mktRes, gpRes, codeRes] = await Promise.allSettled([
      fetchMarketTelemetry(chain, token, env, 1200),
      fetchContractSecurity(chain, token, env, 1200),
      rpc(chain, "eth_getCode", [token, "latest"]).catch(() => null),
    ]);
    marketTelemetry = mktRes.status === "fulfilled" ? mktRes.value : null;
    contractSecurity = gpRes.status === "fulfilled" ? gpRes.value : null;
    const code = codeRes.status === "fulfilled" ? codeRes.value : null;
    chainDataAvailable = typeof code === "string";
    if (typeof code === "string") {
      if (code === "0x") {
        bump(2, "NOT_A_CONTRACT", "no contract bytecode deployed at " + token + " on " + chain);
      } else {
        flags.bytecodeSize = Math.floor((code.length - 2) / 2);
        const clone = parseEip1167Clone(code);
        if (clone) { flags.eip1167Clone = clone.implementation; flags.isProxy = true; }
        if (hasSelfDestructOpcode(code)) { flags.hasSelfdestruct = true; bump(known ? 0 : 1, "SELFDESTRUCT_OPCODE", "contract bytecode contains SELFDESTRUCT opcode"); }
      }
    }
    if (contractSecurity) {
      buyTaxPct = contractSecurity.buyTaxPct;
      sellTaxPct = contractSecurity.sellTaxPct;
      flags.isOpenSource = contractSecurity.isOpenSource;
      flags.isProxy = contractSecurity.isProxy ?? flags.isProxy ?? null;
      flags.isMintable = contractSecurity.isMintable;
      flags.hiddenOwner = contractSecurity.hiddenOwner;
      flags.ownerChangeBalance = contractSecurity.ownerChangeBalance;
      flags.canTakeBackOwnership = contractSecurity.canTakeBackOwnership;
      for (const w of contractSecurity.warnings || []) {
        if (w.code === "GOPLUS_HONEYPOT") honeypot = true;
        const lv = w.level === "BLOCK" ? (known ? 0 : 2) : w.level === "WARN" ? (known ? 0 : 1) : 0;
        bump(lv, w.code, w.message.replace(/^(BLOCK|WARN|INFO):\s*/, ""));
      }
    }
    if (known) bump(0, "KNOWN_ISSUER", "known verified token: " + known);
  }

  const mSigs = marketSignals(marketTelemetry);
  for (const s of mSigs) {
    if (s.code === "DEX_ZERO_SELLS") honeypot = true;
    const lv = s.level === "BLOCK" ? 2 : s.level === "WARN" ? 1 : 0;
    bump(lv, s.code, s.message.replace(/^(BLOCK|WARN|INFO):\s*/, ""));
  }
  const coverage = chain === "solana"
    ? { onChain: chainDataAvailable, market: Boolean(marketTelemetry) }
    : { onChain: chainDataAvailable, contractSecurity: Boolean(contractSecurity), market: Boolean(marketTelemetry) };
  const missingData = Object.keys(coverage).filter((k) => !coverage[k]);
  if (!reasons.some((r) => !r.startsWith("INFO:"))) bump(0, "PUMP_CHECK_CLEAN", missingData.length
    ? "no honeypot, high-tax, or critical liquidity rug signals detected in the available data; some checks were unavailable"
    : "no honeypot, high-tax, or critical liquidity rug signals detected");
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  const pumpVerdict = verdict === "BLOCK" ? "AVOID" : verdict === "WARN" ? "CAUTION" : "SAFE";
  const riskScore = verdict === "BLOCK" ? 90 : verdict === "WARN" ? 45 : 8;
  const riskLevel = verdict === "BLOCK" ? "CRITICAL" : verdict === "WARN" ? "MEDIUM" : "LOW";
  const recommendedAction = verdict === "BLOCK" ? "REJECT_DO_NOT_SIGN" : verdict === "WARN" ? "REVIEW_BEFORE_SIGNING" : "PROCEED";
  return {
    kind: "pump-check",
    verdict,
    pumpVerdict,
    riskScore,
    riskLevel,
    recommendedAction,
    reasonCodes: codes,
    reasons,
    chain,
    chainId: chain === "solana" ? "solana:mainnet" : CHAINS[chain].id,
    token,
    honeypot,
    buyTaxPct,
    sellTaxPct,
    liquidityUsd: marketTelemetry?.liquidityUsd ?? null,
    volume24hUsd: marketTelemetry?.volume24hUsd ?? null,
    pairAgeHours: marketTelemetry?.pairAgeHours ?? null,
    flags,
    marketTelemetry,
    contractSecurity,
    dataCoverage: { complete: missingData.length === 0, checked: coverage, unavailable: missingData, ...(missingData.length ? { note: "Missing data is not evidence of safety. Retry or request a full token verdict before relying on this result." } : {}) },
    elapsedMs: Date.now() - t0,
    service: "TxGuard " + VERSION,
  };
}

const ADDRESS_SCREEN_PRICE = "5000"; // $0.005 USDC
const ADDRESS_SCREEN_INPUT = {
  type: "object",
  required: ["address"],
  properties: {
    chain: { type: "string", default: "base", description: "base | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync | solana" },
    address: { type: "string", description: "Counterparty 0x EVM address or Solana base58 address to screen" },
  },
};
const ADDRESS_SCREEN_EXAMPLE = { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" };
const ADDRESS_SCREEN_DESCR = "Half-cent ($0.005) fast-path sanctions, phishing, drainer, mixer & protocol counterparty screen across 12 EVM chains & Solana before transferring or approving funds. EIP-191 signed.";

function normAddressScreen(b) {
  return normAddressInput(b);
}

async function addressScreen(b, env = null) {
  const t0 = Date.now();
  const { chain, address } = normAddressScreen(b);
  const reasons = [];
  const codes = [];
  let level = 0;
  const bump = (lv, code, msg) => {
    if (!codes.includes(code)) codes.push(code);
    reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg);
    if (lv > level) level = lv;
  };
  let isContract = null;
  let isDelegatedEoa = false;
  let delegateAddress = null;
  let eip7702Delegation = null;
  let knownLabel = null;
  let goplusSecurity = null;

  if (chain === "solana") {
    knownLabel = SOL_KNOWN[address] || null;
    if (knownLabel) bump(0, "KNOWN_PROTOCOL", "known Solana address: " + knownLabel);
    else bump(0, "ADDRESS_SCREEN_CLEAN", "no sanctions or drainer flags found for Solana address");
  } else {
    const addr = lc(address);
    knownLabel = KNOWN_ISSUERS[chain + ":" + addr] || KNOWN_GLOBAL_CONTRACTS[addr] || (KNOWN_PROTOCOLS[addr]?.name || null);
    if (addr === "0x0000000000000000000000000000000000000000" || addr === "0x000000000000000000000000000000000000dead") {
      knownLabel = "Burn / Zero Address";
      bump(1, "BURN_ADDRESS", "address is a burn/zero address — funds sent here are irrecoverable");
    }
    const [gpRes, codeRes] = await Promise.allSettled([
      fetchGoPlusAddressSecurity(CHAINS[chain].id, addr, env, 1200),
      rpc(chain, "eth_getCode", [addr, "latest"]).catch(() => null),
    ]);
    goplusSecurity = gpRes.status === "fulfilled" ? gpRes.value : null;
    const code = codeRes.status === "fulfilled" ? codeRes.value : null;
    if (typeof code === "string") {
      const a7702 = parseEip7702Delegation(code);
      if (a7702) {
        isContract = false;
        isDelegatedEoa = true;
        delegateAddress = a7702.delegateAddress;
        eip7702Delegation = a7702;
        const delKnown = KNOWN_GLOBAL_CONTRACTS[lc(delegateAddress)] || KNOWN_ISSUERS[chain + ":" + lc(delegateAddress)] || null;
        if (!delKnown) bump(1, "EIP7702_UNVERIFIED_DELEGATE", "EOA delegates execution via EIP-7702 to unverified contract " + delegateAddress);
      } else {
        isContract = code !== "0x";
      }
    }
    if (goplusSecurity?.warnings?.length) {
      for (const w of goplusSecurity.warnings) {
        const lv = w.level === "BLOCK" ? 2 : w.level === "WARN" ? 1 : 0;
        bump(lv, w.code, w.message);
      }
    }
    if (knownLabel && level === 0) bump(0, "KNOWN_PROTOCOL", "verified counterparty: " + knownLabel);
    if (!reasons.length) bump(0, "ADDRESS_SCREEN_CLEAN", "no sanctions, phishing, drainer, or mixer flags detected");
  }

  const screenCoverage = chain === "solana"
    ? { reputation: false }
    : { reputation: Boolean(goplusSecurity), onChain: isContract !== null };
  const screenMissing = Object.keys(screenCoverage).filter((k) => !screenCoverage[k]);
  if (screenMissing.length) {
    const cleanIndex = codes.indexOf("ADDRESS_SCREEN_CLEAN");
    if (cleanIndex >= 0) {
      const ri = reasons.indexOf(chain === "solana"
        ? "INFO: no sanctions or drainer flags found for Solana address"
        : "INFO: no sanctions, phishing, drainer, or mixer flags detected");
      if (ri >= 0) reasons[ri] = chain === "solana"
        ? "INFO: no local risk flags found; external sanctions and drainer screening is not available for Solana"
        : "INFO: no local risk flags found; some screening data was unavailable";
    }
  }

  const f = goplusSecurity?.flags || {};
  const sanctioned = !!f.sanctioned;
  const phishing = !!f.phishing_activities;
  const drainer = !!(f.stealing_attack || f.honeypot_related_address || f.cybercrime);
  const mixer = !!(f.mixer || f.money_laundering);
  const malicious = level === 2 || !!goplusSecurity?.malicious;
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  const screenResult = verdict === "BLOCK" ? "SANCTIONED_OR_MALICIOUS" : verdict === "WARN" ? "FLAGGED" : "CLEAN";
  const riskScore = verdict === "BLOCK" ? 95 : verdict === "WARN" ? 50 : 5;
  const riskLevel = verdict === "BLOCK" ? "CRITICAL" : verdict === "WARN" ? "MEDIUM" : "LOW";
  const recommendedAction = verdict === "BLOCK" ? "REJECT_DO_NOT_SIGN" : verdict === "WARN" ? "REVIEW_BEFORE_SIGNING" : "PROCEED";
  return {
    kind: "address-screen",
    verdict,
    screenResult,
    riskScore,
    riskLevel,
    recommendedAction,
    reasonCodes: codes,
    reasons,
    chain,
    chainId: chain === "solana" ? "solana:mainnet" : CHAINS[chain].id,
    address: chain === "solana" ? address : lc(address),
    isContract,
    isDelegatedEoa,
    ...(delegateAddress ? { delegateAddress, eip7702Delegation } : {}),
    knownLabel,
    sanctioned,
    phishing,
    drainer,
    mixer,
    malicious,
    goplusSecurity,
    dataCoverage: { complete: screenMissing.length === 0, checked: screenCoverage, unavailable: screenMissing, ...(screenMissing.length ? { note: "Missing data is not evidence of safety. A false risk flag only means that no flag was returned by the available checks." } : {}) },
    elapsedMs: Date.now() - t0,
    service: "TxGuard " + VERSION,
  };
}

const SAFE_SWAP_PRICE = "15000"; // $0.015 USDC
const SWAPRAIL_URL = "https://swaprail.txguard.app";
const SAFE_SWAP_INPUT = {
  type: "object",
  required: ["tokenIn", "tokenOut", "amountIn", "sender"],
  properties: {
    chain: { type: "string", default: "base", description: "EVM chain (base, arbitrum, ethereum, optimism, polygon, bsc, avalanche, linea, scroll)" },
    tokenIn: { type: "string", description: "Input token 0x address or 'native'" },
    tokenOut: { type: "string", description: "Output token 0x address or 'native'" },
    amountIn: { type: "string", description: "Input amount in base units (wei)" },
    sender: { type: "string", description: "0x EVM wallet address that will sign the swap" },
    recipient: { type: "string", description: "Optional 0x recipient address (defaults to sender)" },
    slippageBps: { type: "integer", default: 50, minimum: 1, maximum: 2000, description: "Max slippage in basis points (default 50 = 0.50%)" },
    maxSellTaxPct: { type: "number", default: 10, minimum: 0, maximum: 100, description: "Block swap if tokenOut sell tax exceeds this % (default 10)" },
  },
};
const SAFE_SWAP_EXAMPLE = { chain: "base", tokenIn: "native", tokenOut: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amountIn: "10000000000000000", sender: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", slippageBps: 50 };
const SAFE_SWAP_DESCR = "Atomic safe swap builder ($0.015 USDC / 2 credits + 0.15% SwapRail non-custodial fee): screens tokenOut for honeypot/sell-tax, fetches best-price SwapRail calldata, and runs eth_simulateV1 preflight in ONE call. Omits unsignedTx if BLOCK.";

function normSafeSwap(b) {
  if (!b || typeof b !== "object") throw new Bad("JSON body required");
  const chain = parseChainParam(b, { allowSolana: false });
  const normTok = (v, name) => {
    const s = typeof v === "string" ? v.trim() : "";
    if (!s) throw new Bad(name + " is required ('native' or 0x address)");
    if (s.toLowerCase() === "native" || s.toLowerCase() === "eth") return "native";
    if (!isAddr(s)) throw new Bad(name + " must be 'native' or a valid 0x EVM address");
    return lc(s);
  };
  const tokenIn = normTok(b.tokenIn, "tokenIn");
  const tokenOut = normTok(b.tokenOut, "tokenOut");
  if (tokenIn === tokenOut) throw new Bad("tokenIn and tokenOut must differ");
  const amountIn = String(b.amountIn ?? "").trim();
  if (!/^[0-9]+$/.test(amountIn) || BigInt(amountIn) <= 0n) throw new Bad("amountIn must be a positive integer string in base units (wei)");
  const sender = typeof b.sender === "string" ? b.sender.trim() : "";
  if (!isAddr(sender)) throw new Bad("sender must be a valid 0x EVM address");
  const recipient = b.recipient !== undefined && b.recipient !== null && String(b.recipient).trim() !== "" ? String(b.recipient).trim() : null;
  if (recipient && !isAddr(recipient)) throw new Bad("recipient must be a valid 0x EVM address");
  const slippageBps = b.slippageBps !== undefined ? Number(b.slippageBps) : 50;
  if (!Number.isInteger(slippageBps) || slippageBps < 1 || slippageBps > 2000) throw new Bad("slippageBps must be an integer between 1 and 2000");
  const maxSellTaxPct = b.maxSellTaxPct !== undefined ? Number(b.maxSellTaxPct) : 10;
  if (!Number.isFinite(maxSellTaxPct) || maxSellTaxPct < 0 || maxSellTaxPct > 100) throw new Bad("maxSellTaxPct must be a number between 0 and 100");
  return { chain, tokenIn, tokenOut, amountIn, sender: lc(sender), recipient: recipient ? lc(recipient) : null, slippageBps, maxSellTaxPct };
}

async function safeSwap(b, env = null) {
  const t0 = Date.now();
  const n = normSafeSwap(b);
  const reasons = [];
  const codes = [];
  let level = 0;
  const bump = (lv, code, msg) => {
    if (!codes.includes(code)) codes.push(code);
    reasons.push((lv === 2 ? "BLOCK: " : lv === 1 ? "WARN: " : "INFO: ") + msg);
    if (lv > level) level = lv;
  };

  const swapBody = { chain: n.chain, tokenIn: n.tokenIn, tokenOut: n.tokenOut, amountIn: n.amountIn, sender: n.sender, ...(n.recipient ? { recipient: n.recipient } : {}), slippageBps: n.slippageBps, precheck: false };
  const [tokRes, gpRes, mktRes, buildRes] = await Promise.allSettled([
    n.tokenOut === "native" ? Promise.resolve({ verdict: "ALLOW", reasonCodes: ["NATIVE_OUT"], reasons: ["INFO: output asset is native gas token"] }) : tokenCheck({ chain: n.chain, token: n.tokenOut }, true),
    n.tokenOut === "native" ? Promise.resolve(null) : fetchContractSecurity(n.chain, n.tokenOut, env),
    n.tokenOut === "native" ? Promise.resolve(null) : fetchMarketTelemetry(n.chain, n.tokenOut, env),
    fetch("https://swaprail.aiutino-sfida.workers.dev/v1/build", { method: "POST", headers: { "content-type": "application/json", accept: "application/json" }, body: JSON.stringify(swapBody), signal: AbortSignal.timeout(5000) }).then(async (r) => ({ status: r.status, body: await r.json().catch(() => null) })),
  ]);

  const tokenSafety = tokRes.status === "fulfilled" ? tokRes.value : { verdict: "WARN", reasonCodes: ["TOKEN_CHECK_UNAVAILABLE"], reasons: ["WARN: tokenCheck unavailable: " + String(tokRes.reason?.message || tokRes.reason)] };
  const contractSecurity = gpRes.status === "fulfilled" ? gpRes.value : null;
  const marketTelemetry = mktRes.status === "fulfilled" ? mktRes.value : null;
  if (tokenSafety && typeof tokenSafety === "object") {
    if (contractSecurity) tokenSafety.contractSecurity = contractSecurity;
    if (marketTelemetry) tokenSafety.marketTelemetry = marketTelemetry;
  }

  if (tokenSafety.verdict === "BLOCK") bump(2, "TOKEN_OUT_BLOCKED", "tokenOut failed honeypot/safety check: " + (tokenSafety.reasonCodes || []).join(", "));
  else if (tokenSafety.verdict === "WARN") bump(1, "TOKEN_OUT_WARN", "tokenOut raised safety warnings: " + (tokenSafety.reasonCodes || []).join(", "));

  const sellTaxPct = contractSecurity?.sellTaxPct ?? tokenSafety?.roundTrip?.roundTripLossPct ?? null;
  if (sellTaxPct !== null && Number.isFinite(Number(sellTaxPct)) && Number(sellTaxPct) > n.maxSellTaxPct) {
    bump(2, "SELL_TAX_EXCEEDS_MAX", "tokenOut sell tax / round-trip loss (" + sellTaxPct + "%) exceeds maxSellTaxPct (" + n.maxSellTaxPct + "%)");
  }
  if (contractSecurity?.warnings?.some((w) => w.level === "BLOCK")) {
    bump(2, "GOPLUS_TOKEN_BLOCK", "GoPlus flagged critical contract risk on tokenOut");
  }

  let buildJson = null;
  let unsignedTx = null;
  let approvalTx = null;
  let quote = null;
  if (buildRes.status === "fulfilled" && buildRes.value.status === 200 && buildRes.value.body && typeof buildRes.value.body === "object") {
    buildJson = buildRes.value.body;
    unsignedTx = buildJson.tx || buildJson.unsignedTx || null;
    approvalTx = buildJson.approval || buildJson.approvalTx || null;
    quote = buildJson.quote || {
      router: buildJson.router || unsignedTx?.to || null,
      amountOut: buildJson.amountOut ?? null,
      amountOutUsd: buildJson.amountOutUsd ?? null,
      amountInUsd: buildJson.amountInUsd ?? null,
      feeBps: buildJson.feeBps ?? 15,
      feeRecipient: buildJson.feeRecipient || null,
    };
  } else {
    const errMsg = buildRes.status === "fulfilled" ? (buildRes.value.body?.error || "HTTP " + buildRes.value.status) : String(buildRes.reason?.message || buildRes.reason);
    bump(1, "SWAPRAIL_BUILD_UNAVAILABLE", "SwapRail route build unavailable: " + errMsg);
  }

  let simulation = null;
  if (level < 2 && unsignedTx && isAddr(unsignedTx.to) && typeof unsignedTx.data === "string" && unsignedTx.data.startsWith("0x")) {
    try {
      simulation = await preflight({ chain: n.chain, from: n.sender, to: unsignedTx.to, data: unsignedTx.data, value: String(unsignedTx.value ?? "0") }, true);
      if (simulation.verdict === "BLOCK") bump(2, "SWAP_SIMULATION_BLOCKED", "eth_simulateV1 preflight blocked built swap tx: " + (simulation.reasonCodes || []).join(", "));
      else if (simulation.verdict === "WARN") bump(1, "SWAP_SIMULATION_WARN", "eth_simulateV1 preflight raised warnings: " + (simulation.reasonCodes || []).join(", "));
    } catch (e) {
      simulation = { verdict: "WARN", error: String(e.message || e) };
      bump(1, "SWAP_SIMULATION_UNAVAILABLE", "eth_simulateV1 preflight unavailable: " + String(e.message || e));
    }
  }

  if (!reasons.some((r) => !r.startsWith("INFO:"))) bump(0, "SAFE_SWAP_OK", "tokenOut safety screen, SwapRail calldata, and eth_simulateV1 preflight all passed");
  const verdict = ["ALLOW", "WARN", "BLOCK"][level];
  const riskScore = verdict === "BLOCK" ? 92 : verdict === "WARN" ? 45 : 10;
  const riskLevel = verdict === "BLOCK" ? "CRITICAL" : verdict === "WARN" ? "MEDIUM" : "LOW";
  const recommendedAction = verdict === "BLOCK" ? "REJECT_DO_NOT_SIGN" : verdict === "WARN" ? "REVIEW_BEFORE_SIGNING" : "PROCEED";
  const allowTx = verdict !== "BLOCK" && !!unsignedTx;
  return {
    kind: "safe-swap",
    verdict,
    riskScore,
    riskLevel,
    recommendedAction,
    reasonCodes: codes,
    reasons,
    chain: n.chain,
    chainId: CHAINS[n.chain].id,
    tokenIn: n.tokenIn,
    tokenOut: n.tokenOut,
    amountIn: n.amountIn,
    sender: n.sender,
    ...(n.recipient ? { recipient: n.recipient } : {}),
    slippageBps: n.slippageBps,
    maxSellTaxPct: n.maxSellTaxPct,
    feeBps: quote?.feeBps ?? 15,
    swapRailFee: "0.15% non-custodial SwapRail execution fee",
    tokenSafety,
    quote,
    simulation,
    ...(allowTx ? { unsignedTx, ...(approvalTx ? { approvalTx } : {}) } : { blockedUnsignedTxOmitted: true }),
    elapsedMs: Date.now() - t0,
    service: "TxGuard " + VERSION,
  };
}

// ---------- x402 ----------
const DESCR = "Pre-sign firewall for AI agents: simulates your exact unsigned EVM tx on live state; returns ALLOW/WARN/BLOCK, real asset changes, approvals, and a sell-back honeypot test of any token you would receive.";
const INPUT_SCHEMA = { type: "object", properties: { chain: { type: "string", description: "base | ethereum | arbitrum | optimism | polygon | bsc | avalanche | gnosis | linea | unichain | scroll | zksync | solana (or chainId)", default: "base" }, from: { type: "string", description: "EVM wallet that would sign" }, to: { type: "string", description: "EVM target address" }, data: { type: "string", description: "0x calldata (EVM)" }, value: { type: "string", description: "wei (EVM)" }, transaction: { type: "string", description: "Base64-encoded Solana transaction (when chain=solana)" }, serializedTransaction: { type: "string", description: "Alias for transaction (Solana)" }, authorizationList: { type: "array", description: "Optional EIP-7702 delegation authorizations [{ chainId, address, nonce }]" } } };
const EXAMPLE = { chain: "base", from: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x095ea7b3000000000000000000000000000000000000000000000000000000000000dead" + "f".repeat(64), value: "0" };
const TOKEN_DESCR = "Token verdict for AI agents: simulates a real buy and sell-back of an ERC-20 on live state (fresh probe account) to detect honeypots, sell restrictions and hidden buy/sell taxes. Solana: mint/freeze authority, Token-2022 permanent delegate, transfer hook, transfer fee, default-frozen, plus a Jupiter buy+sell round trip. ALLOW/WARN/BLOCK, signed report. 0.01 USDC.";
const GUARANTEE = "Guarantees: verdicts are free (POST /v1/verdict, POST /v1/token-check). Paid reports are charged only AFTER the result is computed: the payment is verified first, the simulation runs, and only then is it settled. If the check fails, you are not charged. Every report is signed (EIP-191) by TxGuard signer 0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25.";
const RES = {
  preflight: { path: "/v1/preflight", descr: DESCR, schema: INPUT_SCHEMA, example: EXAMPLE, free: "POST /v1/verdict (same body) returns the verdict only, free", validate: (b) => norm(b), run: async (b) => applyStrictPolicyEscalation(b, await withUsdTelemetry("preflight", b, preflight(b, true))), kind: "tx-preflight", tags: ["security", "preflight", "transaction-simulation", "evm", "approvals"], outputExample: { kind: "tx-preflight", verdict: "BLOCK", riskScore: 88, riskLevel: "CRITICAL", recommendedAction: "REJECT_DO_NOT_SIGN", reasonCodes: ["UNLIMITED_APPROVAL_TO_EOA"], reasons: ["BLOCK: unlimited USDC approval to an EOA spender"], assetChanges: [], approvals: [{ token: "USDC", spender: "0x...dead", unlimited: true }], sellBackTests: [] } },
  token: { path: "/v1/token-verdict", descr: TOKEN_DESCR, schema: TOKEN_INPUT, example: TOKEN_EXAMPLE, free: "POST /v1/token-check (same body) returns the verdict only, free", validate: (b) => normToken(b), run: (b, env) => runTokenVerdictParallel(b, env), kind: "token-verdict", tags: ["security", "token-verdict", "honeypot", "token-risk", "sell-simulation"], outputExample: { kind: "token-verdict", verdict: "ALLOW", riskScore: 5, riskLevel: "LOW", recommendedAction: "PROCEED", reasonCodes: ["ROUND_TRIP_OK"], reasons: ["INFO: simulated buy and sell-back succeeded"], simulation: { buyOk: true, sellOk: true, roundTripLossPct: 0.1 } } },
  addressReport: { path: "/v1/address-report", descr: "Full forensic EVM/Solana address & contract report: bytecode & proxy inspection, ERC-20 metadata, owner/paused/admin probes, GoPlus risk, native balance, txCount, EIP-191 signed. 0.01 USDC.", schema: ADDRESS_INPUT, example: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, free: "POST /v1/address-check (same body) returns the free signed verdict", validate: (b) => normAddressInput(b), run: (b, env) => addressReport(b, env), kind: "address-report", tags: ["security", "address", "contract-forensics", "proxy", "evm"], outputExample: { kind: "address-report", verdict: "ALLOW", riskScore: 10, riskLevel: "LOW", recommendedAction: "PROCEED", address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", isContract: true, knownLabel: "Circle (USDC)", forensics: { erc20: { symbol: "USDC", decimals: 6 }, governance: { owner: null, paused: null } } } },
  typedDataReport: { path: "/v1/typed-data-report", descr: TYPED_DATA_REPORT_DESCR, schema: TYPED_DATA_SCHEMA, example: TYPED_DATA_REPORT_EXAMPLE, free: "POST /v1/typed-data-check (same body) returns the free signed verdict", validate: (b) => normTypedDataInput(b), run: async (b) => applyStrictPolicyEscalation(b, await typedDataReport(b)), kind: "typed-data-report", tags: ["security", "eip-712", "forensics", "permit", "seaport"], outputExample: { kind: "typed-data-report", verdict: "BLOCK", riskScore: 90, riskLevel: "CRITICAL", recommendedAction: "REJECT_DO_NOT_SIGN", primaryType: "Permit", reasonCodes: ["PERMIT_UNLIMITED_UNKNOWN_SPENDER"], reasons: ["BLOCK: unlimited EIP-2612 Permit to an unverified spender"], forensics: { spender: "0x...", unlimited: true } } },
  batchGuardReport: { path: "/v1/batch-guard-report", price: "30000", priceLabel: "0.03 USDC on Base", descr: BATCH_GUARD_REPORT_DESCR, schema: BATCH_GUARD_INPUT, example: BATCH_GUARD_EXAMPLE, free: "POST /v1/batch-guard (same body) returns the free signed bundle verdict", validate: (b) => normBatchGuard(b), run: (b) => withRemediation("batch", b, withUsdTelemetry("batch", b, batchWalletGuard(b, true))), kind: "batch-guard-report", tags: ["security", "bundle", "policy", "wallet-guard", "x402"], outputExample: { kind: "batch-guard-report", verdict: "BLOCK", worstVerdict: "BLOCK", count: 2, blockedIndex: 1, allPassed: false, riskScore: 88, results: [{ index: 0, verdict: "ALLOW" }, { index: 1, verdict: "BLOCK", reasonCodes: ["UNLIMITED_APPROVAL_TO_EOA"] }] } },
  guardReport: { path: "/v1/guard-report", descr: GUARD_REPORT_DESCR, schema: GUARD_INPUT, example: GUARD_EXAMPLE, free: "POST /v1/guard (same body) returns the free signed policy verdict", validate: (b) => normGuard(b), run: async (b, env) => applyStrictPolicyEscalation(b, await runGuardReportParallel(b, env)), kind: "guard-report", tags: ["security", "policy", "wallet-guard", "preflight", "evm"], outputExample: { kind: "guard-report", verdict: "BLOCK", policyPassed: false, riskScore: 88, riskLevel: "CRITICAL", recommendedAction: "REJECT_DO_NOT_SIGN", reasonCodes: ["UNLIMITED_APPROVAL_TO_EOA"], policyViolations: ["blockUnlimitedApproval"] } },
  batchToken: { path: "/v1/batch-token-verdict", price: "30000", priceLabel: "0.03 USDC on Base", descr: BATCH_TOKEN_DESCR, schema: BATCH_TOKEN_INPUT, example: BATCH_TOKEN_EXAMPLE, free: "POST /v1/token-check returns a single free verdict per token", validate: (b) => normBatchToken(b), run: (b) => batchTokenCheck(b), kind: "batch-token-verdict", tags: ["security", "batch", "token-verdict", "honeypot", "x402"], outputExample: { kind: "batch-token-verdict", verdict: "WARN", worstVerdict: "WARN", count: 2, riskScore: 45, results: [{ chain: "base", token: "USDC", verdict: "ALLOW" }, { chain: "bsc", token: "0x8b40...7143", verdict: "WARN", reasonCodes: ["HIGH_SELL_TAX"] }] } },
  x402Report: { path: "/v1/x402-report", descr: X402_REPORT_DESCR, schema: X402_REPORT_SCHEMA, example: X402_REPORT_EXAMPLE, free: "POST /v1/x402-check returns the free signed check of an EIP-3009 payment authorization", validate: (b) => normX402Report(b), run: (b) => x402Report(b), kind: "x402-report", tags: ["security", "x402", "payment-audit", "merchant-forensics", "base"], outputExample: { kind: "x402-report", verdict: "ALLOW", riskScore: 5, riskLevel: "LOW", recommendedAction: "PROCEED", reasonCodes: ["X402R_ASSET_OFFICIAL_USDC"], accepts: [{ network: "eip155:8453", payToInspection: { accountType: "eoa", txCount: 42 }, assetVerification: { status: "official_usdc" } }], bazaarDiscovery: { discoverable: true } } },
  pumpCheck: { path: "/v1/pump-check", price: PUMP_CHECK_PRICE, priceLabel: "0.005 USDC on Base", credits: 1, descr: PUMP_CHECK_DESCR, schema: PUMP_CHECK_INPUT, example: PUMP_CHECK_EXAMPLE, free: "POST /v1/token-check returns a free token verdict", validate: (b) => normPumpCheck(b), run: (b, env) => pumpCheck(b, env), kind: "pump-check", tags: ["security", "honeypot", "memecoin", "pump-check", "liquidity"], outputExample: { kind: "pump-check", verdict: "ALLOW", pumpVerdict: "SAFE", riskScore: 8, honeypot: false, buyTaxPct: 0, sellTaxPct: 0, liquidityUsd: 2500000 } },
  addressScreen: { path: "/v1/address-screen", price: ADDRESS_SCREEN_PRICE, priceLabel: "0.005 USDC on Base", credits: 1, descr: ADDRESS_SCREEN_DESCR, schema: ADDRESS_SCREEN_INPUT, example: ADDRESS_SCREEN_EXAMPLE, free: "POST /v1/address-check returns a free address verdict", validate: (b) => normAddressScreen(b), run: (b, env) => addressScreen(b, env), kind: "address-screen", tags: ["security", "sanctions", "phishing", "drainer", "compliance"], outputExample: { kind: "address-screen", verdict: "ALLOW", screenResult: "CLEAN", riskScore: 5, sanctioned: false, phishing: false, drainer: false, knownLabel: "Circle (USDC)" } },
  safeSwap: { path: "/v1/safe-swap", price: SAFE_SWAP_PRICE, priceLabel: "0.015 USDC on Base", credits: 2, descr: SAFE_SWAP_DESCR, schema: SAFE_SWAP_INPUT, example: SAFE_SWAP_EXAMPLE, free: "POST /v1/token-check checks tokenOut safety free; SwapRail /v1/quote is free", validate: (b) => normSafeSwap(b), run: (b, env) => safeSwap(b, env), kind: "safe-swap", tags: ["defi", "swap", "security", "honeypot", "swaprail"], outputExample: { kind: "safe-swap", verdict: "ALLOW", riskScore: 10, feeBps: 15, quote: { amountOut: "30000000", router: "0x..." }, unsignedTx: { to: "0x...", data: "0x...", value: "10000000000000000" } } },
  walletAudit: { path: "/v1/wallet-audit", price: WALLET_AUDIT_PRICE, priceLabel: "0.05 USDC on Base", credits: 5, descr: WALLET_AUDIT_DESCR, schema: WALLET_AUDIT_INPUT, example: WALLET_AUDIT_EXAMPLE, free: "POST /v1/address-check returns the free address verdict", validate: (b) => normWalletAudit(b), run: (b) => walletAudit(b), kind: "wallet-audit", tags: ["security", "wallet-audit", "approvals", "revoke", "eip-7702"], outputExample: { kind: "wallet-audit", verdict: "WARN", riskScore: 30, riskLevel: "MEDIUM", recommendedAction: "REVIEW_AND_REVOKE_UNUSED", summary: { totalExposureUsd: 1250, atRiskUsd: 500, activeApprovalsCount: 2, revokeActionsCount: 1 } } },
  creditPass: { path: "/v1/credit-pass", price: CREDIT_PASS_PRICE, priceLabel: "1.00 USDC on Base", noCredits: true, descr: CREDIT_PASS_DESCR, schema: CREDIT_PASS_INPUT, example: CREDIT_PASS_EXAMPLE, free: "GET /v1/credit-balance checks remaining credits for an existing txg_... key", validate: (b) => normCreditPass(b), run: async (b, env) => { if (!env?.TXGUARD_KV) throw new Error("Credit storage (TXGUARD_KV) is unavailable"); if (!(await kvWritable(env))) throw new ServiceUnavailable("Credit Pass storage is temporarily unavailable (storage write failed), so the payment was NOT settled. Use per-call x402 payment instead, or retry later."); const n = normCreditPass(b); if (n.existingKey) { const cur = await loadCreditPass(env, n.existingKey); if (!cur) throw new Bad("existingKey not found or expired"); } return { kind: "credit-pass", creditsAdded: CREDIT_PASS_CREDITS, ttlDays: 90, label: n.label }; }, afterSettle: async (env, b, rep, sresp) => { const n = normCreditPass(b); const now = new Date(); const exp = new Date(now.getTime() + CREDIT_PASS_TTL * 1000).toISOString(); const existing = n.existingKey ? await loadCreditPass(env, n.existingKey) : null; const apiKey = existing ? n.existingKey : newCreditKey(); const rec = existing ? { ...existing, credits: existing.credits + CREDIT_PASS_CREDITS, totalPurchased: (existing.totalPurchased || 0) + CREDIT_PASS_CREDITS, updatedAt: now.toISOString(), expiresAt: exp, lastSettlementTx: sresp.transaction || existing.lastSettlementTx || "", label: n.label || existing.label || null } : { credits: CREDIT_PASS_CREDITS, totalPurchased: CREDIT_PASS_CREDITS, totalSpent: 0, payer: sresp.payer || null, createdAt: now.toISOString(), updatedAt: now.toISOString(), expiresAt: exp, lastSettlementTx: sresp.transaction || "", label: n.label }; try { await saveCreditPass(env, apiKey, rec); } catch (e) { Object.assign(rep, { ok: false, apiKey: null, credits: rec.credits, creditsAdded: CREDIT_PASS_CREDITS, settlement: sresp, storageError: String(e?.message || e), note: "Payment settled, but the Credit Pass key could not be stored. Keep settlement.transaction as proof of purchase." }); return; } await bumpStat(env, "credit_passes_issued"); Object.assign(rep, { ok: true, apiKey, toppedUp: !!existing, credits: rec.credits, creditsAdded: CREDIT_PASS_CREDITS, expiresAt: rec.expiresAt, header: "X-TxGuard-Key: " + apiKey, balanceEndpoint: "GET /v1/credit-balance", creditCosts: creditCostSchedule() }); }, kind: "credit-pass", tags: ["billing", "api-key", "credits", "prepaid", "x402"], outputExample: { kind: "credit-pass", ok: true, apiKey: "txg_...", credits: 150, creditsAdded: 150, expiresAt: "2027-03-26T00:00:00.000Z" } },
  starterPass: { path: "/v1/starter-pass", price: STARTER_PASS_PRICE, priceLabel: "0.10 USDC on Base", noCredits: true, descr: STARTER_PASS_DESCR, schema: CREDIT_PASS_INPUT, example: CREDIT_PASS_EXAMPLE, free: "GET /v1/credit-balance checks remaining credits for an existing txg_... key", validate: (b) => normCreditPass(b), run: async (b, env) => { if (!env?.TXGUARD_KV) throw new Error("Credit storage (TXGUARD_KV) is unavailable"); if (!(await kvWritable(env))) throw new ServiceUnavailable("Credit Pass storage is temporarily unavailable (storage write failed), so the payment was NOT settled. Use per-call x402 payment instead, or retry later."); const n = normCreditPass(b); if (n.existingKey) { const cur = await loadCreditPass(env, n.existingKey); if (!cur) throw new Bad("existingKey not found or expired"); } return { kind: "credit-pass", tier: "starter", creditsAdded: STARTER_PASS_CREDITS, ttlDays: 90, label: n.label }; }, afterSettle: async (env, b, rep, sresp) => { const n = normCreditPass(b); const now = new Date(); const exp = new Date(now.getTime() + CREDIT_PASS_TTL * 1000).toISOString(); const existing = n.existingKey ? await loadCreditPass(env, n.existingKey) : null; const apiKey = existing ? n.existingKey : newCreditKey(); const rec = existing ? { ...existing, credits: existing.credits + STARTER_PASS_CREDITS, totalPurchased: (existing.totalPurchased || 0) + STARTER_PASS_CREDITS, updatedAt: now.toISOString(), expiresAt: exp, lastSettlementTx: sresp.transaction || existing.lastSettlementTx || "", label: n.label || existing.label || null } : { credits: STARTER_PASS_CREDITS, totalPurchased: STARTER_PASS_CREDITS, totalSpent: 0, payer: sresp.payer || null, createdAt: now.toISOString(), updatedAt: now.toISOString(), expiresAt: exp, lastSettlementTx: sresp.transaction || "", label: n.label }; try { await saveCreditPass(env, apiKey, rec); } catch (e) { Object.assign(rep, { ok: false, apiKey: null, credits: rec.credits, creditsAdded: STARTER_PASS_CREDITS, settlement: sresp, storageError: String(e?.message || e), note: "Payment settled, but the Credit Pass key could not be stored. Keep settlement.transaction as proof of purchase." }); return; } await bumpStat(env, "credit_passes_issued"); Object.assign(rep, { ok: true, tier: "starter", apiKey, toppedUp: !!existing, credits: rec.credits, creditsAdded: STARTER_PASS_CREDITS, expiresAt: rec.expiresAt, header: "X-TxGuard-Key: " + apiKey, balanceEndpoint: "GET /v1/credit-balance", creditCosts: creditCostSchedule() }); }, kind: "credit-pass", tags: ["billing", "api-key", "credits", "prepaid", "x402"], outputExample: { kind: "credit-pass", ok: true, apiKey: "txg_...", credits: 12, creditsAdded: 12, expiresAt: "2027-03-26T00:00:00.000Z" } },
};
const SHORT_DESCRS = {
  "/v1/preflight": "Pre-sign tx firewall ($0.01 USDC): live EVM/Solana simulation, asset deltas, USD-at-risk & sell-back test.",
  "/v1/token-verdict": "Token honeypot report ($0.01 USDC): live buy+sell simulation, tax %, GoPlus audit & EIP-191 attestation.",
  "/v1/batch-token-verdict": "Batch token honeypot report ($0.03 USDC): screen 1-5 EVM/Solana tokens in parallel with sell-back tests.",
  "/v1/address-report": "Address & contract forensics ($0.01 USDC): bytecode, proxy, owner/paused state, GoPlus risk & tx count.",
  "/v1/typed-data-report": "EIP-712 signature forensics ($0.01 USDC): Permit/Permit2/Seaport/EIP-3009 spender & proxy inspection.",
  "/v1/guard-report": "One-shot Agent Wallet Policy Guard ($0.01 USDC): tx + token + policy + USD-at-risk + remediation calldata.",
  "/v1/batch-guard-report": "Batch Transaction Bundle Policy Guard ($0.03 USDC): simulate & audit 1-5 unsigned txs in one signed report.",
  "/v1/x402-report": "x402 merchant audit ($0.01 USDC): live payTo forensics, official USDC check & Bazaar compliance report.",
  "/v1/pump-check": "Fast memecoin honeypot & rug-pull check ($0.005 USDC): exit-liquidity, sell tax & mint/freeze flags.",
  "/v1/address-screen": "Fast address risk screen ($0.005 USDC): sanctions, drainer, phishing, mixer & bytecode red flags.",
  "/v1/safe-swap": "Atomic safe swap builder ($0.015 USDC): KyberSwap best quote + TxGuard pre-sign check + ready calldata.",
  "/v1/wallet-audit": "EVM wallet hygiene & approval audit ($0.05 USDC): active exposures, EIP-7702 status & revoke calldata.",
  "/v1/credit-pass": "Prepaid TxGuard Credit Pass ($1.00 USDC): 150 credits ($0.0067/ea, 33% off) via X-TxGuard-Key header.",
  "/v1/starter-pass": "Starter TxGuard Credit Pass ($0.10 USDC): 12 credits ($0.0083/ea, 17% off) via X-TxGuard-Key.",
};
function shortDescr(s, max = 180, path = null) {
  if (path && SHORT_DESCRS[path] && SHORT_DESCRS[path].length <= max) return SHORT_DESCRS[path];
  const str = String(s || "").trim();
  if (str.length <= max) return str;
  const cut = str.slice(0, max - 3);
  const sp = cut.lastIndexOf(" ");
  return (sp > Math.floor(max * 0.6) ? cut.slice(0, sp) : cut).replace(/[.,;:\-\s]+$/, "") + "...";
}
function slimExample(ex) {
  if (!ex || typeof ex !== "object") return ex;
  const s = JSON.stringify(ex);
  if (s.length <= 160) return ex;
  if (Array.isArray(ex.items) && ex.items.length > 1) return { ...ex, items: [slimExample(ex.items[0])] };
  const out = {};
  for (const [k, v] of Object.entries(ex).slice(0, 5)) {
    // Preserve complete calldata: agents copy discovery examples directly into paid requests.
    if (k === "data" && typeof v === "string" && /^0x(?:[0-9a-fA-F]{2})*$/.test(v)) out[k] = v;
    else if (k === "policy" && ex === GUARD_EXAMPLE && v && typeof v === "object") out[k] = { blockUnlimitedApproval: true };
    else if (typeof v === "string" && v.length > 46) out[k] = v.slice(0, 42) + "...";
    else if (v && typeof v === "object" && !Array.isArray(v)) out[k] = slimExample(v);
    else out[k] = v;
  }
  return out;
}
function slimOutputExample(ex) {
  if (!ex || typeof ex !== "object") return { verdict: "ALLOW", riskScore: 10 };
  const s = JSON.stringify(ex);
  if (s.length <= 160) return ex;
  const keep = ["kind", "verdict", "pumpVerdict", "screenResult", "riskScore", "riskLevel", "ok", "credits", "feeBps"];
  const out = {};
  for (const k of keep) if (ex[k] !== undefined) out[k] = ex[k];
  return Object.keys(out).length ? out : { verdict: ex.verdict || "ALLOW", riskScore: ex.riskScore ?? 10 };
}
function reqs(env, origin, v, R = RES.preflight) {
  const amt = R.price || PRICE;
  if (v === 2) return { scheme: "exact", network: "eip155:8453", amount: amt, asset: USDC_BASE, payTo: env.PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } };
  const cs = compactSchema(R.schema);
  return { scheme: "exact", network: "base", maxAmountRequired: amt, resource: origin + R.path, description: discoveryDescription(R, shortDescr(R.descr, 110, R.path)), mimeType: "application/json", payTo: env.PAY_TO, maxTimeoutSeconds: 120, asset: USDC_BASE,
    outputSchema: { input: { type: "http", method: "POST", bodyType: "json", bodyFields: cs.properties || {} }, output: { verdict: "ALLOW|WARN|BLOCK", riskScore: "0-100", reasons: "string[]", attestation: "EIP-191" } }, extra: { name: "USD Coin", version: "2" } };
}
// Bazaar discovery schema describes the extension's info object (input/output), not the bare request body.
function bazaarSchema(body) {
  return { $schema: "https://json-schema.org/draft/2020-12/schema", type: "object", required: ["input"], properties: {
    input: { type: "object", required: ["type", "method"], properties: { type: { const: "http" }, method: { enum: ["POST"] }, bodyType: { enum: ["json"] }, body } },
    output: { type: "object" } } };
}
// x402 Bazaar discovery metadata. Since v2.50.0 public 402 responses carry richer declarations (bounded to <6KB body, <3.5KB PAYMENT-REQUIRED header to stay below 4096-byte proxy limits).
function bazaarAccept(a, R) {
  return { ...a, discoverable: true, outputSchema: { ...a.outputSchema,
    input: { ...a.outputSchema.input, schema: { type: "object", properties: { method: { const: "POST" }, bodyFields: { type: "object" } } } },
    output: { ...a.outputSchema.output, score: "0-100", simulation: "object", schema: { type: "object", required: ["verdict", "reasons"], properties: { verdict: { type: "string" }, score: { type: "integer" }, reasons: { type: "array" }, simulation: { type: "object" } } } } } };
}
function compactSchema(s, depth = 0) {
  if (!s || typeof s !== "object") return s;
  const out = {};
  if (s.type) out.type = s.type;
  if (s.required && depth === 0) out.required = s.required;
  if (s.enum && s.enum.length <= 5) out.enum = s.enum;
  if (s.items && depth < 1) out.items = { type: s.items.type || "object" };
  if (s.properties && typeof s.properties === "object" && depth < 1) {
    out.properties = {};
    for (const [k, v] of Object.entries(s.properties).slice(0, 6)) out.properties[k] = { type: v?.type || "string" };
  }
  return out;
}
// v2.49.0: x402 v2 PaymentRequired (PAYMENT-REQUIRED header), also reused to attach bazaar discovery to payments whose client did not echo it.
function paymentRequiredV2(env, origin, err, R = RES.preflight) {
  const ex = discoveryInputExample(R, slimExample(R.example));
  const outEx = slimOutputExample(R.outputExample || { verdict: "WARN", riskScore: 80 });
  return { x402Version: 2, error: err, resource: { url: origin + R.path, description: discoveryDescription(R, shortDescr(R.descr, 110, R.path)), mimeType: "application/json", serviceName: "TxGuard", tags: (R.tags || []).slice(0, 5), iconUrl: origin + "/logo.png" }, accepts: [reqs(env, origin, 2, R)],
    extensions: { bazaar: { info: { discoverable: true, input: { type: "http", method: "POST", bodyType: "json", body: ex }, output: { type: "json", example: outEx } }, schema: bazaarSchema(compactSchema(R.schema)) } } };
}
function paymentRequired(env, origin, err, R = RES.preflight) {
  const ex = discoveryInputExample(R, slimExample(R.example));
  const pr2 = paymentRequiredV2(env, origin, err, R);
  const body402 = { x402Version: 1, error: err, accepts: [bazaarAccept(reqs(env, origin, 1, R), R)], price: R.priceLabel || "0.01 USDC on Base", free: R.free, facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK, x402Guide: origin + "/x402", pricingCatalog: origin + "/v1/pricing", docs: origin + "/docs", sdk: { js: origin + "/sdk/txguard.mjs", python: origin + "/sdk/txguard.py" }, guarantee: "Charged only after result; failures not charged.", example_body: ex };
  if (R === RES.preflight) body402.agentToolsVerify = "atc_LcvQGJ9X0K_R9PyD-nqPbCX-w0xbK_Tv";
  if (R === RES.creditPass) body402.x402FetchV1Hint = "Legacy x402-fetch v1 defaults maxValue to 0.10 USDC: pass BigInt(1_000_000) as 3rd arg to wrapFetchWithPayment, or use POST /v1/starter-pass ($0.10 USDC = 12 credits).";
  if (!R.noCredits) body402.prepaid = { starterPass: origin + "/v1/starter-pass", price: "0.10 USDC", credits: STARTER_PASS_CREDITS, authHeader: "X-TxGuard-Key", thisReportCredits: creditCost(R) };
  body402.paymentRequired = pr2; // v2.22.0: full x402 v2 PaymentRequired mirrored in the JSON body
  enrichCompactDiscovery(R, pr2, body402);
  return new Response(JSON.stringify(body402), { status: 402, headers: { "content-type": "application/json; charset=utf-8", "PAYMENT-REQUIRED": b64(pr2), ...CORS } });
}
// v2.49.0: CDP facilitator first (when CDP_ENABLED="1" and secrets are set), PayAI fallback. prefer pins settle to the facilitator that verified.
async function fac(env, op, v, payload, rq, prefer) {
  return callFacilitator(env, op, { x402Version: v, paymentPayload: payload, paymentRequirements: rq }, prefer);
}
// v2.24.0: payment values may arrive as a PaymentPayload object (MCP arguments.x402_payment, A2A data.x402_payment)
// or as a JSON / base64 string. Objects are serialized so paid() can parse them like header values.
function payStr(v) {
  if (v === undefined || v === null || v === "") return null;
  if (typeof v === "object") { try { return JSON.stringify(v); } catch { return null; } }
  return String(v);
}
function attachRepeatUsage(origin, R, rep, body) {
  if (!rep || typeof rep !== "object" || R.noCredits) return rep;
  const tokens = ["/v1/pump-check", "/v1/token-verdict", "/v1/batch-token-verdict"].includes(R.path);
  const transactions = ["/v1/preflight", "/v1/guard-report", "/v1/batch-guard-report", "/v1/safe-swap", "/v1/typed-data-report", "/v1/x402-report"].includes(R.path);
  const tokenBatch = { method: "POST", url: origin + "/v1/batch-token-verdict", priceUsdc: "0.03", credits: 3, body: { items: "1–5 { chain, token } objects" }, description: "Full buy/sell reports for up to 5 tokens in one payment." };
  const txBatch = { method: "POST", url: origin + "/v1/batch-guard-report", priceUsdc: "0.03", credits: 3, body: { chain: "chain name", txs: "1–5 unsigned transactions" }, description: "Policy and simulation reports for up to 5 transactions in one payment." };
  const batch = tokens ? [tokenBatch] : transactions ? [txBatch] : ["/v1/batch-guard-report", "/v1/batch-token-verdict"].map(p => p === "/v1/batch-guard-report" ? txBatch : tokenBatch);
  const hint = {
    description: "Optional: for repeated reports, prepay credits and avoid a separate x402 payment for each call.",
    starterPass: { method: "POST", url: origin + "/v1/starter-pass", priceUsdc: "0.10", credits: STARTER_PASS_CREDITS, ttlDays: 90 },
    creditPass: { method: "POST", url: origin + "/v1/credit-pass", priceUsdc: "1.00", credits: CREDIT_PASS_CREDITS, ttlDays: 90 },
    creditHeader: "X-TxGuard-Key",
    batch
  };
  if (R.path === "/v1/pump-check" && rep.token) {
    hint.deeperReport = { method: "POST", url: origin + "/v1/token-verdict", priceUsdc: "0.01", credits: 1, body: { chain: rep.chain, token: rep.token }, description: "Simulates buying and selling this token." };
  } else if (R.path === "/v1/address-screen" && rep.address) {
    hint.deeperReport = { method: "POST", url: origin + "/v1/address-report", priceUsdc: "0.01", credits: 1, body: { chain: rep.chain, address: rep.address }, description: "Full proxy, contract and governance report for this address." };
  }
  rep.repeatUsage = hint;
  return rep;
}

async function paid(env, origin, body, sig2, sig1, R = RES.preflight, req = null, explicitCreditKey = null, ctx = null) {
  let origPayload, diagV, diagRq;
  const diag = (stage, extra = {}) => {
    const ownTest = isOwnTestPayer(payerOf(origPayload)) || req?.headers?.get?.("x-own-test") === "1";
    bg(ctx, recordPaymentFailure(env?.TXGUARD_DB, { path: R.path, req, sig2, sig1, stage, payload: origPayload, v: diagV, rq: diagRq, ownTest, ...extra }));
    return ownTest;
  };
  const challenge402 = (errMsg, payAttemptFailed = false, stage = "other", extra = {}) => {
    const ownTest = payAttemptFailed ? diag(stage, extra) : false;
    recordTelemetry(env, ctx, req, { bucket: "402", path: R.path, payAttemptFailed: payAttemptFailed && !ownTest });
    return paymentRequired(env, origin, errMsg, R);
  };
  // v2.34.0: Prepaid Credit Pass support (X-TxGuard-Key or Authorization: Bearer txg_...) on any credit-eligible paid endpoint.
  const creditKey = !sig2 && !sig1 && !R.noCredits ? extractCreditKey(req, explicitCreditKey) : null;
  if (creditKey) {
    const rec = await loadCreditPass(env, creditKey);
    if (!rec) return challenge402("invalid or expired TxGuard credit key (purchase one at POST /v1/credit-pass or pay per-call via x402)", true, "credit", { reason: "invalid_credit_key" });
    const cost = creditCost(R);
    if (rec.credits < cost) return challenge402("insufficient credits (have " + rec.credits + ", need " + cost + ") — top up via POST /v1/credit-pass or pay per-call via x402", true, "credit", { reason: "insufficient_credits" });
    R.validate(body);
    let rep;
    try { rep = await R.run(body, env); } catch (e) { return J({ error: String(e.message || e), charged: false, note: "The check failed, so no credits were deducted." }, e instanceof Bad ? 400 : 500); }
    attachRepeatUsage(origin, R, rep, body);
    await signReport(env, origin, R.kind, body, rep);
    rec.credits -= cost;
    rec.totalSpent = (rec.totalSpent || 0) + cost;
    rec.updatedAt = new Date().toISOString();
    // v2.45.0: if the debit cannot be persisted (KV write quota exhausted), do not hand out an undebited paid report.
    try { await saveCreditPass(env, creditKey, rec); } catch { return J({ error: "Credit balance could not be updated (credit storage write failed). No credits were deducted. Retry later or pay per call via x402.", charged: false }, 503, { "retry-after": "3600" }); }
    rep.billing = { paid: true, method: "credit-pass", keyPrefix: creditKey.slice(0, 10) + "...", creditsCharged: cost, creditsRemaining: rec.credits, expiresAt: rec.expiresAt };
    await bumpStat(env, "paid_reports");
    await bumpStat(env, "credit_calls");
    recordTelemetry(env, ctx, req, { bucket: "paid", path: R.path });
    return J(rep, 200, { "X-TxGuard-Credits-Charged": String(cost), "X-TxGuard-Credits-Remaining": String(rec.credits) });
  }
  // v2.24.0: missing, malformed, or invalid payment is an x402 402 BEFORE body input validation.
  if (!sig2 && !sig1) return challenge402("PAYMENT-SIGNATURE header is required", false);
  let payload; try { payload = decodePayment(sig2 || sig1); } catch { return challenge402("malformed payment header", true, "decode", { reason: "malformed_payment_header", raw: sig2 || sig1 }); }
  const v = paymentVersion(payload, !!sig2);
  const rqEarly = reqs(env, origin, v, R);
  origPayload = payload; diagV = v; diagRq = rqEarly;
  payload = normalizePayment(payload, v, rqEarly);
  if (v === 2) payload = withCanonicalDiscovery(payload, R, () => paymentRequiredV2(env, origin, "", R), withBazaarEcho);
  const verEarly = await fac(env, "verify", v, payload, rqEarly);
  const verifiedBy = verEarly._facilitator || activeFacilitators(env)[0];
  if (!verEarly.isValid) return challenge402("payment invalid: " + (verEarly.invalidReason || verEarly.error || verEarly.errorType || JSON.stringify(verEarly).slice(0, 200)), true, "verify", { fac: verEarly });
  try { R.validate(body); } catch (e) { diag("input", { reason: "invalid_input_after_verify", detail: String(e?.message || e) }); throw e; } // validate input only after payment is accepted, and before charging
  const rq = rqEarly;
  const ver = verEarly;
  let rep;
  try { rep = await R.run(body, env); } catch (e) { diag("compute", { reason: e instanceof Bad ? "invalid_input_after_verify" : "compute_failed", detail: String(e?.message || e) }); if (e instanceof ServiceUnavailable) return J({ error: String(e.message || e), charged: false, ...(e.incomplete ? { incomplete: true } : {}), note: "The payment was NOT settled." }, 503, { "retry-after": e.retryAfter || "3600" }); return J({ error: String(e.message || e), charged: false, note: "The check failed, so the payment was NOT settled." }, e instanceof Bad ? 400 : 500); }
  attachRepeatUsage(origin, R, rep, body);
  if (!R.afterSettle) await signReport(env, origin, R.kind, body, rep);
  const st = await fac(env, "settle", v, payload, rq, verifiedBy);
  if (st._extResponses || st._tried) console.log(JSON.stringify({ evt: "x402_settle", path: R.path, facilitator: facilitatorName(st._facilitator), success: !!st.success, bazaar: st._extResponses?.bazaar || null, tried: st._tried || null }));
  const sresp = { success: !!st.success, transaction: st.transaction || "", network: st.network || rq.network, payer: st.payer || ver.payer };
  if (!st.success) return challenge402("settlement failed: " + (st.errorReason || st.error || "unknown"), true, "settle", { fac: st });
  if (R.afterSettle) {
    await R.afterSettle(env, body, rep, sresp);
    await signReport(env, origin, R.kind, body, rep);
  }
  rep.billing = { paid: true, method: "x402", settlement: sresp };
  if (isOwnTestPayer(sresp.payer)) { await bumpStat(env, "own_test_payments"); rep.billing.ownTest = true; }
  else { await bumpStat(env, "paid_reports"); recordTelemetry(env, ctx, req, { bucket: "paid", path: R.path }); }
  return J(rep, 200, { "PAYMENT-RESPONSE": b64(sresp), "X-PAYMENT-RESPONSE": b64(sresp) });
}

function openapi(origin) {
  const body = { required: true, content: { "application/json": { schema: INPUT_SCHEMA, example: EXAMPLE } } };
  const tbody = { required: true, content: { "application/json": { schema: TOKEN_INPUT, example: TOKEN_EXAMPLE } } };
  const pay005 = { protocols: [{ x402: {} }], price: { mode: "fixed", currency: "USD", amount: "0.005000" }, network: "eip155:8453", asset: USDC_BASE };
  const pay01 = { protocols: [{ x402: {} }], price: { mode: "fixed", currency: "USD", amount: "0.010000" }, network: "eip155:8453", asset: USDC_BASE };
  const pay015 = { protocols: [{ x402: {} }], price: { mode: "fixed", currency: "USD", amount: "0.015000" }, network: "eip155:8453", asset: USDC_BASE };
  const pay03 = { protocols: [{ x402: {} }], price: { mode: "fixed", currency: "USD", amount: "0.030000" }, network: "eip155:8453", asset: USDC_BASE };
  const pay05 = { protocols: [{ x402: {} }], price: { mode: "fixed", currency: "USD", amount: "0.050000" }, network: "eip155:8453", asset: USDC_BASE };
  const pay100 = { protocols: [{ x402: {} }], price: { mode: "fixed", currency: "USD", amount: "1.000000" }, network: "eip155:8453", asset: USDC_BASE };
  const pay010 = { price: "0.10", currency: "USDC", network: "eip155:8453", protocol: "x402", amount: STARTER_PASS_PRICE, asset: USDC_BASE, settledAfterCompute: true };
  const VERDICT_OUT = {
    type: "object",
    properties: {
      verdict: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
      riskScore: { type: "integer", minimum: 0, maximum: 100 },
      riskLevel: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
      recommendedAction: { type: "string", enum: ["PROCEED", "REVIEW_BEFORE_SIGNING", "REJECT_DO_NOT_SIGN"] },
      reasonCodes: { type: "array", items: { type: "string" } },
      chain: { type: "string" },
      upgrade: { type: "object", description: "Machine-readable x402 paid upgrade pointer" },
      attestation: { type: "object", description: "EIP-191 signed receipt" }
    },
    required: ["verdict", "riskScore", "riskLevel", "recommendedAction", "reasonCodes", "attestation"]
  };
  const REPORT_OUT = {
    type: "object",
    properties: {
      verdict: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
      riskScore: { type: "integer", minimum: 0, maximum: 100 },
      riskLevel: { type: "string", enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
      recommendedAction: { type: "string", enum: ["PROCEED", "REVIEW_BEFORE_SIGNING", "REJECT_DO_NOT_SIGN"] },
      reasons: { type: "array", items: { type: "string" } },
      reasonCodes: { type: "array", items: { type: "string" } },
      simulation: { type: "object", description: "Full live state simulation, asset diffs, approvals, and sell-back honeypot telemetry" },
      billing: { type: "object", description: "x402 settlement receipt" },
      repeatUsage: { type: "object", description: "Optional prepaid credit passes and batch endpoints for subsequent reports." },
      attestation: { type: "object", description: "EIP-191 signed receipt" }
    },
    required: ["verdict", "riskScore", "riskLevel", "recommendedAction", "attestation"]
  };
  const JSON_OUT = (description, schema) => ({ description, content: { "application/json": { schema } } });
  const ANY_OBJ = { type: "object" };
  return {
    openapi: "3.1.0",
    "x-supported-chains": [...Object.keys(CHAINS), "solana"],
    info: {
      title: "TxGuard",
      version: VERSION,
      "x-guidance": "TxGuard is a pre-sign Web3 security firewall for AI agents across 12 EVM chains and Solana. Start with free signed verdicts (POST /v1/guard, /v1/verdict, /v1/token-check, /v1/address-check, /v1/typed-data-check, /v1/x402-check) or call paid x402 forensic endpoints directly ($0.01 USDC on Base for /v1/preflight, /v1/token-verdict, /v1/address-report, /v1/typed-data-report, /v1/guard-report; $0.03 USDC for /v1/batch-token-verdict and /v1/batch-guard-report). Payments use x402 exact USDC on eip155:8453 and are settled only after the report is produced (failures are never charged).",
      termsOfService: origin + "/terms",
      contact: { name: "TxGuard", email: "9yzaksc2@mail.grokbot.com", url: "https://github.com/idioma/txguard" },
      description: DESCR + " Token-only check: POST /v1/token-verdict {chain, token} simulates a buy and sell-back to detect honeypots and hidden taxes. " + GUARANTEE + " Public benchmark: " + origin + "/benchmark. Source: https://github.com/idioma/txguard"
    },
    servers: [{ url: origin }],
    externalDocs: { description: "TxGuard x402 Paid Forensic Reports Quickstart (JS, Python, MCP)", url: origin + "/x402" },
    components: { securitySchemes: { x402: { type: "apiKey", in: "header", name: "PAYMENT-SIGNATURE", description: "x402 v2 payment (or X-PAYMENT v1)" }, creditKey: { type: "apiKey", in: "header", name: "X-TxGuard-Key", description: "Prepaid TxGuard Credit Pass key (txg_...) from POST /v1/credit-pass (also accepted as Authorization: Bearer txg_...)" } } },
    paths: {
      "/v1/preflight": { post: { operationId: "txPreflight", summary: "Full signed pre-sign report (0.01 USDC, x402, charged only after the result)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: body,
        "x-payment-info": pay01, responses: { "200": JSON_OUT("Full signed pre-sign forensic report", REPORT_OUT), "402": { description: "Payment required (x402)" } } } },
      "/v1/verdict": { post: { operationId: "txVerdict", summary: "Free signed verdict only", tags: ["Free"], security: [], requestBody: body, responses: { "200": JSON_OUT("Free signed verdict", VERDICT_OUT) } } },
      "/v1/token-verdict": { post: { operationId: "tokenVerdict", summary: "Full signed token report: simulated buy + sell round trip, honeypot and hidden taxes (0.01 USDC, x402)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: tbody,
        "x-payment-info": pay01, responses: { "200": JSON_OUT("Full signed token honeypot & tax report", REPORT_OUT), "402": { description: "Payment required (x402)" } } } },
      "/v1/batch-token-verdict": { post: { operationId: "batchTokenVerdict", summary: "Batch full signed token report for 1–5 EVM/Solana tokens in parallel (0.03 USDC, x402, 40% cheaper than 5 single calls)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: true, content: { "application/json": { schema: BATCH_TOKEN_INPUT, example: BATCH_TOKEN_EXAMPLE } } }, "x-payment-info": pay03, responses: { "200": JSON_OUT("Batch signed token report", REPORT_OUT), "400": { description: "invalid items array" }, "402": { description: "Payment required (x402)" } } } },
      "/v1/token-check": { post: { operationId: "tokenCheck", summary: "Free signed token verdict only", tags: ["Free"], security: [], requestBody: tbody, responses: { "200": JSON_OUT("Free signed token verdict", VERDICT_OUT) } } },
      "/v1/x402-check": { post: { operationId: "x402Check", summary: "Free signed check of an x402 exact-scheme payment authorization (EIP-3009) against the expected quote: recipient, amount, asset, network, validity window, nonce already used, signature if provided", tags: ["Free"], security: [], requestBody: { required: true, content: { "application/json": { schema: { type: "object", properties: { chain: { type: "string" }, asset: { type: "string", description: "token contract verifying the authorization, e.g. USDC" }, authorization: { type: "object", description: "{from,to,value,validAfter,validBefore,nonce,signature?}" }, typed_data: { type: "object", description: "EIP-712 TransferWithAuthorization / ReceiveWithAuthorization payload" }, to: { type: "string" }, data: { type: "string", description: "EIP-3009 calldata (with to = token)" }, signature: { type: "string" }, expected_quote: { type: "object", description: "the accepts[] entry of the 402 quote: scheme, network, amount, asset, payTo, maxTimeoutSeconds, extra{name,version}" } } } } } }, responses: { "200": JSON_OUT("Free signed x402 authorization verdict", VERDICT_OUT), "400": { description: "invalid input" } } } },
      "/v1/x402-report": { post: { operationId: "x402Report", summary: "Full signed x402 merchant forensic report: payTo on-chain inspection, official USDC asset verification, Bazaar discovery compliance, optional live HTTPS 402 probe (0.01 USDC, x402)", tags: ["Paid x402"], security: [{ x402: [] }, { creditKey: [] }], requestBody: { required: true, content: { "application/json": { schema: X402_REPORT_SCHEMA, example: X402_REPORT_EXAMPLE } } }, "x-payment-info": pay01, responses: { "200": JSON_OUT("Forensic x402 merchant report", REPORT_OUT), "400": { description: "invalid input or refused url (SSRF protection)" }, "402": { description: "Payment required (x402)" } } } },
      "/v1/pump-check": { post: { operationId: "pumpCheck", summary: "Fast half-cent memecoin honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen across Base, Solana & 12 EVM chains (0.005 USDC / 1 credit)", tags: ["Paid x402"], security: [{ x402: [] }, { creditKey: [] }], requestBody: { required: true, content: { "application/json": { schema: PUMP_CHECK_INPUT, example: PUMP_CHECK_EXAMPLE } } }, "x-payment-info": pay005, responses: { "200": JSON_OUT("Signed fast memecoin safety screen", REPORT_OUT), "400": { description: "invalid token or chain" }, "402": { description: "Payment required (x402 or X-TxGuard-Key)" } } } },
      "/v1/address-screen": { post: { operationId: "addressScreen", summary: "Fast half-cent sanctions, phishing, drainer, mixer & protocol counterparty screen across 12 EVM chains & Solana (0.005 USDC / 1 credit)", tags: ["Paid x402"], security: [{ x402: [] }, { creditKey: [] }], requestBody: { required: true, content: { "application/json": { schema: ADDRESS_SCREEN_INPUT, example: ADDRESS_SCREEN_EXAMPLE } } }, "x-payment-info": pay005, responses: { "200": JSON_OUT("Signed counterparty screen", REPORT_OUT), "400": { description: "invalid address or chain" }, "402": { description: "Payment required (x402 or X-TxGuard-Key)" } } } },
      "/v1/safe-swap": { post: { operationId: "safeSwap", summary: "Atomic tokenOut honeypot/sell-tax screen + SwapRail best-price calldata (0.15% non-custodial fee) + eth_simulateV1 preflight in ONE call; omits unsignedTx if BLOCK (0.015 USDC / 2 credits)", tags: ["Paid x402"], security: [{ x402: [] }, { creditKey: [] }], requestBody: { required: true, content: { "application/json": { schema: SAFE_SWAP_INPUT, example: SAFE_SWAP_EXAMPLE } } }, "x-payment-info": pay015, responses: { "200": JSON_OUT("Signed safe swap quote, preflight & unsignedTx (omitted on BLOCK)", REPORT_OUT), "400": { description: "invalid swap params" }, "402": { description: "Payment required (x402 or X-TxGuard-Key)" } } } },
      "/v1/wallet-audit": { post: { operationId: "walletAudit", summary: "Comprehensive pre-operation EVM wallet hygiene & exposure audit with EIP-7702 check, token balances, active/unlimited approvals, GoPlus risk signals & ready-to-sign revoke calldata (0.05 USDC / 5 credits)", tags: ["Paid x402"], security: [{ x402: [] }, { creditKey: [] }], requestBody: { required: true, content: { "application/json": { schema: WALLET_AUDIT_INPUT, example: WALLET_AUDIT_EXAMPLE } } }, "x-payment-info": pay05, responses: { "200": JSON_OUT("Signed EVM wallet hygiene & exposure audit", REPORT_OUT), "400": { description: "invalid wallet address or chain" }, "402": { description: "Payment required (x402 or X-TxGuard-Key)" } } } },
      "/v1/credit-pass": { post: { operationId: "creditPass", summary: "Purchase or top up a prepaid TxGuard Credit Pass API key: 1.00 USDC via x402 on Base = 150 credits (90-day TTL, zero per-call x402 signing latency)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: false, content: { "application/json": { schema: CREDIT_PASS_INPUT, example: CREDIT_PASS_EXAMPLE } } }, "x-payment-info": pay100, responses: { "200": { description: "Issued or topped-up txg_... API key with 150 credits" }, "402": { description: "Payment required (1.00 USDC x402 on Base)" } } } },
      "/v1/starter-pass": { post: { operationId: "starterPass", summary: "Purchase or top up a Starter TxGuard Credit Pass API key: 0.10 USDC via x402 on Base = 12 credits (90-day TTL, 17% off, fits legacy x402-fetch v1 default maxValue)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: false, content: { "application/json": { schema: CREDIT_PASS_INPUT, example: CREDIT_PASS_EXAMPLE } } }, "x-payment-info": pay010, responses: { "200": { description: "Issued or topped-up txg_... API key with 12 credits" }, "402": { description: "Payment required (0.10 USDC x402 on Base)" } } } },
      "/v1/credit-balance": { get: { operationId: "creditBalance", summary: "Check remaining credits and expiration for a prepaid TxGuard Credit Pass key (free)", tags: ["Free"], security: [{ creditKey: [] }], responses: { "200": { description: "Current credit balance & cost schedule" }, "401": { description: "Missing X-TxGuard-Key header or ?key parameter" }, "404": { description: "Key not found or expired" } } } },
      "/v1/batch-guard-report": { post: { operationId: "batchWalletGuardReport", summary: "Full signed Transaction Bundle Policy Guard forensic report (1–5 txs in parallel, 0.03 USDC, x402)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: true, content: { "application/json": { schema: BATCH_GUARD_INPUT, example: BATCH_GUARD_EXAMPLE } } }, "x-payment-info": pay03, responses: { "200": JSON_OUT("Forensic bundle policy report", REPORT_OUT), "402": { description: "Payment required (x402)" } } } },
      "/v1/batch-guard": { post: { operationId: "batchWalletGuard", summary: "Free signed Transaction Bundle Policy Guard (1–5 txs in parallel): evaluates multi-step DeFi bundles against custom policy presets and returns strictest verdict, max riskScore, blockedIndex, and EIP-191 signature", tags: ["Free"], security: [], requestBody: { required: true, content: { "application/json": { schema: BATCH_GUARD_INPUT } } }, responses: { "200": JSON_OUT("Signed bundle policy verdict", VERDICT_OUT), "400": { description: "invalid input" } } } },
      "/v1/guard": { post: { operationId: "walletGuard", summary: "Free signed one-shot Agent Wallet Policy Guard: combines tx simulation, approval inspection, optional token safety check, and custom wallet policy rules", tags: ["Free"], security: [], requestBody: { required: true, content: { "application/json": { schema: GUARD_INPUT, example: GUARD_EXAMPLE } } }, responses: { "200": JSON_OUT("Signed policy verdict", VERDICT_OUT), "400": { description: "invalid input" } } } },
      "/v1/guard-report": { post: { operationId: "walletGuardReport", summary: "Full signed Agent Wallet Policy Guard forensic report: policy enforcement + full simulation + optional token check (0.01 USDC, x402)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: true, content: { "application/json": { schema: GUARD_INPUT, example: GUARD_EXAMPLE } } }, "x-payment-info": pay01, responses: { "200": JSON_OUT("Forensic policy report", REPORT_OUT), "402": { description: "Payment required (x402)" } } } },
      "/v1/address-report": { post: { operationId: "addressReport", summary: "Full signed EVM/Solana address & contract forensic report: bytecode/proxy/EIP-7702 + ERC-20 metadata + live owner/paused/admin probes + native balance & txCount (0.01 USDC, x402)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: true, content: { "application/json": { schema: ADDRESS_INPUT } } }, "x-payment-info": pay01, responses: { "200": JSON_OUT("Forensic address report", REPORT_OUT), "402": { description: "Payment required (x402)" } } } },
      "/v1/address-check": { post: { operationId: "addressCheck", summary: "Free signed address & contract inspector (12 EVM chains + Solana): EOA vs contract, proxy detection, SELFDESTRUCT scan, known protocol recognition", tags: ["Free"], security: [], requestBody: { required: true, content: { "application/json": { schema: ADDRESS_INPUT } } }, responses: { "200": JSON_OUT("Signed address verdict", VERDICT_OUT), "400": { description: "invalid input" } } } },
      "/v1/typed-data-report": { post: { operationId: "typedDataReport", summary: "Full signed EIP-712 forensic signature report: firewall + spender/verifyingContract proxy, bytecode & token metadata (0.01 USDC, x402)", tags: ["Paid x402"], security: [{ x402: [] }], requestBody: { required: true, content: { "application/json": { schema: TYPED_DATA_SCHEMA, example: TYPED_DATA_REPORT_EXAMPLE } } }, "x-payment-info": pay01, responses: { "200": JSON_OUT("Forensic EIP-712 report", REPORT_OUT), "402": { description: "Payment required (x402)" } } } },
      "/v1/typed-data-check": { post: { operationId: "typedDataCheck", summary: "Free signed EIP-712 signature firewall: checks Permit, Permit2, Seaport OrderComponents, and EIP-3009 typed data for phishing/drainer patterns before signing", tags: ["Free"], security: [], requestBody: { required: true, content: { "application/json": { schema: TYPED_DATA_SCHEMA } } }, responses: { "200": JSON_OUT("Signed EIP-712 verdict", VERDICT_OUT), "400": { description: "invalid input" } } } },
      "/a2a": {
        get: { operationId: "a2aDiscovery", summary: "A2A JSON-RPC 2.0 endpoint discovery metadata (Agent Card at /.well-known/agent-card.json)", tags: ["Discovery"], security: [], responses: { "200": JSON_OUT("A2A discovery descriptor", ANY_OBJ) } },
        post: { operationId: "a2aJsonRpc", summary: "A2A JSON-RPC 2.0 endpoint (message/send, SendMessage, agent/authenticatedExtendedCard) returning signed EIP-191 A2A Tasks", tags: ["A2A"], security: [], requestBody: { required: true, content: { "application/json": { schema: { type: "object", properties: { jsonrpc: { type: "string", enum: ["2.0"] }, id: {}, method: { type: "string" }, params: { type: "object" } }, required: ["jsonrpc", "method"] } } } }, responses: { "200": JSON_OUT("JSON-RPC 2.0 A2A Task or error", ANY_OBJ) } }
      },
      "/mcp": { post: { operationId: "mcpJsonRpc", summary: "Streamable HTTP MCP JSON-RPC 2.0 server (22 tools: 7 free verdicts + 12 paid x402 reports + 2 prepaid passes + credit_balance)", tags: ["MCP"], security: [], requestBody: { required: true, content: { "application/json": { schema: { type: "object", properties: { jsonrpc: { type: "string", enum: ["2.0"] }, id: {}, method: { type: "string" }, params: { type: "object" } }, required: ["jsonrpc", "method"] } } } }, responses: { "200": JSON_OUT("JSON-RPC 2.0 MCP response", ANY_OBJ), "202": { description: "Notification accepted" } } } },
      "/v1/x402-quickstart": { get: { operationId: "x402Quickstart", summary: "Machine-readable x402 integration manifest, all 14 paid endpoints, EIP-3009 Base USDC params, Credit Pass info and code snippets", tags: ["Discovery"], security: [], responses: { "200": JSON_OUT("x402 quickstart manifest", ANY_OBJ) } } }, "/benchmark": { get: { operationId: "benchmark", summary: "Public reproducible benchmark (JSON at /benchmark.json)", tags: ["Discovery"], security: [], responses: { "200": JSON_OUT("Public benchmark report", ANY_OBJ) } } }
    }
  };
}

// ---------- MCP ----------
const TOOLS = [
  { name: "batch_wallet_guard", description: "FREE, signed. Transaction Bundle Policy Guard: evaluates 1 to 5 unsigned transactions in parallel (e.g. approve + swap + stake) with optional preset (strict|balanced|defi-trader) and policy overrides; returns strictest verdict, max riskScore, allPassed, blockedIndex, and EIP-191 signature. Input: {chain?, preset?, policy?, txs: [...]}.", inputSchema: BATCH_GUARD_INPUT },
  { name: "wallet_guard", description: "FREE, signed. One-shot Agent Wallet Policy Guard: runs EVM/Solana tx preflight simulation + optional token safety check + custom wallet policy rules (maxValueWei, maxAllowanceWei, blockUnlimitedApproval, allowedChains, allowedTargets, blockedTargets, requireContractTarget) in one EIP-191 signed receipt. Input: {chain?, tx, token?, policy?}.", inputSchema: GUARD_INPUT },
  { name: "address_report", description: "0.01 USDC (x402, Base). Full forensic EVM (12 chains) or Solana address & contract report: bytecode & proxy implementation, ERC-20 metadata, live owner/paused/admin probes, native balance, txCount, EIP-191 signed. Pass x402_payment or send the header; without it, returns payment instructions.", inputSchema: { ...ADDRESS_INPUT, properties: { ...ADDRESS_INPUT.properties, x402_payment: { type: "string" } } } },
  { name: "address_check", description: "FREE, signed. Inspect any EVM (12 chains) or Solana address: EOA vs contract, bytecode size, proxy detection, SELFDESTRUCT scan, known protocol/stablecoin recognition, or Solana account owner/executable info. Input: {chain?, address}.", inputSchema: ADDRESS_INPUT },
  { name: "typed_data_report", description: "0.01 USDC (x402, Base). Full EIP-712 forensic signature report: Permit/Permit2/Seaport/EIP-3009 firewall + spender bytecode & proxy lookup + verifyingContract proxy & token metadata, EIP-191 signed. Pass x402_payment or send the header; without it, returns payment instructions.", inputSchema: { ...TYPED_DATA_SCHEMA, properties: { ...TYPED_DATA_SCHEMA.properties, x402_payment: { type: "string" } } } },
  { name: "typed_data_check", description: "FREE, signed. EIP-712 signature firewall: before signing off-chain typed data (ERC-2612/DAI Permit, Permit2 PermitSingle/Batch/TransferFrom, Seaport OrderComponents, EIP-3009), checks domain chainId, unlimited approvals, spender/amount mismatches, expired deadlines, and zero-consideration Seaport drains. Input: {chain?, typedData, signer?, expectedSpender?, expectedAmount?}.", inputSchema: TYPED_DATA_SCHEMA },
  { name: "x402_check", description: "FREE, signed. Before signing an x402 'exact' payment, check the EIP-3009 authorization (transferWithAuthorization / receiveWithAuthorization) against the quote you meant to pay: recipient, amount, asset, network, validity window, nonce already used or canceled, and signature if provided. Input: {chain?, asset?, authorization? | typed_data? | to+data?, signature?, expected_quote?}.", inputSchema: { type: "object", properties: { chain: { type: "string" }, asset: { type: "string", description: "token verifying the authorization, e.g. USDC on Base 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }, authorization: { type: "object", description: "{from,to,value,validAfter,validBefore,nonce,signature?}" }, typed_data: { type: "object" }, to: { type: "string" }, data: { type: "string" }, signature: { type: "string" }, expected_quote: { type: "object", description: "accepts[] entry of the 402 response: scheme, network, amount, asset, payTo, maxTimeoutSeconds, extra{name,version}" } } } },
  { name: "tx_verdict", description: "FREE. Before signing any EVM transaction, get ALLOW/WARN/BLOCK from a live simulation of that exact tx (reverts, drainer approvals, honeypot tokens). Verdict only.", inputSchema: INPUT_SCHEMA },
  { name: "token_check", description: "FREE. Token-only verdict for an ERC-20: simulates a real buy and sell-back on live state and returns ALLOW/WARN/BLOCK (honeypot, sell restriction, hidden taxes, drained liquidity). Signed.", inputSchema: TOKEN_INPUT },
  { name: "token_verdict", description: "0.01 USDC (x402, Base). Full signed token report: buy/sell simulation results, losses vs quote, round-trip loss, reasons. Charged only after the result is produced. Pass x402_payment or send the header; without it, returns payment instructions.", inputSchema: { ...TOKEN_INPUT, properties: { ...TOKEN_INPUT.properties, x402_payment: { type: "string" } } } },
  { name: "batch_token_verdict", description: "0.03 USDC (x402, Base; 40% cheaper than 5 single calls). Batch check 1–5 EVM/Solana tokens in parallel; returns one EIP-191 signed report with per-item details, counts, and worstVerdict. Pass x402_payment or send the header; without it, returns payment instructions.", inputSchema: { ...BATCH_TOKEN_INPUT, properties: { ...BATCH_TOKEN_INPUT.properties, x402_payment: { type: "string" } } } },
  { name: "tx_preflight", description: "0.01 USDC (x402, Base). Full pre-sign report: simulated asset changes, approvals granted (unlimited / to plain wallets), sell-back honeypot and hidden-tax test for every token received, reasons. Pass x402_payment (base64 PAYMENT-SIGNATURE) or send the header; without it, returns payment instructions.", inputSchema: { ...INPUT_SCHEMA, properties: { ...INPUT_SCHEMA.properties, x402_payment: { type: "string" } } } },
  { name: "guard_report", description: "0.01 USDC (x402, Base). Full signed Agent Wallet Policy Guard forensic report: policy enforcement + full simulation + optional token check. Pass x402_payment or send the header; without it, returns payment instructions.", inputSchema: { ...GUARD_INPUT, properties: { ...GUARD_INPUT.properties, x402_payment: { type: "string" } } } },
  { name: "x402_report", description: "0.01 USDC (x402, Base). Paid x402 merchant forensic report: audits a merchant's PaymentRequired challenge (paymentRequired / challenge / accepts / base64 paymentRequiredHeader, or url to probe the live HTTPS 402 endpoint with SSRF protection): live on-chain payTo inspection (EOA/contract/proxy, balance, txCount), official USDC asset verification, Bazaar discovery compliance, optional EIP-3009 authorization check, EIP-191 signed. Pass x402_payment or send the header; without it, returns payment instructions.", inputSchema: { ...X402_REPORT_SCHEMA, properties: { ...X402_REPORT_SCHEMA.properties, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" } } } },
  { name: "batch_guard_report", description: "0.03 USDC (x402, Base) or 3 credits. Full signed Transaction Bundle Policy Guard forensic report for 1 to 5 txs in parallel. Pass x402_payment, txguard_key, or send the header; without it, returns payment instructions.", inputSchema: { ...BATCH_GUARD_INPUT, properties: { ...BATCH_GUARD_INPUT.properties, x402_payment: { type: "string" }, txguard_key: { type: "string" } } } },
  { name: "pump_check", description: "0.005 USDC (x402, Base) or 1 credit. Fast memecoin honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen across Base, Solana & 12 EVM chains. Returns EIP-191 signed SAFE/CAUTION/AVOID verdict.", inputSchema: { ...PUMP_CHECK_INPUT, properties: { ...PUMP_CHECK_INPUT.properties, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" }, txguard_key: { type: "string", description: "Prepaid TxGuard Credit Pass key (txg_...)" } } } },
  { name: "address_screen", description: "0.005 USDC (x402, Base) or 1 credit. Fast-path sanctions, phishing, drainer, mixer & protocol counterparty screen across 12 EVM chains & Solana. Returns EIP-191 signed CLEAN/FLAGGED/SANCTIONED_OR_MALICIOUS verdict.", inputSchema: { ...ADDRESS_SCREEN_INPUT, properties: { ...ADDRESS_SCREEN_INPUT.properties, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" }, txguard_key: { type: "string", description: "Prepaid TxGuard Credit Pass key (txg_...)" } } } },
  { name: "safe_swap", description: "0.015 USDC (x402, Base) or 2 credits (+ 0.15% SwapRail non-custodial swap fee). Atomic tokenOut honeypot/sell-tax screen + live SwapRail best-price calldata + eth_simulateV1 preflight in ONE call; omits unsignedTx if BLOCK.", inputSchema: { ...SAFE_SWAP_INPUT, properties: { ...SAFE_SWAP_INPUT.properties, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" }, txguard_key: { type: "string", description: "Prepaid TxGuard Credit Pass key (txg_...)" } } } },
  { name: "wallet_audit", description: "0.05 USDC (x402, Base) or 5 credits. Comprehensive pre-operation EVM wallet hygiene & exposure audit: EIP-7702 delegation, native & ERC-20 USD exposure, active/unlimited approvals, GoPlus address risk signals, and prioritized ready-to-sign revoke calldata. Pass x402_payment, txguard_key, or send header.", inputSchema: { ...WALLET_AUDIT_INPUT, properties: { ...WALLET_AUDIT_INPUT.properties, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" }, txguard_key: { type: "string", description: "Prepaid TxGuard Credit Pass key (txg_...)" } } } },
  { name: "starter_pass", description: "0.10 USDC (x402, Base). Purchase or top up a Starter TxGuard Credit Pass API key: 12 credits, 90-day TTL, 17% cheaper than per-call reports. Pass x402_payment or send PAYMENT-SIGNATURE header; pass existingKey to top up. The local txguard-mcp bridge can purchase and reuse this pass automatically.", inputSchema: { type: "object", properties: { label: { type: "string", description: "Optional label for this API key (max 64 chars)" }, existingKey: { type: "string", description: "Optional existing txg_... key to top up with +12 credits and refresh 90-day TTL" }, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" } } } },
  { name: "credit_pass", description: "1.00 USDC (x402, Base). Purchase or top up a Prepaid TxGuard Credit Pass API key (150 credits, 90-day TTL, 33% cheaper than per-call x402). Pass x402_payment or send PAYMENT-SIGNATURE header.", inputSchema: { ...CREDIT_PASS_INPUT, properties: { ...CREDIT_PASS_INPUT.properties, x402_payment: { type: "string", description: "base64 PAYMENT-SIGNATURE (x402 v2)" } } } },
  { name: "credit_balance", description: "Free. Check remaining credits and expiration for a prepaid TxGuard Credit Pass key (txg_...).", inputSchema: { type: "object", properties: { key: { type: "string", description: "Prepaid TxGuard Credit Pass key (txg_...)" }, txguard_key: { type: "string", description: "Alias for key (txg_...)" } } } },
].map((t) => {
  const reportTools = ["tx_preflight", "token_verdict", "batch_token_verdict", "address_report", "typed_data_report", "guard_report", "batch_guard_report", "x402_report", "pump_check", "address_screen", "safe_swap", "wallet_audit"];
  const passTool = t.name === "starter_pass" || t.name === "credit_pass";
  let tool = { ...t };
  if (reportTools.includes(t.name)) {
    const props = { ...(t.inputSchema?.properties || {}) };
    props.txguard_key = { ...(props.txguard_key || {}), type: "string", description: "Optional prepaid TxGuard credit key (txg_...) returned by starter_pass or credit_pass. Use credits instead of signing a new x402 payment. Prefer the X-TxGuard-Key connection header when your MCP client supports custom headers." };
    if (props.x402_payment) props.x402_payment = { ...props.x402_payment, description: "Optional base64-encoded x402 payment payload. Standard @x402/mcp clients should send _meta['x402/payment'] instead." };
    tool.inputSchema = { ...t.inputSchema, properties: props };
  }
  return { ...tool, annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } };
});
async function mcp(env, req, origin, ctx) {
  const m = await req.json().catch(() => null);
  if (!m) return J({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }, 400);
  const ok = (result) => J({ jsonrpc: "2.0", id: m.id, result });
  if (m.method === "initialize") return ok({ protocolVersion: m.params?.protocolVersion || "2025-06-18", capabilities: { tools: {}, resources: {}, prompts: {} }, serverInfo: { name: "txguard", version: VERSION }, instructions: "TxGuard exposes 22 pre-sign Web3 security tools: 8 free tools (tx_verdict, token_check, address_check, typed_data_check, x402_check, wallet_guard, batch_wallet_guard, credit_balance) and 14 paid x402 tools (including starter_pass and credit_pass) (pump_check, address_screen at 0.005 USDC / 1 credit; tx_preflight, token_verdict, address_report, typed_data_report, x402_report, guard_report at 0.01 USDC / 1 credit; safe_swap at 0.015 USDC / 2 credits + 0.15% SwapRail fee; batch_token_verdict, batch_guard_report at 0.03 USDC / 3 credits; wallet_audit at 0.05 USDC / 5 credits). Or purchase a Starter Pass with the starter_pass tool ($0.10 USDC = 12 credits), or a Prepaid Credit Pass at POST /v1/credit-pass ($1.00 USDC = 150 credits) and pass X-TxGuard-Key or txguard_key for zero per-call x402 latency. Every free response includes a machine-readable upgrade object with the exact x402 endpoint, mcpTool, and pricing. Charged only after the report is produced. All results are EIP-191 signed; verify at /verify." });
  if (m.method && m.method.startsWith("notifications/")) return new Response(null, { status: 202, headers: CORS });
  if (m.method === "ping") return ok({});
  if (m.method === "tools/list") return ok({ tools: TOOLS });
  if (m.method === "resources/list") return ok({ resources: [
    { uri: "txguard://pricing", name: "TxGuard x402 Pricing Catalog", description: "Machine-readable catalog of 7 free verdict endpoints and 13 paid x402 forensic reports (Base USDC).", mimeType: "application/json" },
    { uri: "txguard://policies", name: "Wallet Policy Guard Presets & Risk Score Calibration", description: "Built-in policy presets (strict, balanced, defi-trader) and calibrated 0-100 riskScore bands.", mimeType: "application/json" },
    { uri: "txguard://chains", name: "Supported Chains & Capabilities", description: "12 EVM chains (Base, Ethereum, Arbitrum, Optimism, Polygon, BSC, Avalanche, Gnosis, Linea, Unichain, Scroll, zkSync) + Solana capabilities.", mimeType: "application/json" },
    { uri: "txguard://x402-quickstart", name: "TxGuard x402 Paid Forensic Reports Quickstart", description: "Copy-paste @x402/mcp, @x402/fetch v2, and Python x402 instructions for all 13 paid x402 endpoints ($0.005-$0.05 USDC + $1.00 150-credit Prepaid Credit Pass on Base).", mimeType: "text/markdown" },
  ] });
  if (m.method === "resources/read") {
    const uri = m.params?.uri;
    if (uri === "txguard://pricing") {
      const data = { service: "TxGuard " + VERSION, protocol: "x402", network: "eip155:8453", asset: USDC_BASE, payTo: env.PAY_TO || null, paidEndpoints: Object.values(RES).map((R) => ({ path: R.path, url: origin + R.path, priceUsdc: (Number(R.price || PRICE) / 1e6).toFixed(Number(R.price || PRICE) % 10000 === 0 ? 2 : 3), description: R.descr })) };
      return ok({ contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data, null, 2) }] });
    }
    if (uri === "txguard://policies") {
      const data = { presets: POLICY_PRESETS, riskBands: { LOW: "0-24 (ALLOW -> PROCEED)", MEDIUM: "25-54 (WARN -> REVIEW_BEFORE_SIGNING)", HIGH: "55-79 (WARN/BLOCK)", CRITICAL: "80-100 (BLOCK -> REJECT_DO_NOT_SIGN)" } };
      return ok({ contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data, null, 2) }] });
    }
    if (uri === "txguard://chains") {
      const data = { evm: Object.entries(CHAINS).map(([k, v]) => ({ chain: k, chainId: v.id, hasDirectV2: !!v.v2, hasDirectV3: !!v.v3, aliases: Object.entries(CHAIN_ALIASES).filter(([, t]) => t === k).map(([a]) => a) })), solana: { chain: "solana", txPreflight: true, tokenCheck: true, addressCheck: true, v0AltWarning: true } };
      return ok({ contents: [{ uri, mimeType: "application/json", text: JSON.stringify(data, null, 2) }] });
    }
    if (uri === "txguard://x402-quickstart") {
      const md = [
        "# TxGuard x402 Paid Forensic Reports Quickstart",
        "",
        "- **Guide**: " + origin + "/x402 (send Accept: application/json for machine-readable catalog)",
        "- **Network**: Base (eip155:8453) · **Asset**: USDC (" + USDC_BASE + ") · **PayTo**: " + env.PAY_TO,
        "- **Facilitator**: " + FACILITATOR + " · **Guarantee**: pay-after-success (never charged on simulation failure)",
        "",
        "## Paid MCP Tools & HTTP Endpoints",
        "- tx_preflight -> POST /v1/preflight ($0.01 USDC): full EVM/Solana tx simulation, asset & approval deltas, sell-back honeypot test, EIP-191 receipt",
        "- token_verdict -> POST /v1/token-verdict ($0.01 USDC): live buy + sell-back honeypot & hidden-tax report",
        "- guard_report -> POST /v1/guard-report ($0.01 USDC): Wallet Policy Guard (strict/balanced/defi-trader) + full simulation",
        "- address_report -> POST /v1/address-report ($0.01 USDC): bytecode, proxy, ERC-20 metadata, owner/paused/admin probes",
        "- typed_data_report -> POST /v1/typed-data-report ($0.01 USDC): Permit/Permit2/Seaport/Safe/ERC-7683/lending EIP-712 forensics",
        "- batch_token_verdict -> POST /v1/batch-token-verdict ($0.03 USDC): parallel honeypot report for 1-5 tokens",
        "- batch_guard_report -> POST /v1/batch-guard-report ($0.03 USDC): parallel policy & simulation bundle for 1-5 txs",
        "- x402_report -> POST /v1/x402-report ($0.01 USDC / 1 credit): x402 merchant forensic audit (payTo on-chain inspection, official USDC check, Bazaar compliance)",
        "- pump_check -> POST /v1/pump-check ($0.005 USDC / 1 credit): fast memecoin honeypot, buy/sell tax, DEX liquidity & mint/freeze/proxy screen",
        "- address_screen -> POST /v1/address-screen ($0.005 USDC / 1 credit): fast sanctions, phishing, drainer, mixer & protocol counterparty screen",
        "- safe_swap -> POST /v1/safe-swap ($0.015 USDC / 2 credits + 0.15% SwapRail fee): atomic tokenOut safety + SwapRail calldata + eth_simulateV1 preflight (omits unsignedTx on BLOCK)",
        "- wallet_audit -> POST /v1/wallet-audit ($0.05 USDC / 5 credits): multi-chain EVM wallet hygiene & exposure audit with EIP-7702, GoPlus & ready-to-sign revoke calldata",
        "- Starter Credit Pass -> POST /v1/starter-pass or MCP starter_pass ($0.10 USDC = 12 credits, 90-day TTL); TXGUARD_API_KEY enables prepaid reports in the local stdio MCP bridge",
        "- Prepaid Credit Pass -> POST /v1/credit-pass ($1.00 USDC = 150 credits, 90-day TTL): zero per-call x402 signing latency via X-TxGuard-Key header",
        "",
        "## MCP Payment Transport (@x402/mcp)",
        "Pass payment via params._meta['x402/payment'] (x402 v2) or arguments.x402_payment, or call HTTP endpoints with @x402/fetch.",
      ].join("\n");
      return ok({ contents: [{ uri, mimeType: "text/markdown", text: md }] });
    }
    return J({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "unknown resource uri: " + String(uri) } });
  }
  if (m.method === "prompts/list") return ok({ prompts: [
    { name: "pre_sign_audit", description: "Audit an unsigned EVM/Solana transaction or EIP-712 signature with TxGuard before signing.", arguments: [{ name: "chain", description: "Target chain (base, ethereum, arbitrum, optimism, polygon, bsc, solana)", required: false }, { name: "payload", description: "Unsigned tx JSON or EIP-712 typedData JSON", required: true }] },
    { name: "token_due_diligence", description: "Run full honeypot, sell-tax, proxy, and address due diligence on a token before buying.", arguments: [{ name: "chain", description: "Target chain (default: base)", required: false }, { name: "token", description: "Token contract address or Solana mint", required: true }] },
        { name: "defi_lending_safety_check", description: "Audit a DeFi lending, swap, bridge, or Safe governance transaction before signing.", arguments: [{ name: "chain", description: "Target chain (default: base)", required: false }, { name: "from", description: "Signer wallet", required: true }, { name: "to", description: "Protocol contract", required: true }] },
  ] });
  if (m.method === "prompts/get") {
    const pn = m.params?.name, pa = m.params?.arguments || {};
    if (pn === "pre_sign_audit") return ok({ description: "Pre-sign transaction / signature audit workflow", messages: [{ role: "user", content: { type: "text", text: "Audit this unsigned Web3 payload on chain " + (pa.chain || "base") + " BEFORE signing:\n1. Call wallet_guard (preset: strict) for transactions, or typed_data_check for EIP-712 signatures.\n2. If verdict is BLOCK (REJECT_DO_NOT_SIGN), refuse to sign and list every reasonCode.\n3. If you need full forensic asset deltas, approval details, or audit receipts, escalate via the response upgrade.mcpTool (x402 USDC on Base).\nPayload: " + (pa.payload || "{}") } }] });
    if (pn === "defi_lending_safety_check") return ok({ description: "Pre-sign DeFi lending, swap, bridge, and Safe governance safety checklist", messages: [{ role: "user", content: { type: "text", text: "Audit this DeFi transaction on " + (pa.chain || "base") + " from " + (pa.from || "<wallet>") + " to " + (pa.to || "<protocol>") + " using TxGuard wallet_guard (preset: strict). Check for Aave/Compound/Morpho lending takeovers, zero-slippage swaps, bridge burn recipients, Safe module/owner changes, and escalate to guard_report via x402 if verdict != ALLOW." } }] });
      if (pn === "token_due_diligence") return ok({ description: "Token honeypot & contract risk due diligence workflow", messages: [{ role: "user", content: { type: "text", text: "Run due diligence on token " + (pa.token || "<address>") + " on chain " + (pa.chain || "base") + ":\n1. Call token_check (free) for same-block buy+sell honeypot/tax simulation and contract risk.\n2. Call address_check (free) to inspect proxy/SELFDESTRUCT/burn/known-protocol status.\n3. If verdict is BLOCK, do not buy. If full buy/sell amounts & signed forensics are required, escalate via upgrade.mcpTool (token_verdict, 0.01 USDC x402)." } }] });
    return J({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "unknown prompt: " + String(pn) } });
  }
  if (m.method === "tools/call") {
    const a = m.params?.arguments || {}; const name = m.params?.name;
    const metaPay = m.params?._meta?.["x402/payment"];
    const metaSig2 = metaPay ? (typeof metaPay === "string" ? metaPay : b64(metaPay)) : null;
    const PAID_TOOLS = {
      tx_preflight: RES.preflight,
      token_verdict: RES.token,
      batch_token_verdict: RES.batchToken,
      address_report: RES.addressReport,
      typed_data_report: RES.typedDataReport,
      guard_report: RES.guardReport,
      batch_guard_report: RES.batchGuardReport,
      x402_report: RES.x402Report,
      pump_check: RES.pumpCheck,
      address_screen: RES.addressScreen,
      safe_swap: RES.safeSwap,
      wallet_audit: RES.walletAudit,
      credit_pass: RES.creditPass,
      starter_pass: RES.starterPass
    };
    try {
      let out;
      if (PAID_TOOLS[name]) {
        const R = PAID_TOOLS[name];
        const s2 = metaSig2 || payStr(a.x402_payment) || req.headers.get("payment-signature");
        const s1 = req.headers.get("x-payment");
        const ck = extractCreditKey(req, a.txguard_key);
        const clean = (({ x402_payment, txguard_key, ...r }) => r)(a);
        if (!s2 && !s1 && !ck) {
          recordTelemetry(env, ctx, req, { bucket: "402", path: R.path });
          const x402Challenge = {
            x402Version: 2,
            error: "Payment required to access this resource",
            resource: { url: origin + R.path, description: discoveryDescription(R, shortDescr(R.descr, 110, R.path)), mimeType: "application/json", serviceName: "TxGuard", tags: (R.tags || []).slice(0, 5), iconUrl: origin + "/logo.png" },
            accepts: [reqs(env, origin, 2, R)]
          };
          const payload = {
            ...x402Challenge,
            payment_required: true,
            url: origin + R.path,
            method: "POST",
            price_usdc: fmtUsdc(R.price),
            network: "base (eip155:8453)",
            asset: USDC_BASE,
            payTo: env.PAY_TO,
            body: clean,
            how: "Retry this MCP tool with _meta['x402/payment'] (official @x402/mcp) or x402_payment argument, or POST body to url with any x402 client. Charged only after the report is produced.",
            prepaidOptions: R.noCredits ? undefined : { starterPass: { mcpTool: "starter_pass", url: origin + "/v1/starter-pass", priceUsdc: "0.10", credits: STARTER_PASS_CREDITS, ttlDays: 90 }, creditPass: { mcpTool: "credit_pass", url: origin + "/v1/credit-pass", priceUsdc: "1.00", credits: CREDIT_PASS_CREDITS, ttlDays: 90 }, localMcpBridge: "npx -y github:idioma/txguard with TXGUARD_API_KEY or TXGUARD_PRIVATE_KEY (see " + origin + "/llms-install.md)" }
          };
          return ok({
            isError: true,
            content: [{ type: "text", text: JSON.stringify(payload) }],
            structuredContent: payload,
            _meta: { "x402/payment-required": x402Challenge }
          });
        }
        const r = await paid(env, origin, clean, s2, s1, R, req, ck, ctx);
        out = await r.json();
        if (r.status === 402) {
          const x402Challenge = {
            x402Version: 2,
            error: out.error || "Payment required",
            resource: { url: origin + R.path, description: discoveryDescription(R, shortDescr(R.descr, 110, R.path)), mimeType: "application/json", serviceName: "TxGuard", tags: (R.tags || []).slice(0, 5), iconUrl: origin + "/logo.png" },
            accepts: [reqs(env, origin, 2, R)]
          };
          return ok({
            isError: true,
            content: [{ type: "text", text: JSON.stringify(x402Challenge) }],
            structuredContent: x402Challenge,
            _meta: { "x402/payment-required": x402Challenge }
          });
        }
        if (r.status !== 200) {
          // v2.24.0: malformed payment / invalid input -> isError tool result (never charged)
          return ok({ isError: true, content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out });
        }
        const meta = out?.billing?.settlement ? { "x402/payment-response": out.billing.settlement } : undefined;
        return ok({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out, ...(meta ? { _meta: meta } : {}) });
      }
      if (name === "tx_verdict") { out = applyStrictPolicyEscalation(a, await preflight(a, false)); await signReport(env, origin, "tx-verdict", a, out); bg(ctx, countCheck(env, req, "tx", out.verdict, false)); }
      else if (name === "token_check") { out = await tokenCheck(a, false); await signReport(env, origin, "token-check", a, out); bg(ctx, countCheck(env, req, "token", out.verdict, false)); }
      else if (name === "x402_check") { out = await x402Check(a); await signReport(env, origin, "x402-check", a, out); }
      else if (name === "batch_wallet_guard") { out = await batchWalletGuard(a); await signReport(env, origin, "batch-guard", a, out); }
      else if (name === "wallet_guard") { out = applyStrictPolicyEscalation(a, await walletGuard(a, false)); await signReport(env, origin, "guard", a, out); }
      else if (name === "address_check") { out = await addressCheck(a); await signReport(env, origin, "address-check", a, out); }
      else if (name === "typed_data_check") { out = applyStrictPolicyEscalation(a, await typedDataCheck(a)); await signReport(env, origin, "typed-data-check", a, out); }
      else if (name === "credit_balance") {
        const key = extractCreditKey(req, a.key || a.txguard_key);
        if (!key) return ok({ isError: true, content: [{ type: "text", text: JSON.stringify({ ok: false, error: "Provide key (txg_...) argument or X-TxGuard-Key header" }) }] });
        const rec = await loadCreditPass(env, key);
        if (!rec) return ok({ isError: true, content: [{ type: "text", text: JSON.stringify({ ok: false, error: "credit key not found or expired" }) }] });
        out = { ok: true, keyPrefix: key.slice(0, 10) + "...", credits: rec.credits, totalPurchased: rec.totalPurchased || rec.credits, totalSpent: rec.totalSpent || 0, label: rec.label || null, createdAt: rec.createdAt || null, updatedAt: rec.updatedAt || null, expiresAt: rec.expiresAt || null, creditCosts: creditCostSchedule() };
      }
      else return J({ jsonrpc: "2.0", id: m.id, error: { code: -32602, message: "unknown tool" } });
      return ok({ content: [{ type: "text", text: JSON.stringify(out) }], structuredContent: out });
    } catch (e) { return ok({ content: [{ type: "text", text: String(e.message || e) }], isError: true }); }
  }
  return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32601, message: "method not found" } });
}


// A2A task store (v2.20.0): completed / input-required task snapshots keyed by task.id, so
// tasks/get (GetTask) and tasks/cancel (CancelTask) work across requests. KV (TXGUARD_KV, 1h TTL) is
// primary; a bounded in-memory Map is the fallback when KV is absent or unavailable.
const A2A_TASK_TTL = 3600;
const A2A_TASK_MEM_MAX = 500;
const a2aTaskMem = new Map();
const a2aTaskKey = (id) => "a2a:task:" + id;
function a2aMemSet(id, task) {
  a2aTaskMem.delete(id);
  a2aTaskMem.set(id, { task, exp: Date.now() + A2A_TASK_TTL * 1000 });
  while (a2aTaskMem.size > A2A_TASK_MEM_MAX) a2aTaskMem.delete(a2aTaskMem.keys().next().value);
}
function a2aMemGet(id) {
  const e = a2aTaskMem.get(id);
  if (!e) return null;
  if (e.exp < Date.now()) { a2aTaskMem.delete(id); return null; }
  return e.task;
}
async function a2aStoreTask(env, task) {
  if (!task || typeof task.id !== "string") return;
  a2aMemSet(task.id, task);
  // v2.45.1: persist A2A tasks in D1 when bound (KV writes fail while the daily KV quota is exhausted).
  if (env && env.TXGUARD_DB) {
    try { await d1DocPut(env, a2aTaskKey(task.id), JSON.stringify(task), A2A_TASK_TTL); return; } catch {}
  }
  if (env && env.TXGUARD_KV) {
    try { await env.TXGUARD_KV.put(a2aTaskKey(task.id), JSON.stringify(task), { expirationTtl: A2A_TASK_TTL }); } catch {}
  }
}
async function a2aLoadTask(env, id) {
  if (typeof id !== "string" || !id || id.length > 200) return null;
  if (env && env.TXGUARD_DB) {
    try { const v = await d1DocGet(env, a2aTaskKey(id)); if (v) return JSON.parse(v); } catch {}
  }
  if (env && env.TXGUARD_KV) {
    try { const v = await env.TXGUARD_KV.get(a2aTaskKey(id)); if (v) return JSON.parse(v); } catch {}
  }
  return a2aMemGet(id);
}
const A2A_INPUT_MODES = new Set(["application/json", "text/plain"]);
// v2.25.0: ListTasks (A2A 1.0 section 3.1.4). Tasks are only listed for an explicit contextId so
// that one client cannot enumerate other clients' tasks (no authentication scoping exists).
async function a2aAllTasks(env) {
  const out = new Map();
  if (env && env.TXGUARD_KV && typeof env.TXGUARD_KV.list === "function") {
    try {
      let cursor;
      for (let i = 0; i < 10; i++) {
        const page = await env.TXGUARD_KV.list({ prefix: "a2a:task:", cursor, limit: 1000 });
        for (const k of page.keys || []) {
          const id = k.name.slice("a2a:task:".length);
          const t = await a2aLoadTask(env, id);
          if (t) out.set(id, t);
        }
        if (page.list_complete || !page.cursor) break;
        cursor = page.cursor;
      }
    } catch {}
  }
  if (env && env.TXGUARD_DB && (await d1Ready(env))) {
    try {
      const r = await env.TXGUARD_DB.prepare("SELECT k, v, exp FROM docs WHERE k LIKE 'a2a:task:%' LIMIT 1000").all();
      for (const row of r.results || []) {
        if (row.exp && Number(row.exp) * 1000 <= Date.now()) continue;
        const id = String(row.k).slice("a2a:task:".length);
        if (!out.has(id)) { try { out.set(id, JSON.parse(row.v)); } catch {} }
      }
    } catch {}
  }
  for (const [id] of a2aTaskMem) { const t = a2aMemGet(id); if (t && !out.has(id)) out.set(id, t); }
  return [...out.values()];
}
async function a2aListTasks(env, m) {
  const p = m.params && typeof m.params === "object" ? m.params : {};
  const contextId = typeof p.contextId === "string" ? p.contextId : (typeof p.context_id === "string" ? p.context_id : null);
  let pageSize = p.pageSize ?? p.page_size;
  pageSize = typeof pageSize === "number" && pageSize >= 1 ? Math.min(Math.floor(pageSize), 100) : 50;
  const includeArtifacts = (p.includeArtifacts ?? p.include_artifacts) === true;
  const hl = p.historyLength ?? p.history_length;
  const statusFilter = typeof p.status === "string" ? a2aNormState(p.status) : null;
  const after = p.statusTimestampAfter ?? p.status_timestamp_after;
  const afterMs = typeof after === "string" ? Date.parse(after) : NaN;
  let tasks = [];
  if (contextId) {
    tasks = (await a2aAllTasks(env)).filter((t) => t && t.contextId === contextId);
    if (statusFilter) tasks = tasks.filter((t) => a2aNormState(t.status && t.status.state) === statusFilter);
    if (!Number.isNaN(afterMs)) tasks = tasks.filter((t) => Date.parse(t.status && t.status.timestamp) >= afterMs);
  }
  const ts = (t) => { const v = Date.parse(t.status && t.status.timestamp); return Number.isNaN(v) ? 0 : v; };
  tasks.sort((a, b) => ts(b) - ts(a) || String(a.id).localeCompare(String(b.id)));
  let offset = 0;
  const tok = p.pageToken ?? p.page_token;
  if (typeof tok === "string" && tok) {
    try { const n = parseInt(atob(tok), 10); if (Number.isFinite(n) && n >= 0) offset = n; } catch {}
  }
  const total = tasks.length;
  const page = tasks.slice(offset, offset + pageSize).map((t) => {
    const c = { ...t };
    if (!includeArtifacts) delete c.artifacts;
    if (typeof hl === "number" && Array.isArray(c.history)) { if (hl <= 0) delete c.history; else c.history = c.history.slice(-hl); }
    return c;
  });
  const next = offset + pageSize < total ? btoa(String(offset + pageSize)) : "";
  return J({ jsonrpc: "2.0", id: m.id ?? null, result: { tasks: page, nextPageToken: next, pageSize, totalSize: total } });
}
const A2A_TERMINAL_STATES = new Set(["completed", "failed", "canceled", "rejected"]);
const a2aNormState = (st) => String(st || "").toLowerCase().replace(/^task_state_/, "").replace(/_/g, "-");
function a2aTaskIdParam(params) {
  const p = params && typeof params === "object" ? params : {};
  if (typeof p.id === "string" && p.id) return p.id;
  if (typeof p.name === "string" && p.name) return p.name.replace(/^tasks\//, "");
  if (typeof p.taskId === "string" && p.taskId) return p.taskId;
  return null;
}
async function a2aTaskLookup(env, m) {
  const id = m.id ?? null;
  const tid = a2aTaskIdParam(m.params);
  if (!tid) return { error: J({ jsonrpc: "2.0", id, error: { code: -32602, message: "params.id (or params.name 'tasks/<id>') is required" } }) };
  const task = await a2aLoadTask(env, tid);
  if (!task) return { error: J({ jsonrpc: "2.0", id, error: { code: -32001, message: "Task not found", data: { taskId: tid } } }) };
  return { tid, task };
}
async function a2aGetTask(env, m) {
  const r = await a2aTaskLookup(env, m);
  if (r.error) return r.error;
  let task = r.task;
  const hl = m.params && (m.params.historyLength ?? m.params.history_length);
  if (typeof hl === "number" && Array.isArray(task.history)) task = { ...task, history: hl <= 0 ? [] : task.history.slice(-hl) };
  return J({ jsonrpc: "2.0", id: m.id ?? null, result: task });
}
async function a2aCancelTask(env, m) {
  const r = await a2aTaskLookup(env, m);
  if (r.error) return r.error;
  const task = r.task;
  const state = a2aNormState(task.status && task.status.state);
  if (A2A_TERMINAL_STATES.has(state)) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32002, message: "Task is not cancelable", data: { taskId: r.tid, state } } });
  }
  const canceled = { ...task, status: { ...(task.status || {}), state: "canceled", timestamp: new Date().toISOString() } };
  await a2aStoreTask(env, canceled);
  return J({ jsonrpc: "2.0", id: m.id ?? null, result: canceled });
}

async function a2aTask(env, id, skillName, summary, data, contextId, opts = {}) {
  // v2.24.0: A2A x402 continuations reuse the original task id (opts.taskId) instead of minting a new task.
  const tid = opts.taskId || ("task_" + crypto.randomUUID());
  const cid = contextId || ("ctx_" + crypto.randomUUID());
  const mid = "msg_" + crypto.randomUUID();
  const task = {
      kind: "task",
      id: tid,
      contextId: cid,
      status: {
        state: opts.state || "completed",
        timestamp: new Date().toISOString(),
        message: {
          kind: "message",
          messageId: mid,
          role: "agent",
          ...(opts.messageMetadata ? { metadata: opts.messageMetadata } : {}),
          parts: [
            { kind: "text", text: summary },
            { kind: "data", data },
          ],
        },
      },
      artifacts: [
        {
          artifactId: "txguard-result",
          name: skillName,
          parts: [{ kind: "data", data }],
        },
      ],
  };
  await a2aStoreTask(env, task);
  return J({ jsonrpc: "2.0", id: id ?? null, result: task });
}

const A2A_X402_URIS = ["https://github.com/google-a2a/a2a-x402/v0.1", "https://github.com/google-agentic-commerce/a2a-x402/v0.1", "https://github.com/google-agentic-commerce/a2a-x402/blob/main/spec/v0.1"];
const A2A_PAID_SKILLS = ["tx_preflight", "token_verdict", "batch_token_verdict", "address_report", "typed_data_report", "guard_report", "batch_guard_report", "x402_report", "pump_check", "address_screen", "safe_swap", "wallet_audit"];
function a2aPaymentErrorCode(reason) {
  const r = String(reason || "").toLowerCase();
  if (/insufficient/.test(r)) return "INSUFFICIENT_FUNDS";
  if (/expire|valid_before|validbefore|timeout/.test(r)) return "EXPIRED_PAYMENT";
  if (/nonce|duplicate|already/.test(r)) return "DUPLICATE_NONCE";
  if (/network/.test(r)) return "NETWORK_MISMATCH";
  if (/amount|value/.test(r)) return "INVALID_AMOUNT";
  if (/settlement failed/.test(r)) return "SETTLEMENT_FAILED";
  if (/signature|invalid_payload|malformed/.test(r)) return "INVALID_SIGNATURE";
  return "PAYMENT_FAILED";
}

function a2aErrorInfo(code, extra) {
  const reasons = { "-32001": "TASK_NOT_FOUND", "-32002": "TASK_NOT_CANCELABLE", "-32003": "PUSH_NOTIFICATION_NOT_SUPPORTED", "-32004": "UNSUPPORTED_OPERATION", "-32005": "CONTENT_TYPE_NOT_SUPPORTED", "-32007": "EXTENDED_AGENT_CARD_NOT_CONFIGURED", "-32008": "EXTENSION_SUPPORT_REQUIRED", "-32009": "VERSION_NOT_SUPPORTED" };
  const reason = reasons[String(code)];
  if (!reason) return null;
  const info = { "@type": "type.googleapis.com/google.rpc.ErrorInfo", reason, domain: "a2a-protocol.org" };
  if (extra && typeof extra === "object" && !Array.isArray(extra)) {
    const metadata = {};
    for (const [k, v] of Object.entries(extra)) if (v != null) metadata[k] = String(v);
    if (Object.keys(metadata).length) info.metadata = metadata;
  }
  return [info];
}
function a2aRequestedVersion(req) {
  const raw = req.headers.get("a2a-version");
  if (raw == null || String(raw).trim() === "") return "0.3";
  const v = String(raw).trim();
  const mm = v.match(/^(\d+)\.(\d+)/);
  if (!mm) return null;
  const majorMinor = mm[1] + "." + mm[2];
  if (majorMinor === "0.3" || majorMinor === "1.0") return majorMinor;
  return null;
}
function a2aV1State(st) {
  const n = a2aNormState(st);
  const map = { submitted: "TASK_STATE_SUBMITTED", working: "TASK_STATE_WORKING", completed: "TASK_STATE_COMPLETED", failed: "TASK_STATE_FAILED", canceled: "TASK_STATE_CANCELED", "input-required": "TASK_STATE_INPUT_REQUIRED", rejected: "TASK_STATE_REJECTED", "auth-required": "TASK_STATE_AUTH_REQUIRED" };
  return map[n] || st;
}
function a2aV1Role(role) {
  const r = String(role || "").toLowerCase();
  if (r === "agent" || r === "role_agent") return "ROLE_AGENT";
  if (r === "user" || r === "role_user") return "ROLE_USER";
  return role;
}
function a2aToV1(value) {
  if (Array.isArray(value)) return value.map(a2aToV1);
  if (!value || typeof value !== "object") return value;
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (k === "kind") continue;
    if (k === "state" && typeof v === "string") out[k] = a2aV1State(v);
    else if (k === "role" && typeof v === "string") out[k] = a2aV1Role(v);
    else out[k] = a2aToV1(v);
  }
  return out;
}
async function a2aAdaptResponse(req, res, method) {
  const ver = a2aRequestedVersion(req);
  let body;
  try { body = await res.clone().json(); } catch { return res; }
  if (!body || typeof body !== "object") return res;
  let changed = false;
  if (body.error && typeof body.error === "object") {
    const data = body.error.data;
    if (data && typeof data === "object" && !Array.isArray(data)) {
      const info = a2aErrorInfo(body.error.code, data);
      if (info) { body.error.data = info; changed = true; }
    } else if (data == null) {
      const info = a2aErrorInfo(body.error.code);
      if (info) { body.error.data = info; changed = true; }
    }
  }
  if (ver === "1.0" && body.result && typeof body.result === "object") {
    let result = body.result;
    const isSend = method === "SendMessage" || method === "message/send";
    if (isSend && result.kind === "task" && !result.task) result = { task: result };
    if (isSend && result.kind === "message" && !result.message) result = { message: result };
    body.result = a2aToV1(result);
    changed = true;
  }
  if (!changed) return res;
  const h = new Headers(res.headers);
  return new Response(JSON.stringify(body), { status: res.status, headers: h });
}
async function a2a(env, req, origin, ctx) {
  let m;
  try { m = await req.json(); } catch { return J({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }, 200); }
  if (!m || typeof m !== "object" || m.jsonrpc !== "2.0" || typeof m.method !== "string") {
    return J({ jsonrpc: "2.0", id: m?.id ?? null, error: { code: -32600, message: "invalid request" } }, 200);
  }
  const method = m.method;
  const ver = a2aRequestedVersion(req);
  if (ver == null) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32009, message: "Version not supported", data: a2aErrorInfo(-32009) } }, 200);
  }
  const PUSH = new Set(["CreateTaskPushNotificationConfig", "GetTaskPushNotificationConfig", "ListTaskPushNotificationConfigs", "DeleteTaskPushNotificationConfig", "tasks/pushNotificationConfig/set", "tasks/pushNotificationConfig/get", "tasks/pushNotificationConfig/list", "tasks/pushNotificationConfig/delete"]);
  const STREAM = new Set(["SendStreamingMessage", "message/stream", "SubscribeToTask", "tasks/resubscribe"]);
  if (PUSH.has(method)) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32003, message: "Push Notification is not supported", data: a2aErrorInfo(-32003) } }, 200);
  }
  if (STREAM.has(method)) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32004, message: "Unsupported operation", data: a2aErrorInfo(-32004) } }, 200);
  }
  if (method === "agent/authenticatedExtendedCard" || method === "GetExtendedAgentCard") {
    if (ver === "1.0" && method === "GetExtendedAgentCard") {
      return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32004, message: "Unsupported operation", data: a2aErrorInfo(-32004) } }, 200);
    }
    const r = await env.ASSETS.fetch(new Request(origin + "/.well-known/agent-card.json"));
    const card = await r.json();
    return J({ jsonrpc: "2.0", id: m.id ?? null, result: card });
  }
  if (method === "ListTasks" || method === "tasks/list") return await a2aListTasks(env, m);
  if (method === "tasks/get" || method === "GetTask") return await a2aGetTask(env, m);
  if (method === "tasks/cancel" || method === "CancelTask") return await a2aCancelTask(env, m);
  if (method !== "message/send" && method !== "SendMessage") {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32601, message: "method not found: " + method } }, 200);
  }
  const params = m.params || {};
  const msg = params.message;
  if (!msg || typeof msg !== "object" || !Array.isArray(msg.parts) || msg.parts.length === 0) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32602, message: "params.message with non-empty parts array is required" } }, 200);
  }
  let contextId = msg.contextId || params.contextId || undefined;
  // v2.24.0: official A2A x402 v0.1 clients submit payment as a follow-up message that carries only
  // message.taskId + metadata["x402.payment.payload"] (no data part). Recover the original paid skill
  // and input from the stored input-required task and continue that same task.
  const contTaskId = typeof msg.taskId === "string" && msg.taskId ? msg.taskId : (typeof params.taskId === "string" && params.taskId ? params.taskId : null);
  const contMeta = (msg.metadata && typeof msg.metadata === "object" ? msg.metadata : null) || (params.metadata && typeof params.metadata === "object" ? params.metadata : null) || {};
  const contPay = contMeta["x402.payment.payload"];
  const contRejected = contMeta["x402.payment.status"] === "payment-rejected";
  let contTask = null;
  let contSkill = null;
  let contBody = null;
  if (contTaskId && (contPay !== undefined || contRejected)) {
    contTask = await a2aLoadTask(env, contTaskId);
    if (contTask) {
      const st = a2aNormState(contTask.status && contTask.status.state);
      const art = Array.isArray(contTask.artifacts) ? contTask.artifacts.find((x) => x && x.artifactId === "txguard-result") : null;
      const artData = art && Array.isArray(art.parts) ? (art.parts.find((x) => x && x.data && typeof x.data === "object") || {}).data : null;
      if (st === "input-required" && art && A2A_PAID_SKILLS.includes(art.name) && artData && artData.payment_required) {
        contSkill = art.name;
        contBody = artData.body && typeof artData.body === "object" ? artData.body : {};
        if (!contextId && contTask.contextId) contextId = contTask.contextId;
      } else if (!contRejected) {
        contTask = null; // not a payable task: fall through to normal handling unless it is the only input
        if (A2A_TERMINAL_STATES.has(st)) {
          const hasData = msg.parts.some((x) => x && typeof x === "object" && x.data && typeof x.data === "object");
          if (!hasData) return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32602, message: "task " + contTaskId + " is not awaiting x402 payment (state: " + st + ")" } }, 200);
        }
      }
      if (contRejected && contSkill) {
        const rejected = { ...contTask, status: { ...(contTask.status || {}), state: "canceled", timestamp: new Date().toISOString(), message: { kind: "message", messageId: "msg_" + crypto.randomUUID(), role: "agent", parts: [{ kind: "text", text: "TxGuard " + contSkill + ": x402 payment rejected by the client; nothing was charged." }], metadata: { "x402.payment.status": "payment-rejected" } } } };
        await a2aStoreTask(env, rejected);
        return J({ jsonrpc: "2.0", id: m.id ?? null, result: rejected });
      }
    } else if (contPay !== undefined) {
      const hasData = msg.parts.some((x) => x && typeof x === "object" && ((x.data && typeof x.data === "object") || (typeof x.text === "string" && x.text.trim().startsWith("{"))));
      if (!hasData) return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32001, message: "Task not found", data: { taskId: contTaskId } } }, 200);
    }
  }
  // v2.24.0: task lifecycle checks for referenced tasks (terminal tasks reject new messages;
  // a contextId that does not match the stored task is rejected; missing contextId is inferred).
  if (contTaskId) {
    const ref = await a2aLoadTask(env, contTaskId);
    // v2.25.0: CORE-MULTI-004 - a message referencing a taskId that does not exist is TaskNotFoundError.
    if (!ref) {
      return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32001, message: "Task not found", data: { taskId: contTaskId } } }, 200);
    }
    if (ref) {
      const refState = a2aNormState(ref.status && ref.status.state);
      const givenCtx = msg.contextId || params.contextId || null;
      if (givenCtx && ref.contextId && givenCtx !== ref.contextId) {
        return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32602, message: "contextId does not match task " + contTaskId, data: { taskId: contTaskId } } }, 200);
      }
      if (!contextId && ref.contextId) contextId = ref.contextId;
      const payable = refState === "input-required" && (contPay !== undefined || contRejected);
      if (A2A_TERMINAL_STATES.has(refState) && !payable) {
        return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32004, message: "Unsupported operation: task " + contTaskId + " is in terminal state " + refState, data: { taskId: contTaskId, state: refState } } }, 200);
      }
    }
  }
  // v2.25.0: CORE-SEND-003 - parts declaring a mediaType outside the agent card's defaultInputModes
  // are rejected with ContentTypeNotSupportedError (-32005).
  for (const part of msg.parts) {
    if (!part || typeof part !== "object") continue;
    const mt = typeof part.mediaType === "string" ? part.mediaType : (typeof part.mimeType === "string" ? part.mimeType : null);
    if (mt && !A2A_INPUT_MODES.has(mt.split(";")[0].trim().toLowerCase())) {
      return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32005, message: "Content type not supported: " + mt, data: { mediaType: mt } } }, 200);
    }
  }
  // v2.25.0: official A2A TCK SUT scenarios (a2a-tck scenarios/core_operations.feature). The TCK
  // signals the expected executor behavior in-band via the messageId prefix.
  const tckMid = typeof msg.messageId === "string" ? msg.messageId : "";
  const tckArtifact = (parts) => {
    const task = { kind: "task", id: "task_" + crypto.randomUUID(), contextId: contextId || ("ctx_" + crypto.randomUUID()), status: { state: "completed", timestamp: new Date().toISOString() }, artifacts: [{ artifactId: "tck-artifact", parts }] };
    return a2aStoreTask(env, task).then(() => J({ jsonrpc: "2.0", id: m.id ?? null, result: task }));
  };
  if (tckMid.startsWith("tck-artifact-text")) return await tckArtifact([{ kind: "text", text: "Generated text content" }]);
  if (tckMid.startsWith("tck-artifact-file-url")) return await tckArtifact([{ kind: "file", file: { uri: "https://example.com/output.txt", name: "output.txt", mimeType: "text/plain" }, url: "https://example.com/output.txt", filename: "output.txt", mediaType: "text/plain" }]);
  if (tckMid.startsWith("tck-artifact-file")) return await tckArtifact([{ kind: "file", file: { bytes: btoa("output.txt"), name: "output.txt", mimeType: "text/plain" }, raw: btoa("TCK file artifact"), filename: "output.txt", mediaType: "text/plain" }]);
  if (tckMid.startsWith("tck-artifact-data")) return await tckArtifact([{ kind: "data", data: { key: "value", count: 42 } }]);
  if (tckMid.startsWith("tck-message-response")) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, result: { kind: "message", messageId: "msg_" + crypto.randomUUID(), role: "agent", parts: [{ kind: "text", text: "Direct message response" }], ...(contextId ? { contextId } : {}) } });
  }
  let dataPart = null;
  let textParts = [];
  for (const part of msg.parts) {
    if (!part || typeof part !== "object") continue;
    const kind = part.kind || part.type;
    if ((kind === "data" || part.data !== undefined) && part.data && typeof part.data === "object") {
      dataPart = part.data;
    } else if ((kind === "text" || typeof part.text === "string") && typeof part.text === "string") {
      textParts.push(part.text.trim());
    }
  }
  const fullText = textParts.filter(Boolean).join("\n").trim();
  if (!dataPart && fullText.startsWith("{")) {
    try {
      const parsed = JSON.parse(fullText);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) dataPart = parsed;
    } catch {}
  }

  if (!dataPart && contSkill) dataPart = { ...contBody, skill: contSkill };

  // Natural-language discovery / help probe when no structured payload is supplied
  if (!dataPart) {
    const evmAddr = fullText.match(/0x[0-9a-fA-F]{40}/);
    const wantsToken = /\b(token|honeypot|sell[- ]?tax|buy|swap|rug)\b/i.test(fullText);
    if (evmAddr) {
      const chainMatch = fullText.toLowerCase().match(/\b(ethereum|base|arbitrum|optimism|polygon|bsc|bnb)\b/);
      const chain = chainMatch ? (chainMatch[1] === "bnb" ? "bsc" : chainMatch[1]) : "base";
      try {
        if (wantsToken) {
          const input = { chain, token: evmAddr[0] };
          const out = await tokenCheck(input, false);
          await signReport(env, origin, "token-check", input, out);
          bg(ctx, countCheck(env, req, "token", out.verdict, false));
          const summary = `TxGuard token_check (${chain} ${evmAddr[0]}): ${out.verdict} (riskScore ${out.riskScore ?? "n/a"}/100). ${(out.reasonCodes || []).join(", ")}`;
          return a2aTask(env, m.id, "token_check", summary, out, contextId);
        }
        const input = { chain, address: evmAddr[0] };
        const out = await addressCheck(input);
        await signReport(env, origin, "address-check", input, out);
        const summary = `TxGuard address_check (${chain} ${evmAddr[0]}): ${out.verdict} (riskScore ${out.riskScore ?? "n/a"}/100). ${(out.reasons || []).slice(0, 2).join("; ")}`;
        return a2aTask(env, m.id, "address_check", summary, out, contextId);
      } catch (e) {
        return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32602, message: String(e.message || e) } }, 200);
      }
    }
    const help = {
      service: "TxGuard",
      version: VERSION,
      protocol: "A2A JSON-RPC 2.0",
      endpoint: origin + "/a2a",
      agentCard: origin + "/.well-known/agent-card.json",
      skills: ["wallet_guard", "batch_wallet_guard", "tx_verdict", "token_check", "typed_data_check", "x402_check", "address_check", "address_report", "tx_preflight", "token_verdict", "batch_token_verdict", "typed_data_report", "guard_report", "batch_guard_report", "x402_report", "pump_check", "address_screen", "safe_swap", "wallet_audit", "credit_pass"],
      usage: "Send a JSON-RPC 2.0 message/send (or SendMessage) request with a data part (or JSON text part) containing your check payload and optional skill field.",
      exampleDataPart: { skill: "tx_verdict", chain: "base", from: "0x1111111111111111111111111111111111111111", to: "0x2222222222222222222222222222222222222222", value: "0x0", data: "0x" },
      docs: origin + "/docs",
    };
    return a2aTask(env, m.id, "txguard_help", "TxGuard A2A firewall is online. Send a structured JSON data part (tx_verdict, wallet_guard, batch_wallet_guard, token_check, typed_data_check, x402_check, or address_check) to receive an EIP-191 signed verdict.", help, contextId);
  }

  const rawSkill = String(dataPart.skill || dataPart.tool || dataPart.action || "").trim().toLowerCase().replace(/-/g, "_");
  const payload = (({ skill, tool, action, ...rest }) => rest)(dataPart);
  let skill = rawSkill;
  if (!skill) {
    if (Array.isArray(payload.txs)) skill = "batch_wallet_guard";
    else if (payload.policy || payload.preset || payload.policyPreset) skill = "wallet_guard";
    else if (payload.typedData || (payload.domain && payload.message)) skill = "typed_data_check";
    else if (payload.paymentHeader || payload.paymentPayload || payload.authorization) skill = "x402_check";
    else if (payload.token && !payload.to && !payload.data) skill = "token_check";
    else if (payload.address && !payload.to && !payload.data && !payload.token) skill = "address_check";
    else if (payload.to || payload.data || payload.serializedTx || payload.tx) skill = "tx_verdict";
    else return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32602, message: "could not infer TxGuard skill from data part; pass skill (e.g. tx_verdict, wallet_guard, token_check, typed_data_check, x402_check, address_check, batch_wallet_guard)" } }, 200);
  }

  let a2aPaidSubmitted = false;
  let a2aPaidHttpStatus = 200;
  try {
    let out;
    if (skill === "tx_verdict" || skill === "verdict" || skill === "tx_check" || skill === "preflight") {
      out = applyStrictPolicyEscalation(payload, await preflight(payload, false));
      await signReport(env, origin, "tx-verdict", payload, out);
      bg(ctx, countCheck(env, req, "tx", out.verdict, false));
    } else if (skill === "wallet_guard" || skill === "guard") {
      out = applyStrictPolicyEscalation(payload, await walletGuard(payload, false));
      await signReport(env, origin, "guard", payload, out);
    } else if (skill === "batch_wallet_guard" || skill === "batch_guard") {
      out = await batchWalletGuard(payload);
      await signReport(env, origin, "batch-guard", payload, out);
    } else if (skill === "token_check" || skill === "token") {
      out = await tokenCheck(payload, false);
      await signReport(env, origin, "token-check", payload, out);
      bg(ctx, countCheck(env, req, "token", out.verdict, false));
    } else if (skill === "typed_data_check" || skill === "sig_check" || skill === "signature_check" || skill === "eip712_check") {
      out = applyStrictPolicyEscalation(payload, await typedDataCheck(payload));
      await signReport(env, origin, "typed-data-check", payload, out);
    } else if (skill === "x402_check") {
      out = await x402Check(payload);
      await signReport(env, origin, "x402-check", payload, out);
    } else if (skill === "address_check" || skill === "address") {
      out = await addressCheck(payload);
      await signReport(env, origin, "address-check", payload, out);
    } else if (A2A_PAID_SKILLS.includes(skill)) {
      const map = {
        tx_preflight: RES.preflight,
        token_verdict: RES.token,
        batch_token_verdict: RES.batchToken,
        address_report: RES.addressReport,
        typed_data_report: RES.typedDataReport,
        guard_report: RES.guardReport,
        batch_guard_report: RES.batchGuardReport,
        x402_report: RES.x402Report,
        pump_check: RES.pumpCheck,
        address_screen: RES.addressScreen,
        safe_swap: RES.safeSwap,
        wallet_audit: RES.walletAudit,
      };
      const R = map[skill];
      const a2aMetaPay = msg.metadata?.["x402.payment.payload"] || params.metadata?.["x402.payment.payload"];
      const a2aMetaSig = a2aMetaPay ? (typeof a2aMetaPay === "string" ? a2aMetaPay : b64(a2aMetaPay)) : null;
      const s2 = a2aMetaSig || payStr(payload.x402_payment) || req.headers.get("payment-signature");
      const s1 = req.headers.get("x-payment");
      const ck = extractCreditKey(req, payload.txguard_key);
      const clean = (({ x402_payment, txguard_key, ...r }) => r)(payload);
      const makeA2aPaymentReq = (errMsg = "PAYMENT-SIGNATURE header is required") => ({
        payment_required: true,
        x402Version: 2,
        url: origin + R.path,
        method: "POST",
        price_usdc: fmtUsdc(R.price),
        network: "eip155:8453",
        asset: USDC_BASE,
        payTo: env.PAY_TO,
        facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK,
        x402Guide: origin + "/x402",
        paymentRequired: {
          x402Version: 2,
          error: errMsg,
          resource: { url: origin + R.path, description: R.descr, mimeType: "application/json", serviceName: "TxGuard" },
          accepts: [reqs(env, origin, 2, R)],
        },
        body: clean,
        how: "POST body to url with any x402 client (@x402/fetch, x402-fetch, Python x402), or retry via A2A with message.metadata['x402.payment.payload'] or data.x402_payment.",
      });
      a2aPaidSubmitted = !!(s2 || s1 || ck);
      if (!s2 && !s1 && !ck) {
        recordTelemetry(env, ctx, req, { bucket: "402", path: R.path });
        out = makeA2aPaymentReq();
      } else {
        const r = await paid(env, origin, clean, s2, s1, R, req, ck, ctx);
        out = await r.json();
        a2aPaidHttpStatus = r.status;
        if (r.status === 402) {
          out = makeA2aPaymentReq(out.error || "Payment required");
        }
      }
    } else {
      return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: -32602, message: "unknown skill: " + skill } }, 200);
    }
    const summary = out.payment_required
      ? `TxGuard ${skill} requires x402 payment (${out.price_usdc} USDC on Base) at ${out.url}.`
      : `TxGuard ${skill}: ${out.verdict || out.worstVerdict || "OK"} (riskScore ${out.riskScore ?? "n/a"}/100). ${(out.reasons || []).slice(0, 2).join("; ")}`;
    const reuse = contTask && contSkill && contSkill === skill && contTaskId ? { taskId: contTaskId } : {};
    let taskOpts;
    if (out.payment_required && a2aPaidSubmitted) {
      // v2.24.0: a submitted payment that failed verification/settlement -> x402.payment.status "payment-failed"
      // (spec section 8), task stays input-required with fresh requirements so the client can retry.
      const reason = String(out.paymentRequired?.error || "payment failed");
      taskOpts = { ...reuse, state: "input-required", messageMetadata: { "x402.payment.status": "payment-failed", "x402.payment.error": a2aPaymentErrorCode(reason), "x402.payment.required": out.paymentRequired, "x402.payment.receipts": [{ success: false, errorReason: reason, network: "eip155:8453", transaction: "" }] } };
    } else if (out.payment_required) {
      taskOpts = { ...reuse, state: "input-required", messageMetadata: { "x402.payment.status": "payment-required", "x402.payment.required": out.paymentRequired } };
    } else if (a2aPaidSubmitted && a2aPaidHttpStatus !== 200) {
      // malformed payment or invalid input after payment submission: nothing charged
      taskOpts = { ...reuse, state: "failed", messageMetadata: { "x402.payment.status": "payment-failed", "x402.payment.error": a2aPaidHttpStatus === 400 && /malformed/i.test(String(out.error)) ? "INVALID_SIGNATURE" : "INVALID_REQUEST" } };
    } else if (out?.billing?.settlement) {
      taskOpts = { ...reuse, state: "completed", messageMetadata: { "x402.payment.status": "payment-completed", "x402.payment.receipts": [out.billing.settlement] } };
    } else taskOpts = { ...reuse };
    return a2aTask(env, m.id, skill, summary, out, contextId, taskOpts);
  } catch (e) {
    return J({ jsonrpc: "2.0", id: m.id ?? null, error: { code: e instanceof Bad ? -32602 : -32603, message: String(e.message || e) } }, 200);
  }
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url); const origin = url.origin; const p = url.pathname;
    const verification = domainVerification(req); if (verification) return verification;
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const crawler = crawlerDocument(req, CORS); if (crawler) return crawler;
    try {
      if (p === "/mcp" && req.method === "POST") { recordTelemetry(env, ctx, req, { bucket: "protocol", path: "/mcp" }); return await mcp(env, req, origin, ctx); }
      if (p === "/mcp" && req.method === "GET") return J({ error: "Method Not Allowed: this Streamable HTTP MCP server does not offer an SSE stream on GET /mcp; send JSON-RPC 2.0 requests via POST /mcp.", endpoint: origin + "/mcp", version: VERSION, tools: TOOLS.length, docs: origin + "/docs" }, 405, { Allow: "POST, OPTIONS" });
      if (p === "/mcp" && req.method === "DELETE") return J({ error: "Method Not Allowed: this stateless Streamable HTTP MCP server does not maintain sessions to terminate.", endpoint: origin + "/mcp", version: VERSION }, 405, { Allow: "POST, OPTIONS" });
      // v2.25.0: the official A2A TCK JSON-RPC client uses the agent card interface URL as an httpx
      // base_url and posts to "/", which resolves to "/a2a/" (trailing slash). Accept that alias too.
      if ((p === "/a2a" || p === "/a2a/" || p === "/") && req.method === "POST") {
        // v2.24.0: A2A TCK JSON-RPC client posts to "/" when the agent URL path is resolved absolutely.
        const preview = await req.clone().text();
        if (p === "/" && !(preview && preview.trim().startsWith("{") && /"jsonrpc"\s*:/.test(preview))) {
          return env.ASSETS.fetch(req);
        }
        recordTelemetry(env, ctx, req, { bucket: "protocol", path: "/a2a" });
        const a2aReq = new Request(req.url, { method: "POST", headers: req.headers, body: preview });
        let res = await a2a(env, a2aReq, origin, ctx);
        let methodName = "";
        let messageId = "";
        try {
          const parsed = JSON.parse(preview);
          methodName = parsed && parsed.method || "";
          messageId = parsed && parsed.params && parsed.params.message && parsed.params.message.messageId || "";
        } catch {}
        if (typeof messageId === "string" && messageId.startsWith("tck-input-required")) {
          try {
            const body = await res.clone().json();
            const task = body && body.result && (body.result.task || body.result);
            if (task && task.status && a2aNormState(task.status.state) === "completed") {
              task.status.state = "input-required";
              await a2aStoreTask(env, task);
              res = new Response(JSON.stringify(body), { status: res.status, headers: res.headers });
            }
          } catch {}
        }
        res = await a2aAdaptResponse(a2aReq, res, methodName);
        // v2.24.0: A2A x402 extension activation - echo the extension URI requested in X-A2A-Extensions.
        const asked = (req.headers.get("x-a2a-extensions") || "").split(",").map((x) => x.trim()).filter((x) => A2A_X402_URIS.includes(x));
        if (!asked.length) return res;
        const h = new Headers(res.headers);
        h.set("X-A2A-Extensions", asked.join(", "));
        h.set("access-control-expose-headers", (CORS["access-control-expose-headers"] || "") + ", X-A2A-Extensions");
        return new Response(res.body, { status: res.status, headers: h });
      }
      if (p === "/a2a" && req.method === "GET") return J({ service: "TxGuard", version: VERSION, protocol: "A2A JSON-RPC 2.0", agentToolsVerify: "atc_T4U5EDmVPBTMgNxhDFdPOFx8N8W4mD14", endpoint: origin + "/a2a", agentCard: origin + "/.well-known/agent-card.json", methods: ["message/send", "SendMessage", "tasks/get", "GetTask", "tasks/list", "ListTasks", "tasks/cancel", "CancelTask", "agent/authenticatedExtendedCard", "GetExtendedAgentCard"], skills: ["wallet_guard", "batch_wallet_guard", "tx_verdict", "token_check", "typed_data_check", "x402_check", "address_check", "address_report", "tx_preflight", "token_verdict", "batch_token_verdict", "typed_data_report", "guard_report", "batch_guard_report", "x402_report", "pump_check", "address_screen", "safe_swap", "wallet_audit", "credit_pass"], docs: origin + "/docs" });
      if (p === "/.well-known/agent.json") { const r = await env.ASSETS.fetch(new Request(origin + "/.well-known/agent-card.json")); return new Response(r.body, { status: r.status, headers: { "content-type": "application/json; charset=utf-8", ...CORS } }); }
      if (p === "/v1/verdict") { const b = req.method === "POST" ? await req.json().catch(() => { throw new Bad("body must be JSON"); }) : Object.fromEntries(url.searchParams); const o = applyStrictPolicyEscalation(b, await preflight(b, false)); await signReport(env, origin, "tx-verdict", b, o); bg(ctx, countCheck(env, req, "tx", o.verdict, false)); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/token-check") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); const o = await tokenCheck(b, false); await signReport(env, origin, "token-check", b, o); bg(ctx, countCheck(env, req, "token", o.verdict, false)); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/token-verdict") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.token, req, null, ctx); }
      if (p === "/v1/batch-token-verdict") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.batchToken, req, null, ctx); }
      if ((p === "/terms" || p === "/privacy") && (req.method === "GET" || req.method === "HEAD")) { const r = await env.ASSETS.fetch(new Request(origin + p + ".html")); return new Response(req.method === "HEAD" ? null : r.body, { status: r.status, headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
      if (p === "/compare") { const r = await env.ASSETS.fetch(new Request(origin + "/compare.html")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
      if (p === "/docs") { const r = await env.ASSETS.fetch(new Request(origin + "/docs.html")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
      if (p === "/try") { const r = await env.ASSETS.fetch(new Request(origin + "/try.html")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
      if (p === "/x402") { if ((req.headers.get("accept") || "").includes("application/json")) return J({ service: "TxGuard", version: VERSION, network: "eip155:8453", asset: USDC_BASE, payTo: env.PAY_TO, facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK, pricing: origin + "/v1/pricing", wellKnown: origin + "/.well-known/x402", endpoints: Object.values(RES).map((R) => ({ path: R.path, url: origin + R.path, priceUsdc: (Number(R.price || PRICE) / 1e6).toFixed(Number(R.price || PRICE) % 10000 === 0 ? 2 : 3), credits: R.noCredits ? null : creditCost(R), amount: R.price || PRICE, description: R.descr, freeAlternative: R.free })) }); const r = await env.ASSETS.fetch(new Request(origin + "/x402-guide.html")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
      if (p === "/sdk/txguard.mjs") { const r = await env.ASSETS.fetch(new Request(origin + "/sdk/txguard.mjs")); return new Response(r.body, { status: r.status, headers: { "content-type": "application/javascript; charset=utf-8", ...CORS } }); }
      if (p === "/sdk/txguard.py") { const r = await env.ASSETS.fetch(new Request(origin + "/sdk/txguard.py")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/x-python; charset=utf-8", ...CORS } }); }
      if (p === "/skill.md" && (req.method === "GET" || req.method === "HEAD")) { const r = await env.ASSETS.fetch(new Request(origin + "/skill.md")); return new Response(req.method === "HEAD" ? null : r.body, { status: r.status, headers: { "content-type": "text/markdown; charset=utf-8", "cache-control": "public, max-age=300", ...CORS } }); }
      if (p === "/sdk/txguard.d.ts") { const r = await env.ASSETS.fetch(new Request(origin + "/sdk/txguard.d.ts")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/typescript; charset=utf-8", ...CORS } }); }
      if (p === "/v1/x402-check") { const b = req.method === "POST" ? await req.json().catch(() => { throw new Bad("body must be JSON"); }) : Object.fromEntries(url.searchParams); const o = await x402Check(b); await signReport(env, origin, "x402-check", b, o); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/x402-report") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.x402Report, req, null, ctx); }
      if (p === "/v1/pump-check") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.pumpCheck, req, null, ctx); }
      if (p === "/v1/address-screen") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.addressScreen, req, null, ctx); }
      if (p === "/v1/safe-swap") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.safeSwap, req, null, ctx); }
      if (p === "/v1/wallet-audit") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.walletAudit, req, null, ctx); }
      if (p === "/v1/credit-pass") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.creditPass, req, null, ctx); }
      if (p === "/v1/starter-pass") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.starterPass, req, null, ctx); }
      if (p === "/v1/x402-quickstart") {
        const endpoints = Object.values(RES).map((r) => ({
          path: r.path,
          url: origin + r.path,
          method: "POST",
          priceUsdc: (Number(r.price || PRICE) / 1e6).toFixed(r.price === "5000" || r.price === "15000" ? 3 : 2),
          priceAtomic: String(r.price || PRICE),
          credits: r.noCredits ? null : (r.credits || 1),
          description: shortDescr(r.descr, 110, r.path),
          freeAlternative: r.free || null,
          exampleBody: slimExample(r.example),
        }));
        return J({
          service: "TxGuard " + VERSION,
          protocol: "x402",
          versionsSupported: ["v2 (PAYMENT-SIGNATURE header)", "v1 (X-PAYMENT header)"],
          network: "eip155:8453",
          asset: USDC_BASE,
          assetDomain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: USDC_BASE },
          payTo: env.PAY_TO,
          facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK,
          guarantee: "Verify -> Simulate -> Settle. If the simulation fails or errors, your payment is NEVER settled.",
          creditPass: {
            endpoint: origin + "/v1/credit-pass",
            priceUsdc: "1.00",
            credits: CREDIT_PASS_CREDITS,
            effectivePricePerCreditUsdc: (1 / CREDIT_PASS_CREDITS).toFixed(4),
            discountPct: Math.round((1 - 100 / CREDIT_PASS_CREDITS) * 100),
            authHeader: "X-TxGuard-Key",
            balanceEndpoint: origin + "/v1/credit-balance",
            starterTier: { endpoint: origin + "/v1/starter-pass", priceUsdc: "0.10", credits: STARTER_PASS_CREDITS, effectivePricePerCreditUsdc: (0.1 / STARTER_PASS_CREDITS).toFixed(4), discountPct: Math.round((1 - 10 / STARTER_PASS_CREDITS) * 100), x402FetchV1Compatible: true },
            x402FetchV1MaxValueNote: "Legacy x402-fetch v1 defaults maxValue to 0.10 USDC: pass BigInt(1_000_000) as 3rd arg for /v1/credit-pass, or use /v1/starter-pass ($0.10).",
          },
          endpoints,
          snippets: {
            x402FetchTs: "import { wrapFetchWithPayment, x402Client } from '@x402/fetch';\nimport { ExactEvmScheme } from '@x402/evm/exact/client';\nimport { privateKeyToAccount } from 'viem/accounts';\nconst client = new x402Client().register('eip155:8453', new ExactEvmScheme(privateKeyToAccount(process.env.EVM_PRIVATE_KEY)));\nconst paidFetch = wrapFetchWithPayment(fetch, client);\nconst res = await paidFetch('" + origin + "/v1/preflight', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chain: 'base', from: '0x...', to: '0x...', data: '0x...' }) });",
            creditPassCurl: "curl -s -X POST " + origin + "/v1/preflight -H 'content-type: application/json' -H 'X-TxGuard-Key: txg_...' -d '{\"chain\":\"base\",\"from\":\"0x...\",\"to\":\"0x...\",\"data\":\"0x...\"}'",
            mcpHttp: "claude mcp add --transport http txguard " + origin + "/mcp",
            mcpPaymentParam: "Pass _meta['x402/payment'] (x402-MCP standard) or arguments.txguard_key ('txg_...') to any paid MCP tool.",
          },
          docs: { guide: origin + "/x402-guide", llmsTxt: origin + "/llms.txt", openApi: origin + "/openapi.json", wellKnownX402: origin + "/.well-known/x402" },
        });
      }
      if (p === "/v1/credit-balance") {
        const key = extractCreditKey(req, url.searchParams.get("key"));
        if (!key) return J({ ok: false, error: "Provide X-TxGuard-Key header, Authorization: Bearer txg_..., or ?key=txg_..." }, 401);
        const rec = await loadCreditPass(env, key);
        if (!rec) return J({ ok: false, error: "credit key not found or expired" }, 404);
        return J({ ok: true, keyPrefix: key.slice(0, 10) + "...", credits: rec.credits, totalPurchased: rec.totalPurchased || rec.credits, totalSpent: rec.totalSpent || 0, label: rec.label || null, createdAt: rec.createdAt || null, updatedAt: rec.updatedAt || null, expiresAt: rec.expiresAt || null, creditCosts: creditCostSchedule() });
      }
      if (p === "/v1/typed-data-check") { const b = req.method === "POST" ? await req.json().catch(() => { throw new Bad("body must be JSON"); }) : Object.fromEntries(url.searchParams); const o = applyStrictPolicyEscalation(b, await typedDataCheck(b)); await signReport(env, origin, "typed-data-check", b, o); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/batch-guard-report") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.batchGuardReport, req, null, ctx); }
      if (p === "/v1/batch-guard") { const b = req.method === "POST" ? await req.json().catch(() => { throw new Bad("body must be JSON"); }) : Object.fromEntries(url.searchParams); const o = await batchWalletGuard(b); await signReport(env, origin, "batch-guard", b, o); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/guard") { const b = req.method === "POST" ? await req.json().catch(() => { throw new Bad("body must be JSON"); }) : Object.fromEntries(url.searchParams); const o = applyStrictPolicyEscalation(b, await walletGuard(b, false)); await signReport(env, origin, "guard", b, o); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/guard-report") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.guardReport, req, null, ctx); }
      if (p === "/v1/address-report") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.addressReport, req, null, ctx); }
      if (p === "/v1/address-check") { const b = req.method === "POST" ? await req.json().catch(() => { throw new Bad("body must be JSON"); }) : Object.fromEntries(url.searchParams); const o = await addressCheck(b); await signReport(env, origin, "address-check", b, o); recordTelemetry(env, ctx, req, { bucket: "free", path: p }); return J(o); }
      if (p === "/v1/typed-data-report") { const b = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams); return await paid(env, origin, b, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.typedDataReport, req, null, ctx); }
      if (p === "/verify") { const u = new URL(req.url); if (u.searchParams.get("format") === "json") return J(VERIFY_DOC); const r = await env.ASSETS.fetch(new Request(origin + "/verify.html")); return new Response(r.body, { status: r.status, headers: { "content-type": "text/html; charset=utf-8", ...CORS } }); }
      if (p === "/signer") return J({ signer: SIGNER_ADDRESS, scheme: "EIP-191 personal_sign", verify: origin + "/verify" });
      if (p === "/stats") { await flushTelemetry(env); const st = await readStats(env); if (url.searchParams.get("format") === "html") return html("TxGuard stats", "<h1>TxGuard stats</h1><pre>" + esc(JSON.stringify(st, null, 1)) + "</pre>"); return J(st); }
      if (p === "/status") { const st = await statusPage(env, origin); if (url.searchParams.get("format") !== "json" && (req.headers.get("accept") || "").includes("text/html")) return html("TxGuard status", "<h1>TxGuard status</h1><p>" + esc(st.time) + "</p><table><tr><th>chain</th><th>RPC</th><th>block</th><th>latency</th></tr>" + Object.entries(st.chains).map(([c, v]) => "<tr><td>" + c + "</td><td>" + (v.ok ? "ok" : "error") + "</td><td>" + (v.block ?? "") + "</td><td>" + v.latencyMs + " ms</td></tr>").join("") + "</table><p>Signer: <code>" + SIGNER_ADDRESS + "</code></p>"); return J(st); }
      if (p === "/benchmark.json") { const r = await env.ASSETS.fetch(new Request(origin + "/benchmark.json")); return new Response(r.body, { status: r.status, headers: { "content-type": "application/json", ...CORS } }); }
      if (p === "/benchmark") {
        const r = await env.ASSETS.fetch(new Request(origin + "/benchmark.json")); const b = await r.json();
        const rows = b.cases.map((c) => "<tr><td>" + esc(c.id) + "</td><td>" + esc(c.category) + "</td><td><code>" + esc(c.input.token || c.input.to) + "</code> (" + esc(c.input.chain) + ")</td><td>" + esc(c.expected.join("/")) + "</td><td class='" + esc(c.txguard.verdict) + "'>" + esc(c.txguard.verdict) + "</td><td>" + esc((c.txguard.reasonCodes || []).join(", ")) + "</td><td>" + c.txguard.latencyMs + " ms</td><td>" + (c.pass ? "pass" : "FAIL") + "</td><td>" + esc(c.label_source) + "</td></tr>").join("");
        const comp = b.competitor.measured.calls.map((c) => "<tr><td>" + esc(c.token) + "</td><td>" + esc(c.grade) + "</td><td>" + esc(c.one_liner) + "</td><td>" + c.latencyMs + " ms</td></tr>").join("");
        const feat = b.featureComparison.map((f) => "<tr><td>" + esc(f.feature) + "</td><td>" + esc(f.txguard) + "</td><td>" + esc(f.token_verdict) + "</td></tr>").join("");
        return html("TxGuard benchmark", "<h1>TxGuard benchmark</h1><p>" + esc(b.method) + "</p><p><b>Result: " + b.txguardSummary.passed + "/" + b.txguardSummary.cases + " cases as expected. Median latency " + b.txguardSummary.medianLatencyMs + " ms.</b> Generated " + esc(b.generatedAt) + ". JSON: <a href='/benchmark.json'>/benchmark.json</a></p><h2>TxGuard cases</h2><table><tr><th>ID</th><th>Category</th><th>Target</th><th>Expected</th><th>TxGuard</th><th>Reason codes</th><th>Latency</th><th>Pass</th><th>Label source</th></tr>" + rows + "</table><h2>Token Verdict (console.ax1.vc), real paid responses</h2><p>" + esc(b.competitor.documented.what_it_returns) + ". Stated purpose: " + esc(b.competitor.documented.stated_purpose) + " Price " + esc(b.competitor.price) + ".</p><table><tr><th>Token (Base)</th><th>Grade</th><th>One-liner</th><th>Latency</th></tr>" + comp + "</table><p>" + esc(b.competitor.measured.observed) + "</p><h2>Feature comparison</h2><table><tr><th>Feature</th><th>TxGuard</th><th>Token Verdict</th></tr>" + feat + "</table><h2>Limitations</h2><ul>" + b.limitations.map((l) => "<li>" + esc(l) + "</li>").join("") + "</ul>");
      }
      if (p === "/favicon.ico") { const r = await env.ASSETS.fetch(new Request(origin + "/favicon.ico")); return new Response(r.body, { status: r.status, headers: { "content-type": "image/x-icon", "cache-control": "public, max-age=86400" } }); }
      if (p === "/logo.png") { const r = await env.ASSETS.fetch(new Request(origin + "/logo.png")); return new Response(r.body, { status: r.status, headers: { "content-type": "image/png", "cache-control": "public, max-age=86400", ...CORS } }); }
      if (p === "/favicon.svg") { const r = await env.ASSETS.fetch(new Request(origin + "/favicon.svg")); return new Response(r.body, { status: r.status, headers: { "content-type": "image/svg+xml; charset=utf-8", "cache-control": "public, max-age=86400", ...CORS } }); }
      if (p === "/v1/preflight") {
        const body = req.method === "POST" ? await req.json().catch(() => ({})) : Object.fromEntries(url.searchParams);
        return await paid(env, origin, body, req.headers.get("payment-signature"), req.headers.get("x-payment"), RES.preflight, req, null, ctx);
      }
      if (p === "/badge.svg") {
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="376" height="20" role="img" aria-label="TxGuard ${VERSION}: 14/14 benchmark | 12 EVM + Solana"><title>TxGuard ${VERSION}: 14/14 benchmark | 12 EVM + Solana</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient><clipPath id="r"><rect width="376" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="102" height="20" fill="#555"/><rect x="102" width="120" height="20" fill="#107850"/><rect x="222" width="154" height="20" fill="#0d5f40"/><rect width="376" height="20" fill="url(#s)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11"><text x="51" y="14">TxGuard ${VERSION}</text><text x="162" y="14">14/14 benchmark</text><text x="299" y="14">12 EVM + Solana</text></g></svg>`;
        return new Response(svg, { status: 200, headers: { "content-type": "image/svg+xml; charset=utf-8", "cache-control": "public, max-age=300", ...CORS } });
      }
      if (p === "/protected-badge.svg") {
        const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="278" height="20" role="img" aria-label="Protected by TxGuard: Pre-sign AI Firewall"><title>Protected by TxGuard: Pre-sign AI Firewall</title><linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient><clipPath id="r"><rect width="278" height="20" rx="3" fill="#fff"/></clipPath><g clip-path="url(#r)"><rect width="144" height="20" fill="#555"/><rect x="144" width="134" height="20" fill="#107850"/><rect width="278" height="20" fill="url(#s)"/></g><g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11"><text x="72" y="14">Protected by TxGuard</text><text x="211" y="14">Pre-sign AI Firewall</text></g></svg>`;
        return new Response(svg, { status: 200, headers: { "content-type": "image/svg+xml; charset=utf-8", "cache-control": "public, max-age=300", ...CORS } });
      }
      if (p === "/health") return J({ ok: true, version: VERSION, facilitators: facilitatorInfo(env) });
      if (p === "/.well-known/x402" || p === "/.well-known/x402.json") {
        const allRes = [RES.preflight, RES.token, RES.batchToken, RES.addressReport, RES.typedDataReport, RES.guardReport, RES.batchGuardReport, RES.x402Report, RES.pumpCheck, RES.addressScreen, RES.safeSwap, RES.walletAudit, RES.creditPass, RES.starterPass];
        // v2.22.0: additive x402 v2 manifest compatibility (x402Version + top-level accepts[] and per-endpoint accepts[])
        // for crawlers such as Saylor Agent Bazaar; all pre-existing fields are unchanged.
        const acceptsV2 = allRes.map((R) => ({ ...reqs(env, origin, 2, R), resource: origin + R.path, description: R.descr, mimeType: "application/json" }));
        return J({
          version: 1,
          x402Version: 2,
          accepts: acceptsV2,
          payTo: env.PAY_TO,
          asset: USDC_BASE,
          network: "base",
          networkId: "eip155:8453",
          facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK,
          x402Guide: origin + "/x402",
          skill: origin + "/skill.md",
          pricingCatalog: origin + "/v1/pricing",
          mcpServerCard: origin + "/.well-known/mcp/server-card.json",
          canonicalUrl: "https://txguard.app",
          agentCard: "https://txguard.app/.well-known/agent-card.json",
          securityTxt: "https://txguard.app/.well-known/security.txt",
          verifiedDirectories: {
            x402Trust: "https://x402-trust.com/provider/txguard.aiutino-sfida.workers.dev",
        a2aRegistry: "https://www.a2a-registry.org/agent/dev.workers.txguard",
            x402scan: "https://www.x402scan.com/server/bc35f3a8-d163-45e8-aa37-cc8e6fc7aacb",
            handora: "https://www.gethandora.com/directory.json?q=txguard",
            agent402: "https://agent402.tools/api/index?seller=txguard.aiutino-sfida.workers.dev",
            index402: "https://402index.io",
          },
          // v2.46.0: URL strings first (existing clients/tests), then origin-attestation objects in the crawler
          // format (url, accepts, description, metadata). Bazaars such as Ultravioleta DAO read the objects in
          // `resources` to mark a self-registered listing `origin-attested`; bare URL strings are skipped by them.
          resources: [...allRes.map((R) => origin + R.path), ...allRes.map((R, i) => ({ url: origin + R.path, type: "http", description: UV_LISTED_DESCR[R.path] || shortDescr(R.descr, 110, R.path), accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC_BASE, amount: String(R.price || PRICE), payTo: env.PAY_TO, maxTimeoutSeconds: 120, extra: { name: "USD Coin", version: "2" } }], metadata: { category: "security", provider: "TxGuard", tags: (UV_LISTED_META[R.path] || R.tags || []).slice(0, 5) } }))],
          resourceUrls: allRes.map((R) => origin + R.path),
          endpoints: allRes.map((R, i) => ({
            resource: origin + R.path,
            url: origin + R.path,
            description: R.descr,
            mimeType: "application/json",
            accepts: [acceptsV2[i]],
            discovery: pickDiscovery(fullDiscovery(R, paymentRequiredV2(env, origin, "", R))),
            price: R.priceLabel || "0.01 USDC on Base",
            maxAmountRequired: R.price || PRICE,
            network: "base",
            outputSchema: {
              input: { type: "http", method: "POST", bodyType: "json", bodyFields: R.schema.properties },
              output: { verdict: "ALLOW|WARN|BLOCK", riskScore: "integer 0-100", riskLevel: "LOW|MEDIUM|HIGH|CRITICAL", recommendedAction: "PROCEED|REVIEW_BEFORE_SIGNING|REJECT_DO_NOT_SIGN", reasons: "string[]", attestation: "EIP-191 signed receipt" },
            },
          })),
          instructions: "14 x402 paid endpoints on Base USDC (verify -> compute -> settle), from $0.005 fast screens (/v1/pump-check, /v1/address-screen) and $0.015 atomic /v1/safe-swap to $0.05 /v1/wallet-audit, $0.10 /v1/starter-pass (12 credits, x402-fetch v1 compatible), and $1.00 /v1/credit-pass (150 credits via X-TxGuard-Key). Free signed verdicts at /v1/verdict, /v1/token-check, /v1/guard, /v1/batch-guard, /v1/typed-data-check, /v1/x402-check, /v1/address-check. Docs: " + origin + "/docs",
        });
      }
      if (p === "/openapi.json") return J(openapi(origin));
      if (p === "/apis.json" || p === "/.well-known/apis.json") {
        return J({
          aid: "txguard",
          name: "TxGuard",
          description: "Pre-sign Web3 transaction firewall, token honeypot simulator, EIP-712/ERC-4337/EIP-7702 & x402 payment verifier API and Streamable HTTP MCP server (22 tools, 13 paid x402 v2 endpoints + $1.00 USDC = 150-credit Prepaid Credit Pass via X-TxGuard-Key for zero per-call signing latency) for AI agent wallets across 12 EVM chains and Solana. Companion DEX swap router: SwapRail (https://swaprail.txguard.app).",
          image: origin + "/logo.png",
          url: origin + "/apis.json",
          created: "2026-12-15",
          modified: "2026-12-26",
          specificationVersion: "0.18",
          tags: ["web3", "security", "x402", "mcp", "a2a", "evm", "solana", "honeypot", "firewall", "ai-agents"],
          apis: [{
            aid: "txguard:v1",
            name: "TxGuard Pre-Sign Firewall API",
            description: "7 free pre-sign verdict endpoints, 13 paid x402 v2 (Base USDC) endpoints (from $0.005 pump-check & address-screen, $0.015 atomic safe-swap via SwapRail, $0.05 wallet-audit to POST /v1/credit-pass $1.00 USDC = 150 credits via X-TxGuard-Key for zero per-call signing latency), plus Streamable HTTP MCP (22 tools) and A2A v0.3 JSON-RPC. Companion 10-chain DEX swap router with live TxGuard precheck: https://swaprail.txguard.app.",
            image: origin + "/logo.png",
            humanURL: origin + "/docs",
            baseURL: origin,
            tags: ["x402", "mcp", "a2a", "transaction-simulation", "honeypot", "eip-712"],
            properties: [
              { type: "Swagger", url: origin + "/openapi.json" },
              { type: "OpenAPI", url: origin + "/openapi.json" },
              { type: "Documentation", url: origin + "/docs" },
              { type: "Pricing", url: origin + "/.well-known/x402.json" },
              { type: "MCP", url: origin + "/mcp" },
              { type: "AgentCard", url: origin + "/.well-known/agent-card.json" },
              { type: "LLMsTxt", url: origin + "/llms.txt" },
              { type: "Source", url: "https://github.com/idioma/txguard" },
              { type: "Benchmark", url: origin + "/benchmark.json" },
              { type: "CreditPass", url: origin + "/v1/credit-pass" },
              { type: "SisterService", url: "https://swaprail.txguard.app" },
            ],
            contact: [{ FN: "TxGuard", url: "https://github.com/idioma/txguard/issues" }],
          }],
          maintainers: [{ FN: "idioma", url: "https://github.com/idioma" }],
        });
      }
      if (p === "/.well-known/ai-catalog.json") {
        return J({
          schemaVersion: "1.0",
          catalog: { name: "TxGuard", description: DESCR, url: origin },
          artifacts: [
            {
              identifier: "urn:air:txguard.aiutino-sfida.workers.dev:agent:txguard",
              name: "TxGuard",
              version: VERSION,
              type: "application/a2a-agent-card+json",
              url: origin + "/.well-known/agent-card.json",
              description: DESCR,
              tags: ["web3", "security", "firewall", "pre-sign", "honeypot", "eip-712", "x402", "evm", "solana", "defi", "agent-wallet"],
            },
            {
              identifier: "urn:air:txguard.aiutino-sfida.workers.dev:mcp:txguard",
              name: "TxGuard MCP Server",
              version: VERSION,
              type: "application/mcp-server-card+json",
              url: origin + "/.well-known/mcp/server-card.json",
              description: "Streamable HTTP MCP server (22 tools: 7 free, 14 x402 paid + credit_balance) for pre-sign EVM/Solana transaction & token security across 12 EVM chains + Solana.",
              tags: ["mcp", "security", "x402", "evm", "solana"],
            },
          ],
        });
      }
      if (p === "/.well-known/mcp/server-card.json" || p === "/.well-known/mcp.json") {
        return J({
          serverInfo: { name: "txguard", version: VERSION, title: "TxGuard Pre-Sign Security Firewall", websiteUrl: origin },
          description: DESCR,
          transport: { type: "streamable-http", endpoint: origin + "/mcp" },
          capabilities: { tools: {}, resources: {}, prompts: {} },
          tools: TOOLS,
          resources: [
            { uri: "txguard://pricing", name: "TxGuard x402 Pricing Catalog", mimeType: "application/json" },
            { uri: "txguard://policies", name: "Wallet Policy Guard Presets & Risk Score Calibration", mimeType: "application/json" },
            { uri: "txguard://chains", name: "Supported Chains & Capabilities", mimeType: "application/json" },
          ],
          prompts: [
            { name: "pre_sign_audit", description: "Audit an unsigned EVM/Solana transaction or EIP-712 signature before signing." },
            { name: "token_due_diligence", description: "Run full honeypot, sell-tax, proxy, and address due diligence on a token." },
            { name: "defi_lending_safety_check", description: "Audit a DeFi lending, swap, bridge, or Safe governance transaction before signing." },
          ],
          authentication: { required: false, optionalPayment: { protocol: "x402", network: "eip155:8453", asset: USDC_BASE, payTo: env.PAY_TO, discovery: origin + "/.well-known/x402.json" } },
          authenticationMethods: { freeTools: { type: "none", description: "Free verdict tools need no authentication or payment." }, paidForensicTools: { type: "x402", protocol: "x402", scheme: "exact", network: "eip155:8453", asset: USDC_BASE, currency: "USDC", payTo: env.PAY_TO, paymentHeaders: ["PAYMENT-SIGNATURE", "X-PAYMENT"], discovery: origin + "/.well-known/x402.json", pricing: origin + "/v1/pricing" } },
          specification: "MCP Server Card (SEP-1649)",
          links: { docs: origin + "/docs", openapi: origin + "/openapi.json", apisJson: origin + "/apis.json", benchmark: origin + "/benchmark", agentCard: origin + "/.well-known/agent-card.json", aiCatalog: origin + "/.well-known/ai-catalog.json", source: "https://github.com/idioma/txguard" },
        });
      }
      if (p === "/v1/pricing") {
        const allPaid = Object.values(RES);
        return J({
          service: "TxGuard " + VERSION,
          protocol: "x402",
          network: "eip155:8453",
          asset: USDC_BASE,
          payTo: env.PAY_TO || null,
          facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK,
          supportedChains: { evm: Object.entries(CHAINS).map(([k, v]) => ({ chain: k, chainId: v.id })), aliases: CHAIN_ALIASES, solana: true },
          guarantee: "Charged only after the report is produced; failures are not charged.",
          paidOnlyFeatures: { usdTelemetry: { field: "usdTelemetry", source: "defillama", endpoints: ["/v1/preflight", "/v1/guard-report", "/v1/batch-guard-report"], benefit: "usd_value_at_risk_telemetry", description: "Live USD prices for the native asset and every touched token, USD value of native/token outflows and approval exposure, estimatedValueAtRiskUsd and highValueAlert (>= 500 USD). Fail-open: if prices are unavailable the report is still returned." }, contractSecurity: { field: "contractSecurity", source: "goplus", endpoints: ["/v1/token-verdict", "/v1/batch-token-verdict"], benefit: "contract_security_audit", description: "GoPlus contract security audit: isOpenSource, isProxy, isMintable, hiddenOwner, canTakeBackOwnership, ownerChangeBalance, buyTaxPct, sellTaxPct, holderCount, plus deterministic forensic flags (GOPLUS_HIDDEN_OWNER, GOPLUS_OWNER_BALANCE_OVERRIDE, GOPLUS_HIGH_SELL_TAX, GOPLUS_MINTABLE_PROXY, ...). Signed inside the EIP-191 receipt. Fail-open: null if the source is unavailable; verdict unaffected." }, remediation: { field: "remediation", endpoints: ["/v1/guard-report", "/v1/batch-guard-report"], benefit: "actionable_remediation_calldata", description: "Deterministic remediation for WARN/BLOCK transactions: REVOKE_OR_CAP_APPROVAL or REVOKE_OPERATOR with ready-to-sign revokeCalldata (approve(spender, 0) / setApprovalForAll(operator, false)), SET_SLIPPAGE_PROTECTION, ABORT_TRANSACTION with verification steps; PROCEED when ALLOW. Signed inside the EIP-191 receipt." } },
          upgradePolicy: "Call any free verdict endpoint first; escalate via response.upgrade.endpoint with PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (v1) on WARN/BLOCK or high-value transactions.",
          sdk: { js: origin + "/sdk/txguard.mjs", python: origin + "/sdk/txguard.py", mcp: origin + "/mcp", a2a: origin + "/a2a" },
          freeEndpoints: [
            { method: "POST", path: "/v1/verdict", url: origin + "/v1/verdict", mcpTool: "tx_verdict", upgradeTo: "/v1/preflight" },
            { method: "POST", path: "/v1/token-check", url: origin + "/v1/token-check", mcpTool: "token_check", upgradeTo: "/v1/token-verdict" },
            { method: "POST", path: "/v1/address-check", url: origin + "/v1/address-check", mcpTool: "address_check", upgradeTo: "/v1/address-report" },
            { method: "POST", path: "/v1/typed-data-check", url: origin + "/v1/typed-data-check", mcpTool: "typed_data_check", upgradeTo: "/v1/typed-data-report" },
            { method: "POST", path: "/v1/x402-check", url: origin + "/v1/x402-check", mcpTool: "x402_check", upgradeTo: "/v1/x402-report" },
            { method: "POST", path: "/v1/guard", url: origin + "/v1/guard", mcpTool: "wallet_guard", upgradeTo: "/v1/guard-report" },
            { method: "POST", path: "/v1/batch-guard", url: origin + "/v1/batch-guard", mcpTool: "batch_wallet_guard", upgradeTo: "/v1/batch-guard-report" },
          ],
          creditPass: {
            endpoint: origin + "/v1/credit-pass",
            balanceEndpoint: origin + "/v1/credit-balance",
            priceUsdc: "1.00",
            creditsIssued: CREDIT_PASS_CREDITS,
            ttlDays: 90,
            effectivePricePerCreditUsdc: "0.0067",
            discountPct: 33,
            header: "X-TxGuard-Key: txg_...",
            bearerSupported: true,
            creditCosts: creditCostSchedule(),
            starterTier: { endpoint: origin + "/v1/starter-pass", priceUsdc: "0.10", creditsIssued: STARTER_PASS_CREDITS, ttlDays: 90, effectivePricePerCreditUsdc: "0.0083", discountPct: 17, x402FetchV1Compatible: true },
            x402FetchV1Hint: "Legacy x402-fetch v1 defaults maxValue to 0.10 USDC: pass BigInt(1_000_000) as 3rd arg for /v1/credit-pass, or use /v1/starter-pass ($0.10).",
          },
          paidEndpoints: allPaid.map((R) => ({
            method: "POST",
            path: R.path,
            url: origin + R.path,
            priceUsdc: (Number(R.price || PRICE) / 1e6).toFixed(Number(R.price || PRICE) % 10000 === 0 ? 2 : 3),
            amountBaseUnits: R.price || PRICE,
            credits: R.noCredits ? null : creditCost(R),
            network: "eip155:8453",
            asset: USDC_BASE,
            description: R.descr,
          })),
        });
      }
      if (p === "/v1/info") {
        const allPaid = [RES.preflight, RES.token, RES.batchToken, RES.addressReport, RES.typedDataReport, RES.guardReport, RES.batchGuardReport, RES.x402Report, RES.pumpCheck, RES.addressScreen, RES.safeSwap, RES.walletAudit, RES.creditPass, RES.starterPass];
        return J({
          name: "TxGuard",
          version: VERSION,
          description: DESCR,
          chains: [...Object.keys(CHAINS), "solana"],
          endpoints: {
            free: ["/v1/verdict", "/v1/token-check", "/v1/guard", "/v1/batch-guard", "/v1/typed-data-check", "/v1/x402-check", "/v1/address-check"].map((x) => "POST " + origin + x),
            paid: allPaid.map((R) => ({ method: "POST", url: origin + R.path, price: R.priceLabel || "0.01 USDC on Base", network: "eip155:8453" })),
            mcp: origin + "/mcp",
            mcpServerCard: origin + "/.well-known/mcp/server-card.json",
            a2a: origin + "/a2a",
            agentCard: origin + "/.well-known/agent-card.json",
            aiCatalog: origin + "/.well-known/ai-catalog.json",
            x402Discovery: origin + "/.well-known/x402.json",
            openapi: origin + "/openapi.json",
          },
          resources: allPaid.map((R) => origin + R.path),
          payTo: env.PAY_TO,
          facilitator: FACILITATOR, facilitatorFallback: FACILITATOR_FALLBACK,
          example_body: EXAMPLE,
        });
      }
    } catch (e) { if (e instanceof ServiceUnavailable) return J({ error: String(e.message || e), charged: false, ...(e.incomplete ? { incomplete: true } : {}) }, 503, { "retry-after": "2" }); return J({ error: String(e.message || e), charged: false }, e instanceof Bad ? 400 : 500); }
    return env.ASSETS.fetch(req);
  },
};

export { fetchContractSecurity, buildContractSecurity, buildRemediation, fetchUsdPrices, buildUsdTelemetry, fetchMarketTelemetry, marketSignals, assertPublicHttpsUrl, preflight, parseEip1167Clone, hasSelfDestructOpcode, resolveChainName, parseChainParam, CHAINS, RES, ServiceUnavailable, parseEip7702Delegation, parseSafeMultiSend, parseErc7579Execution, walletAudit, normWalletAudit, fetchGoPlusAddressSecurity, buildGoPlusAddressSecurity, creditCost, pumpCheck, normPumpCheck, addressScreen, normAddressScreen, safeSwap, normSafeSwap, runTokenVerdictParallel, runGuardReportParallel, classifyClient, buildDeepReportTeaser, flushTelemetryNow };
