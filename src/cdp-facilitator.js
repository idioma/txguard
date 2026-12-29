// cdp-facilitator.js — x402 facilitator routing: Coinbase CDP first, PayAI fallback.
// Adapted from the tested shared module (sfida-wallet/piani/pacchetto-cdp-bazaar/condiviso/cdp-facilitator.js).
// No secret in code.
//
// Vars (wrangler.toml [vars]):
//   FACILITATORS = "https://api.cdp.coinbase.com/platform/v2/x402,https://facilitator.payai.network"
//   CDP_ENABLED  = "1" on | "0" off (off = PayAI only, identical to pre-2.49.0 behavior)
// Secrets (wrangler secret put): CDP_API_KEY_ID, CDP_API_KEY_SECRET (Ed25519 CDP Secret API key).
//
// Rule: verify and settle of one payment use the SAME facilitator. Settle is sent only to the
// facilitator that verified the payment (passed as "prefer"); it is never retried elsewhere,
// so a lost settle response can never cause a second settlement attempt on another facilitator.

export const CDP_BASE = "https://api.cdp.coinbase.com/platform/v2/x402";
export const PAYAI_BASE = "https://facilitator.payai.network";
const CDP_HOST = "api.cdp.coinbase.com";

const b64u = (bytes) => { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const fromB64 = (s) => Uint8Array.from(atob(s.trim().replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const hex = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, "0")).join("");
export const isCdp = (u) => { try { return new URL(u).host === CDP_HOST; } catch { return false; } };
export const facilitatorName = (u) => (isCdp(u) ? "cdp" : String(u || "").includes("payai") ? "payai" : String(u || ""));

let keyCache = { secret: null, key: null };
async function signingKey(secret) {
  if (keyCache.secret === secret && keyCache.key) return keyCache.key;
  const raw = fromB64(secret); // CDP Ed25519 secret: base64 of 64 bytes (32 seed + 32 public)
  if (raw.length !== 64 && raw.length !== 32) throw new Error("CDP_API_KEY_SECRET is not Ed25519");
  const pkcs8 = new Uint8Array(48);
  pkcs8.set([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]); pkcs8.set(raw.slice(0, 32), 16);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  keyCache = { secret, key };
  return key;
}

// CDP auth JWT (EdDSA, 2 min validity, bound to method+host+path).
export async function cdpJwt(env, method, path, nowSec) {
  const id = env.CDP_API_KEY_ID, secret = env.CDP_API_KEY_SECRET;
  const now = nowSec || Math.floor(Date.now() / 1000), uri = method + " " + CDP_HOST + path;
  const enc = new TextEncoder();
  const head = b64u(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: id, nonce: hex(16) })));
  const body = b64u(enc.encode(JSON.stringify({ sub: id, iss: "cdp", aud: ["cdp_service"], nbf: now, exp: now + 120, uris: [uri], uri })));
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", await signingKey(secret), enc.encode(head + "." + body)));
  return head + "." + body + "." + b64u(sig);
}

// Active facilitators in FACILITATORS order. CDP is skipped unless CDP_ENABLED == "1" and both secrets exist.
export function activeFacilitators(env = {}) {
  const raw = (env.FACILITATORS || env.FACILITATOR_URL || PAYAI_BASE).split(",").map((x) => x.trim().replace(/\/$/, "")).filter(Boolean);
  const cdpOn = String(env.CDP_ENABLED || "0") === "1" && !!env.CDP_API_KEY_ID && !!env.CDP_API_KEY_SECRET;
  const list = raw.filter((u) => !isCdp(u) || cdpOn);
  return list.length ? list : [PAYAI_BASE];
}

export function facilitatorInfo(env = {}) {
  const order = activeFacilitators(env);
  return { primary: facilitatorName(order[0]), order: order.map(facilitatorName), cdpEnabled: String(env.CDP_ENABLED || "0") === "1", cdpConfigured: !!env.CDP_API_KEY_ID && !!env.CDP_API_KEY_SECRET };
}

function decodeExtResponses(h) {
  if (!h) return null;
  try { return JSON.parse(atob(h.replace(/-/g, "+").replace(/_/g, "/"))); } catch { try { return JSON.parse(h); } catch { return null; } }
}

// op = "verify" | "settle". body = { x402Version, paymentPayload, paymentRequirements }.
// prefer = facilitator URL that verified this payment (settle is pinned to it).
// Returns the facilitator JSON plus _facilitator, _status, _extResponses (EXTENSION-RESPONSES header, e.g. bazaar status).
// Fallback to the next facilitator ONLY on transport errors, 401/403/429/5xx, or a response without isValid/success.
// A definitive answer (valid, or invalid with a reason) is final and is not retried elsewhere.
export async function callFacilitator(env, op, body, prefer) {
  let list = activeFacilitators(env);
  if (prefer) list = op === "settle" ? [prefer] : (list.includes(prefer) ? [prefer, ...list.filter((u) => u !== prefer)] : list);
  let last = null; const tried = [];
  for (const f of list) {
    try {
      const headers = { "content-type": "application/json" };
      if (isCdp(f)) headers.authorization = "Bearer " + await cdpJwt(env, "POST", new URL(f).pathname + "/" + op);
      const r = await fetch(f + "/" + op, { method: "POST", headers, body: JSON.stringify(body), signal: AbortSignal.timeout(op === "settle" ? 30000 : 15000) });
      let j; try { j = await r.json(); } catch { j = { error: "facilitator " + op + " HTTP " + r.status + " non-JSON" }; }
      if (!j || typeof j !== "object") j = { error: "facilitator " + op + " HTTP " + r.status + " bad body" };
      j._facilitator = f; j._status = r.status;
      const ext = decodeExtResponses(r.headers && r.headers.get ? r.headers.get("extension-responses") : null);
      if (ext) j._extResponses = ext;
      const transient = r.status >= 500 || r.status === 429 || r.status === 401 || r.status === 403 || r.status === 404;
      if (!transient) {
        if (op === "verify" && (j.isValid === true || j.isValid === false)) return j;
        if (op === "settle" && "success" in j) return j;
      }
      tried.push(facilitatorName(f) + ":" + r.status); last = j;
    } catch (e) { tried.push(facilitatorName(f) + ":err"); last = { error: String((e && e.message) || e).slice(0, 200), _facilitator: f }; }
  }
  last = last || { error: "no facilitator" }; last._tried = tried;
  return last;
}

// Bazaar discovery: the facilitator catalogs a resource only if the PaymentPayload carries the
// bazaar extension (normally echoed by the client from the 402). If a v2 client did not echo it,
// attach the server's own declaration so the resource can still be indexed. Signed fields are untouched.
export function withBazaarEcho(payload, pr2) {
  try {
    if (!payload || typeof payload !== "object" || payload.x402Version !== 2 || !pr2) return payload;
    const out = { ...payload };
    if (!out.resource && pr2.resource) out.resource = pr2.resource;
    if (!(out.extensions && out.extensions.bazaar) && pr2.extensions && pr2.extensions.bazaar) out.extensions = { ...(out.extensions || {}), bazaar: pr2.extensions.bazaar };
    return out;
  } catch { return payload; }
}
