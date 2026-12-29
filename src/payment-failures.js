// payment-failures.js — diagnostics for failed x402 payment attempts.
// One row per failed attempt in D1 (table payment_failures), capped to the newest MAX_ROWS rows and 30 days.
// Stored: endpoint, transport, stage, facilitator, HTTP status, reason code, sanitized detail, x402 version,
// scheme, network, broad client family, payload-shape flags. NOT stored: IPs, raw User-Agents, payer
// addresses, signatures, credit keys or request bodies. /stats exposes aggregate counts only.
import { facilitatorName } from "./cdp-facilitator.js";

const MAX_ROWS = 2000;
const RETENTION_MS = 30 * 86400 * 1000;
const DDL = "CREATE TABLE IF NOT EXISTS payment_failures (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, path TEXT, transport TEXT, stage TEXT, facilitator TEXT, http_status INTEGER, reason TEXT, detail TEXT, x402_version TEXT, scheme TEXT, network TEXT, client TEXT, shape TEXT, fallback TEXT, own_test INTEGER NOT NULL DEFAULT 0)";
const ready = new WeakMap();
function init(db) {
  if (!ready.has(db)) ready.set(db, Promise.resolve().then(() => db.prepare(DDL).run()).then(() => true, () => { ready.delete(db); return false; }));
  return ready.get(db);
}

export function clientFamily(req) {
  const ua = String(req?.headers?.get?.("user-agent") || "").trim();
  let path = ""; try { path = new URL(req.url).pathname; } catch {}
  if (/x402scan|x402blockchains|402index|payai|bazaar/i.test(ua)) return "x402scan";
  if (/bot\b|crawl|spider|checker|collector|monitor|uptime|probe|mcpbeat|nofreecrawl|agentvalcon|liveness|slurp|lighthouse/i.test(ua)) return "bot";
  if (/x402[-_]?fetch|@x402|x402-client|x402\//i.test(ua)) return "x402-fetch";
  if (/python|httpx|aiohttp|urllib|requests\//i.test(ua)) return "python";
  if (/mcp|modelcontextprotocol|claude|cursor|windsurf|cline/i.test(ua) || path === "/mcp") return "mcp";
  if (/\ba2a\b/i.test(ua) || path.startsWith("/a2a")) return "a2a";
  if (/^curl\/|^wget\/|^httpie/i.test(ua)) return "curl";
  if (/node|undici|axios|got\/|deno|bun/i.test(ua)) return "node";
  if (/go-http-client/i.test(ua)) return "go";
  if (/mozilla\/5\.0/i.test(ua) && /(chrome|safari|firefox|edg|opera)/i.test(ua)) return "browser";
  return "other";
}
function transportOf(req, sig2, sig1) {
  let path = ""; try { path = new URL(req.url).pathname; } catch {}
  if (path === "/mcp") return "mcp";
  if (path.startsWith("/a2a")) return "a2a";
  const h = sig2 ? "payment-signature" : sig1 ? "x-payment" : "credit-key";
  return String(req?.method || "?").toLowerCase().slice(0, 8) + ":" + h;
}

// Strip anything that could identify a payer or leak a credential.
export function sanitizeDetail(s) {
  if (s === undefined || s === null) return "";
  let t = typeof s === "string" ? s : (() => { try { return JSON.stringify(s); } catch { return ""; } })();
  return t.replace(/0x[0-9a-fA-F]{8,}/g, "0x…").replace(/\b(txg|srk)_[0-9a-zA-Z]+/g, "$1_…").replace(/[A-Za-z0-9+/=_-]{48,}/g, (m) => (/^[a-z_]+$/.test(m) ? m : "…")).replace(/\s+/g, " ").trim().slice(0, 240);
}
// Public bucket for a reason: only machine-style codes pass through.
export function reasonCode(s, fallback = "unknown") {
  const t = String(s ?? "").trim();
  if (!t) return fallback;
  if (/^[a-zA-Z][a-zA-Z0-9_.-]{1,79}$/.test(t)) return t.toLowerCase();
  const l = t.toLowerCase();
  for (const [re, c] of [[/insufficient/, "insufficient_funds"], [/signature/, "invalid_signature"], [/expir|validbefore|valid_before/, "expired"], [/version/, "invalid_x402_version"], [/network/, "invalid_network"], [/scheme/, "invalid_scheme"], [/timeout|timed out|abort/, "timeout"], [/non-json|bad body/, "facilitator_bad_response"]]) if (re.test(l)) return c;
  return fallback === "unknown" ? "other" : fallback;
}
const token = (v, max = 40) => (v === undefined || v === null || v === "" ? "none" : /^[a-zA-Z0-9:_.-]+$/.test(String(v)) && String(v).length <= max ? String(v) : "other");

export function decodeProblem(raw) {
  const t = String(raw || "").trim();
  if (t.startsWith("{")) return "invalid_json";
  if (!/^[A-Za-z0-9+/_=-]+$/.test(t)) return "not_base64";
  try {
    const bin = atob(t.replace(/-/g, "+").replace(/_/g, "/"));
    try { JSON.parse(bin); } catch { return "not_json"; }
    return /[-_]/.test(t) ? "base64url" : "invalid_utf8";
  } catch { return "invalid_base64"; }
}

export function shapeFlags(p, v, rq) {
  const f = [];
  if (!p || typeof p !== "object" || Array.isArray(p)) return "payload_not_object";
  if (p.x402Version === undefined) f.push("no_version"); else if (typeof p.x402Version !== "number") f.push("version_not_number");
  const inner = p.payload;
  if (!inner || typeof inner !== "object") f.push("no_payload");
  else {
    if (!inner.signature) f.push("no_signature");
    const a = inner.authorization;
    if (!a && !inner.permit2Authorization) f.push("no_authorization");
    if (inner.permit2Authorization) f.push("permit2");
    if (a && ["value", "validAfter", "validBefore"].some((k) => typeof a[k] === "number")) f.push("numeric_auth_fields");
    if (a && rq && a.to && rq.payTo && String(a.to).toLowerCase() !== String(rq.payTo).toLowerCase()) f.push("to_mismatch");
    if (a && rq && a.value !== undefined && String(a.value) !== String(rq.amount ?? rq.maxAmountRequired)) f.push("value_mismatch");
  }
  if (v === 2) {
    if (!p.accepted) f.push(p.scheme || p.network ? "v1_shape_as_v2" : "no_accepted");
    else if (rq) for (const k of ["scheme", "network", "amount", "asset", "payTo", "maxTimeoutSeconds"]) if (String(p.accepted[k]).toLowerCase() !== String(rq[k]).toLowerCase()) f.push("accepted_" + k + "_mismatch");
    if (!p.resource) f.push("no_resource");
    if (!p.extensions?.bazaar) f.push("no_bazaar_echo");
  } else if (p.accepted) f.push("v2_shape_as_v1");
  return f.join(",");
}

export function payerOf(p) { return p?.payload?.authorization?.from || p?.payload?.permit2Authorization?.from || ""; }

// info: { path, req, sig2, sig1, stage, reason, detail, fac, payload, raw, v, rq, ownTest }
export function buildFailure(info) {
  const { fac, payload: p } = info;
  const acc = p?.accepted && typeof p.accepted === "object" ? p.accepted : p;
  const facReason = fac ? (fac.invalidReason || fac.errorReason || fac.errorType || fac.error) : null;
  const facDetail = fac ? (fac.invalidMessage || fac.errorMessage || fac.message || (typeof fac.error === "string" ? fac.error : "")) : "";
  const fallback = fac?._fallback ? fac._fallback : Array.isArray(fac?._tried) ? fac._tried.join(",") : "";
  const own = !!info.ownTest || info.req?.headers?.get?.("x-own-test") === "1";
  return {
    ts: Date.now(), path: String(info.path || ""), transport: transportOf(info.req, info.sig2, info.sig1), stage: info.stage,
    facilitator: fac?._facilitator ? facilitatorName(fac._facilitator) : "none",
    http_status: Number.isInteger(fac?._status) ? fac._status : 0,
    reason: info.reason || reasonCode(facReason, fac && !fac._status ? "facilitator_unreachable" : "unknown"),
    detail: sanitizeDetail(info.detail ?? facDetail),
    x402_version: p ? token(p.x402Version, 4) : "none", scheme: token(acc?.scheme), network: token(acc?.network),
    client: clientFamily(info.req),
    shape: info.stage === "decode" ? decodeProblem(info.raw) : p !== undefined ? shapeFlags(p, info.v, info.rq) : "",
    fallback: sanitizeDetail(fallback).slice(0, 160), own_test: own ? 1 : 0,
  };
}

export async function recordPaymentFailure(db, info) {
  try {
    const r = buildFailure(info);
    if (!db) return r;
    console.log(JSON.stringify({ evt: "x402_failure", ...r }));
    if (!(await init(db))) return r;
    const cols = Object.keys(r);
    await db.prepare("INSERT INTO payment_failures (" + cols.join(",") + ") VALUES (" + cols.map(() => "?").join(",") + ")").bind(...cols.map((c) => r[c])).run();
    if (Math.random() < 0.05) await db.prepare("DELETE FROM payment_failures WHERE ts < ? OR id <= (SELECT MAX(id) FROM payment_failures) - ?").bind(Date.now() - RETENTION_MS, MAX_ROWS).run();
    return r;
  } catch { return null; }
}

export async function paymentFailureStats(db, since) {
  const out = { since, note: "Failed payment attempts recorded since this version (last 30 days, max 2000). Own tests are counted separately.", total: 0, ownTestFailures: 0, byReason: {}, byStage: {}, byFacilitator: {}, byX402Version: {}, byClientType: {}, byEndpoint: {}, lastFailureAt: null };
  if (!db) return out;
  try {
    if (!(await init(db))) return out;
    const r = await db.prepare("SELECT reason, stage, facilitator, x402_version, client, path, own_test, COUNT(*) AS n, MAX(ts) AS last FROM payment_failures WHERE ts >= ? GROUP BY reason, stage, facilitator, x402_version, client, path, own_test").bind(Date.now() - RETENTION_MS).all();
    let last = 0;
    const add = (o, k, n) => { k = Object.keys(o).length >= 30 && !(k in o) ? "other" : k; o[k] = (o[k] || 0) + n; };
    for (const row of r.results || []) {
      const n = Number(row.n) || 0;
      if (Number(row.own_test)) { out.ownTestFailures += n; continue; }
      out.total += n; last = Math.max(last, Number(row.last) || 0);
      add(out.byReason, row.reason, n); add(out.byStage, row.stage, n); add(out.byFacilitator, row.facilitator, n);
      add(out.byX402Version, row.x402_version, n); add(out.byClientType, row.client, n); add(out.byEndpoint, row.path, n);
    }
    if (last) out.lastFailureAt = new Date(last).toISOString();
  } catch {}
  return out;
}
