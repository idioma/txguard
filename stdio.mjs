// Lightweight stdio JSON-RPC MCP bridge for TxGuard (forwards to remote Streamable HTTP MCP endpoint).
// Optional payments are disabled unless the user configures TXGUARD_API_KEY or TXGUARD_PRIVATE_KEY.
import { createInterface } from "node:readline";
import { readFileSync, writeFileSync, renameSync, existsSync, chmodSync } from "node:fs";
import { createTxGuardX402, TXGUARD_MCP_PAID_PATHS, assertSecureTxGuardUrl, isCreditExhausted } from "./sdk/txguard.mjs";

const PKG = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));
export const VERSION = PKG.version;

if (process.argv.includes("--version") || process.argv.includes("-v")) {
  process.stdout.write(VERSION + "\n");
  process.exit(0);
}

const MCP_URL = process.env.TXGUARD_MCP_URL || "https://txguard.aiutino-sfida.workers.dev/mcp";
const CREDIT_FILE = process.env.TXGUARD_CREDIT_FILE || "";
const AUTO = (process.env.TXGUARD_AUTO_PREPAID || "").trim().toLowerCase();

let apiKey = (process.env.TXGUARD_API_KEY || "").trim();
let payments = null;
let configError = null;

function saveKey(key) {
  apiKey = key;
  if (!CREDIT_FILE) return;
  const tmp = CREDIT_FILE + "." + process.pid + ".tmp";
  writeFileSync(tmp, JSON.stringify({ apiKey: key, mcpUrl: MCP_URL }), { mode: 0o600 });
  chmodSync(tmp, 0o600);
  renameSync(tmp, CREDIT_FILE);
}

try {
  if (AUTO && AUTO !== "starter" && AUTO !== "false" && AUTO !== "0") throw new Error('TXGUARD_AUTO_PREPAID must be "starter" or unset');
  if (!apiKey && CREDIT_FILE && existsSync(CREDIT_FILE)) {
    const saved = JSON.parse(readFileSync(CREDIT_FILE, "utf8"));
    if (saved.mcpUrl !== MCP_URL || !/^txg_[0-9a-f]{32}$/.test(saved.apiKey || "")) throw new Error("TXGUARD_CREDIT_FILE does not contain a valid key for this TxGuard MCP endpoint");
    apiKey = saved.apiKey;
  }
  const pk = (process.env.TXGUARD_PRIVATE_KEY || "").trim();
  if (apiKey || pk) assertSecureTxGuardUrl(MCP_URL);
  if (pk) {
    const { privateKeyToAccount } = await import("viem/accounts");
    let signer;
    try { signer = privateKeyToAccount(pk.startsWith("0x") ? pk : "0x" + pk); }
    catch { throw new Error("TXGUARD_PRIVATE_KEY is not a valid private key"); }
    const u = new URL(MCP_URL);
    if (!u.pathname.endsWith("/mcp") || u.search || u.hash) throw new Error("Automatic payments require TXGUARD_MCP_URL to end in /mcp");
    payments = createTxGuardX402({
      signer,
      baseUrl: MCP_URL.replace(/\/mcp$/, ""),
      fetchImpl: (...args) => fetch(...args),
      maxPerCallUsdc: process.env.TXGUARD_MAX_PER_CALL_USDC || "0.10",
      maxTotalUsdc: process.env.TXGUARD_MAX_TOTAL_USDC || "1.00",
      payTo: process.env.TXGUARD_PAY_TO || null,
    });
  }
  if (AUTO === "starter" && !payments) throw new Error("TXGUARD_AUTO_PREPAID=starter requires TXGUARD_PRIVATE_KEY");
} catch (e) {
  configError = String(e?.message || e);
  process.stderr.write("TxGuard: " + configError + "\n");
}

async function forward(req, key = null) {
  const headers = { "content-type": "application/json", accept: "application/json", "x-txguard-bridge-version": VERSION };
  if (key) headers["x-txguard-key"] = key;
  const res = await fetch(MCP_URL, {
    method: "POST",
    headers,
    body: JSON.stringify(req),
    signal: AbortSignal.timeout(30000),
    ...(key || req?.params?._meta?.["x402/payment"] ? { redirect: "error" } : {}),
  });
  if (res.status === 202 || res.status === 204) return null;
  return await res.text();
}

function parse(text) {
  if (text === null) return null;
  try { return JSON.parse(text); } catch { return null; }
}
function challenge(data) {
  const r = data?.result;
  if (!r?.isError) return null;
  const c = r._meta?.["x402/payment-required"];
  return c && c.x402Version === 2 ? c : null;
}
function failure(data, message) {
  const r = data?.result;
  return JSON.stringify({
    ...data,
    result: {
      ...(r || {}),
      isError: true,
      content: [...(Array.isArray(r?.content) ? r.content : []), { type: "text", text: "TxGuard local payment bridge: " + message }],
    },
  });
}
function rpcWithPayment(req, payment) {
  return { ...req, params: { ...req.params, _meta: { ...(req.params?._meta || {}), "x402/payment": payment } } };
}

let purchaseBlocked = false;
let sequence = 0;

async function buyStarter(previousError = "") {
  if (purchaseBlocked) throw new Error("Automatic Starter Pass purchases stopped after an uncertain purchase. Check the previous result before restarting.");
  const args = { label: "txguard-mcp" };
  if (apiKey && /^insufficient credits/i.test(previousError)) args.existingKey = apiKey;
  const req = { jsonrpc: "2.0", id: "txguard-bridge-purchase-" + (++sequence), method: "tools/call", params: { name: "starter_pass", arguments: args } };
  const initial = parse(await forward(req));
  const c = challenge(initial);
  if (!c) throw new Error("Could not obtain a Starter Pass payment challenge; nothing was purchased.");
  const payment = await payments.createPayment(c, "/v1/starter-pass");
  let result;
  try {
    result = parse(await forward(rpcWithPayment(req, payment)));
  } catch {
    purchaseBlocked = true;
    throw new Error("Starter Pass purchase outcome is unknown; automatic purchases stopped to avoid paying twice.");
  }
  const pass = result?.result?.structuredContent;
  if (result?.result?.isError || !pass?.apiKey) {
    const err = pass?.error || result?.error?.message || "Starter Pass purchase failed";
    if (!challenge(initial) || (pass?.billing?.settlement?.success) || (pass && pass.ok === false) || !challenge(result)) purchaseBlocked = true;
    throw new Error("Starter Pass purchase failed: " + err);
  }
  try { saveKey(pass.apiKey); }
  catch {
    purchaseBlocked = true;
    apiKey = pass.apiKey;
    process.stderr.write("TxGuard: purchased Starter Pass could not be saved to TXGUARD_CREDIT_FILE; it remains available in this session.\n");
  }
  return pass;
}

async function handle(req) {
  const name = req?.method === "tools/call" ? req.params?.name : null;
  const path = name && Object.prototype.hasOwnProperty.call(TXGUARD_MCP_PAID_PATHS, name) ? TXGUARD_MCP_PAID_PATHS[name] : null;
  const args = req?.params?.arguments || {};
  const explicit = Boolean(args.x402_payment || args.txguard_key || req?.params?._meta?.["x402/payment"]);
  const purchase = name === "starter_pass" || name === "credit_pass";

  if (configError && (path || name === "credit_balance")) {
    return JSON.stringify({ jsonrpc: "2.0", id: req.id ?? null, result: { isError: true, content: [{ type: "text", text: "TxGuard configuration error: " + configError }] } });
  }
  if (name === "credit_balance" && apiKey && !args.key && !args.txguard_key) return await forward(req, apiKey);
  if (!path || explicit) return await forward(req);

  try {
    if (!purchase && !apiKey && AUTO === "starter") await buyStarter();
    const usedKey = !purchase ? apiKey : null;
    const initialText = await forward(req, usedKey);
    const initial = parse(initialText);
    const c = challenge(initial);
    if (!c) {
      rememberPurchased(name, initial);
      return initialText;
    }
    if (!payments) return initialText;

    if (usedKey) {
      const err = c.error || initial.result?.structuredContent?.error || "";
      if (AUTO === "starter" && isCreditExhausted(err)) {
        await buyStarter(err);
        return await forward(req, apiKey);
      }
      return failure(initial, "The configured Credit Pass could not pay for this report. No wallet payment was made. Top up the pass or remove TXGUARD_API_KEY to pay per call.");
    }

    const payment = await payments.createPayment(c, path);
    let paidText;
    try {
      paidText = await forward(rpcWithPayment(req, payment));
    } catch {
      return failure(initial, "The paid request did not return a response. Its outcome is unknown; the bridge did not retry. Check the wallet or credit balance before calling again.");
    }
    rememberPurchased(name, parse(paidText));
    return paidText;
  } catch (e) {
    return JSON.stringify({ jsonrpc: "2.0", id: req.id ?? null, result: { isError: true, content: [{ type: "text", text: "TxGuard local payment bridge: " + String(e?.message || e) }] } });
  }
}

function rememberPurchased(name, data) {
  if (name !== "starter_pass" && name !== "credit_pass") return;
  const pass = data?.result?.structuredContent;
  if (!data?.result?.isError && pass?.apiKey) {
    try { saveKey(pass.apiKey); }
    catch { process.stderr.write("TxGuard: could not persist the purchased Credit Pass; save the key returned by the tool.\n"); }
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
let paymentQueue = Promise.resolve();

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try { req = JSON.parse(trimmed); } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
    return;
  }
  if (req.method && req.method.startsWith("notifications/")) return;
  try {
    let text;
    const name = req?.method === "tools/call" ? req.params?.name : null;
    if (name && Object.prototype.hasOwnProperty.call(TXGUARD_MCP_PAID_PATHS, name)) {
      // Serialize paid calls so prepaid purchases and credit debits do not race.
      const run = paymentQueue.then(() => handle(req));
      paymentQueue = run.catch(() => {});
      text = await run;
    } else {
      text = await handle(req);
    }
    if (text !== null && text.trim()) { try { process.stdout.write(JSON.stringify(JSON.parse(text)) + "\n"); } catch { process.stdout.write(text.trim().replace(/\s+/g, " ") + "\n"); } }
  } catch (e) {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32603, message: String(e.message || e) } }) + "\n");
  }
});
