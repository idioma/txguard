import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { privateKeyToAccount, generatePrivateKey } from "viem/accounts";
import { verifyTypedData } from "viem";
import worker from "../src/index.js";
import { TxGuardClient, createTxGuardX402 } from "../sdk/txguard.mjs";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const KEY = "txg_" + "a".repeat(32);

function environment() {
  const map = new Map();
  return {
    PAY_TO, map,
    TXGUARD_KV: {
      async get(k) { const v = map.get(k); return v === undefined ? null : v; },
      async put(k, v) { map.set(k, v); },
      async delete(k) { map.delete(k); },
    },
    ASSETS: { async fetch(req) {
      const p = path.join(ROOT, "public", new URL(req.url).pathname);
      return fs.existsSync(p) && fs.statSync(p).isFile() ? new Response(fs.readFileSync(p)) : new Response("not found", { status: 404 });
    } },
  };
}
function addCredits(env, credits, key = KEY) {
  env.map.set("cred:" + key, JSON.stringify({ credits, totalPurchased: credits, totalSpent: 0, expiresAt: new Date(Date.now() + 86400000).toISOString() }));
}
async function fixture(fn) {
  const env = environment();
  const original = globalThis.fetch;
  const state = { env, settled: [] };
  globalThis.fetch = async (url, opts = {}) => {
    const u = String(url instanceof Request ? url.url : url);
    if (u.startsWith("https://facilitator.payai.network/")) {
      const b = JSON.parse(opts.body);
      const auth = b.paymentPayload?.payload?.authorization;
      if (!auth) return Response.json({ isValid: false, invalidReason: "missing authorization" });
      const ok = await verifyTypedData({
        address: auth.from,
        domain: { name: "USD Coin", version: "2", chainId: 8453, verifyingContract: b.paymentRequirements.asset },
        types: { TransferWithAuthorization: [
          { name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" },
          { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" },
        ] },
        primaryType: "TransferWithAuthorization",
        message: { ...auth, value: BigInt(auth.value), validAfter: BigInt(auth.validAfter), validBefore: BigInt(auth.validBefore) },
        signature: b.paymentPayload.payload.signature,
      });
      if (!ok) return Response.json({ isValid: false, invalidReason: "bad_signature" });
      if (u.endsWith("/verify")) return Response.json({ isValid: true, payer: auth.from });
      if (u.endsWith("/settle")) {
        state.settled.push({ amount: b.paymentRequirements.amount, resource: b.paymentPayload?.resource?.url });
        return Response.json({ success: true, transaction: "0x" + "1".repeat(64), network: "eip155:8453", payer: auth.from });
      }
    }
    try {
      const b = opts.body ? JSON.parse(opts.body) : null;
      const reply = (x) => ({ jsonrpc: "2.0", id: x.id, result: x.method === "eth_getCode" ? "0x" : x.method === "eth_blockNumber" ? "0x100" : x.method === "eth_getBalance" ? "0x0" : "0x" + "0".repeat(64) });
      if (Array.isArray(b)) return Response.json(b.map(reply));
      if (b && b.method) return Response.json(reply(b));
    } catch {}
    return Response.json({}, { status: 503 });
  };
  state.fetch = async (url, init) => worker.fetch(new Request(String(url), init), env, { waitUntil() {} });
  try { await fn(state); } finally { globalThis.fetch = original; }
}
async function mcp(env, name, args = {}, meta) {
  const r = await worker.fetch(new Request(ORIGIN + "/mcp", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args, ...(meta ? { _meta: meta } : {}) } }),
  }), env, { waitUntil() {} });
  return r.json();
}

test("v2.48.0 MCP starter_pass issues 12 credits and reports advertise prepaid options", async () => {
  await fixture(async ({ env, settled }) => {
    const unpaid = await mcp(env, "starter_pass", { label: "mcp" });
    assert.equal(unpaid.result.isError, true);
    const challenge = unpaid.result._meta["x402/payment-required"];
    assert.equal(challenge.accepts[0].amount, "100000");
    const report = await mcp(env, "token_verdict", {});
    assert.equal(report.result.structuredContent.prepaidOptions.starterPass.mcpTool, "starter_pass");
    const x = createTxGuardX402({ signer: privateKeyToAccount(generatePrivateKey()) });
    const payment = await x.createPayment(challenge, "/v1/starter-pass");
    const paid = await mcp(env, "starter_pass", { label: "mcp" }, { "x402/payment": payment });
    assert.equal(paid.result.isError, undefined, JSON.stringify(paid));
    assert.equal(paid.result.structuredContent.credits, 12);
    assert.equal(settled.length, 1);
    const list = await worker.fetch(new Request(ORIGIN + "/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) }), env, { waitUntil() {} }).then(r => r.json());
    const card = JSON.parse(fs.readFileSync(path.join(ROOT, "public/.well-known/mcp/server-card.json"), "utf8"));
    assert.deepEqual(card.tools.map(t => t.name), list.result.tools.map(t => t.name));
  });
});

test("v2.48.0 built-in x402 enforces recipient, asset and spending limits", async () => {
  await fixture(async (s) => {
    const account = privateKeyToAccount(generatePrivateKey());
    const client = new TxGuardClient({ signer: account, fetchImpl: s.fetch, paymentLimits: { maxPerCallUsdc: "0.10", maxTotalUsdc: "0.20" } });
    const pass = await client.buyStarterPass({ label: "sdk" });
    assert.equal(pass.credits, 12);
    assert.equal(client.apiKey, pass.apiKey);
    const top = await client.buyStarterPass({ existingKey: pass.apiKey });
    assert.equal(top.credits, 24);
    await assert.rejects(() => client.buyStarterPass(), /maxTotalUsdc/);
    await assert.rejects(() => client.buyCreditPass(), /maxPerCallUsdc/);
    assert.equal(s.settled.length, 2);
    assert.equal(client.getSpending().authorizedUsdc, "0.2");

    const r = await s.fetch(ORIGIN + "/v1/address-screen", { method: "POST", body: JSON.stringify({ address: "0x2222222222222222222222222222222222222222" }) });
    assert.equal(r.status, 402);
    const base = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString());
    let signed = 0;
    const signer = { address: account.address, async signTypedData(t) { signed++; return account.signTypedData(t); } };
    const x = createTxGuardX402({ signer });
    for (const change of [
      { payTo: "0x1111111111111111111111111111111111111111" },
      { asset: "0x1111111111111111111111111111111111111111" },
      { network: "eip155:1" },
      { amount: "-1" },
    ]) {
      const c = structuredClone(base);
      Object.assign(c.accepts[0], change);
      await assert.rejects(() => x.createPayment(c, "/v1/address-screen"));
    }
    await assert.rejects(() => x.createPayment(base, "/v1/preflight"), /different resource/);
    assert.equal(signed, 0);
    assert.throws(() => createTxGuardX402({ signer, baseUrl: "https://self-hosted.example" }), /explicit payTo/);

    const provider = {
      async request({ method, params }) {
        if (method === "eth_requestAccounts") return [account.address];
        assert.equal(method, "eth_signTypedData_v4");
        const t = JSON.parse(params[1]);
        delete t.types.EIP712Domain;
        return account.signTypedData({ ...t, message: { ...t.message, value: BigInt(t.message.value), validAfter: BigInt(t.message.validAfter), validBefore: BigInt(t.message.validBefore) } });
      },
    };
    const direct = new TxGuardClient({ signer: provider, fetchImpl: s.fetch });
    const paid = await direct.x402.fetch(ORIGIN + "/v1/address-screen", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ address: "0x2222222222222222222222222222222222222222" }) });
    const body = await paid.json();
    assert.equal(paid.status, 200, JSON.stringify(body));
    assert.equal(body.billing.method, "x402");

    const credit = await client.escalate({ upgrade: { endpoint: ORIGIN + "/v1/address-screen" } }, { address: "0x2222222222222222222222222222222222222222" });
    assert.equal(credit.billing.method, "credit-pass");
    assert.equal(credit.billing.creditsRemaining, 23);
  });
});

test("v2.48.0 concurrent SDK calls share one Starter Pass and renew when exhausted", async () => {
  await fixture(async (s) => {
    const fetchImpl = async (url, init = {}) => {
      const p = new URL(url).pathname;
      if (p === "/v1/token-check") return Response.json({ verdict: "WARN", riskScore: 50, upgrade: { endpoint: ORIGIN + "/v1/address-screen" } });
      return s.fetch(url, init);
    };
    const saved = [];
    const c = new TxGuardClient({ signer: privateKeyToAccount(generatePrivateKey()), fetchImpl, prepaid: "starter", onCreditPass: p => saved.push(p.apiKey) });
    const use = () => c.escalate({ upgrade: { endpoint: ORIGIN + "/v1/address-screen" } }, { address: "0x2222222222222222222222222222222222222222" });
    const all = await Promise.all([use(), use(), use()]);
    assert.equal(s.settled.length, 1);
    assert.equal(saved.length, 1);
    assert.ok(all.every(r => r.billing.method === "credit-pass"));

    const rec = JSON.parse(s.env.map.get("cred:" + c.apiKey));
    rec.credits = 0;
    s.env.map.set("cred:" + c.apiKey, JSON.stringify(rec));
    const firstKey = c.apiKey;
    const renewed = await use();
    assert.equal(renewed.billing.creditsRemaining, 11);
    assert.equal(c.apiKey, firstKey);
    assert.equal(s.settled.length, 2);
    await assert.rejects(() => c.escalate({ upgrade: { endpoint: "https://other.example/v1/address-screen" } }, {}), /different endpoint/);
  });
});

const pyCode = [
"import sys",
"sys.path.insert(0, 'sdk')",
"from txguard import TxGuardClient",
"key = 'txg_' + 'b' * 32",
"c = TxGuardClient(api_key=key)",
"calls = []",
"def post(path, body, headers=None):",
"    calls.append({'path': path, 'headers': headers or {}})",
"    if path == '/v1/token-check':",
"        return {'verdict': 'BLOCK', 'upgrade': {'endpoint': c.base_url + '/v1/token-verdict'}}",
"    return {'verdict': 'BLOCK'}",
"c._post = post",
"c.token_verdict('0x1')",
"c.preflight_report({})",
"c.guard_and_escalate({'token': '0x1'}, kind='token')",
"c.escalate_report({'upgrade': {'endpoint': c.base_url + '/v1/token-verdict'}}, {})",
"paid_calls = [x for x in calls if x['path'] != '/v1/token-check']",
"assert len(paid_calls) == 4, calls",
"for call in paid_calls:",
"    assert call['headers'].get('X-TxGuard-Key') == key, call",
"try:",
"    c.escalate_report({'upgrade': {'endpoint': 'https://other.example/v1/token-verdict'}}, {})",
"    raise AssertionError('foreign endpoint accepted')",
"except ValueError:",
"    pass",
"bought = []",
"def buyer(url, body, headers):",
"    bought.append({'url': url, 'headers': headers})",
"    return {'apiKey': 'txg_' + 'c' * 32}",
"c.buy_starter_pass(label='py', paid_post=buyer)",
"assert bought[0]['headers'] == {}",
"assert c.api_key == 'txg_' + 'c' * 32",
"c.token_verdict('0x1', payment='signed')",
"assert calls[-1]['headers'] == {'PAYMENT-SIGNATURE': 'signed'}",
"print('ok')",
].join("\n");

test("v2.48.0 Python SDK uses prepaid credits for reports and escalation", () => {
  assert.equal(execFileSync("python3", ["-c", pyCode], { cwd: ROOT, encoding: "utf8" }).trim(), "ok");
});

async function bridge(s, extraEnv, messages) {
  const received = [];
  let origin;
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", c => body += c);
    req.on("end", async () => {
      try {
        received.push({ msg: JSON.parse(body), key: req.headers["x-txguard-key"] || null });
        const r = await worker.fetch(new Request(origin + "/mcp", {
          method: "POST",
          headers: { "content-type": "application/json", ...(req.headers["x-txguard-key"] ? { "x-txguard-key": req.headers["x-txguard-key"] } : {}) },
          body,
        }), s.env, { waitUntil() {} });
        res.writeHead(r.status, { "content-type": "application/json" });
        res.end(await r.text());
      } catch (e) { res.writeHead(500); res.end(String(e)); }
    });
  });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  origin = "http://127.0.0.1:" + server.address().port;
  // Each test invocation uses a new local port; rebind the saved test fixture to it.
  if (extraEnv.TXGUARD_CREDIT_FILE && fs.existsSync(extraEnv.TXGUARD_CREDIT_FILE)) {
    const saved = JSON.parse(fs.readFileSync(extraEnv.TXGUARD_CREDIT_FILE, "utf8"));
    saved.mcpUrl = origin + "/mcp";
    fs.writeFileSync(extraEnv.TXGUARD_CREDIT_FILE, JSON.stringify(saved), { mode: 0o600 });
  }
  const clean = { ...process.env };
  for (const k of Object.keys(clean)) if (k.startsWith("TXGUARD_")) delete clean[k];
  const child = spawn(process.execPath, [path.join(ROOT, "stdio.mjs")], {
    env: { ...clean, TXGUARD_MCP_URL: origin + "/mcp", ...extraEnv },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "", err = "";
  child.stdout.on("data", c => out += c);
  child.stderr.on("data", c => err += c);
  for (const m of messages) child.stdin.write(JSON.stringify(m) + "\n");
  child.stdin.end();
  await new Promise(r => child.on("close", r));
  server.close();
  return { received, responses: out.trim().split("\n").filter(Boolean).map(l => JSON.parse(l)).sort((a, b) => a.id - b.id), err };
}
const call = (id, name, args = {}) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });

test("v2.48.0 stdio bridge forwards prepaid credentials as a header", async () => {
  await fixture(async s => {
    addCredits(s.env, 5);
    const r = await bridge(s, { TXGUARD_API_KEY: KEY }, [call(1, "credit_balance"), call(2, "starter_pass"), call(3, "address_screen", { address: "0x2222222222222222222222222222222222222222" })]);
    assert.equal(r.responses[0].result.structuredContent.credits, 5, JSON.stringify(r));
    assert.equal(r.received.find(x => x.msg.id === 1).key, KEY);
    assert.equal(r.received.find(x => x.msg.id === 2).key, null);
    assert.equal(r.responses[2].result.structuredContent.billing.creditsRemaining, 4, JSON.stringify(r));
    const free = await bridge(s, {}, [call(1, "starter_pass")]);
    assert.equal(free.responses[0].result.isError, true);
    assert.equal(s.settled.length, 0);
  });
});

test("v2.48.0 stdio bridge signs limited wallet payments and persists a purchased pass", async () => {
  await fixture(async s => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "txguard-bridge-"));
    const file = path.join(dir, "credits.json");
    const pk = generatePrivateKey();
    try {
      const r = await bridge(s, {
        TXGUARD_PRIVATE_KEY: pk, TXGUARD_PAY_TO: PAY_TO, TXGUARD_CREDIT_FILE: file,
        TXGUARD_MAX_PER_CALL_USDC: "0.10", TXGUARD_MAX_TOTAL_USDC: "0.10",
      }, [call(1, "starter_pass", { label: "bridge" }), call(2, "starter_pass"), call(3, "credit_pass")]);
      assert.equal(r.responses[0].result.structuredContent?.credits, 12, JSON.stringify(r));
      assert.equal(r.responses[1].result.isError, true);
      assert.match(JSON.stringify(r.responses[1]), /maxTotalUsdc/);
      assert.match(JSON.stringify(r.responses[2]), /maxPerCallUsdc/);
      assert.equal(s.settled.length, 1);
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
      assert.equal(JSON.stringify(r).includes(pk.slice(2)), false);
      const auto = await bridge(s, {
        TXGUARD_PRIVATE_KEY: pk, TXGUARD_PAY_TO: PAY_TO, TXGUARD_CREDIT_FILE: file, TXGUARD_AUTO_PREPAID: "starter",
      }, [call(1, "address_screen", { address: "0x2222222222222222222222222222222222222222" })]);
      assert.equal(auto.responses[0].result.structuredContent?.billing?.creditsRemaining, 11, JSON.stringify(auto));
      assert.equal(s.settled.length, 1);
      const again = await bridge(s, { TXGUARD_CREDIT_FILE: file }, [call(1, "credit_balance")]);
      assert.equal(again.responses[0].result.structuredContent.credits, 11);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

test("v2.48.0 payment snippets, SDK copies and policy pages are consistent", async () => {
  const files = ["README.md", "public/docs.html", "public/try.html", "public/x402-guide.html", "public/skill.md", "public/index.html", "src/index.js", "examples/credit-pass-quickstart.mjs",
    "examples/integrations/coinbase-agentkit-txguard/README.md", "examples/integrations/goat-sdk-txguard/README.md"];
  for (const f of files) {
    const s = fs.readFileSync(path.join(ROOT, f), "utf8");
    assert.equal(/import\s*\{[^}]*ExactEvmScheme[^}]*\}\s*from\s*(?:&quot;|["'])@x402\/fetch/.test(s), false, f);
    assert.equal(/wrapFetchWithPayment\(\s*fetch\s*,\s*new ExactEvmScheme/.test(s), false, f);
  }
  for (const f of ["txguard.mjs", "txguard.py", "txguard.d.ts"]) {
    assert.equal(fs.readFileSync(path.join(ROOT, "sdk", f), "utf8"), fs.readFileSync(path.join(ROOT, "public/sdk", f), "utf8"), f);
  }
  const env = environment();
  for (const p of ["/terms", "/privacy"]) {
    const r = await worker.fetch(new Request(ORIGIN + p), env, { waitUntil() {} });
    assert.equal(r.status, 200);
    assert.match(await r.text(), /github.com\/idioma/);
  }
  assert.equal(JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).license, "MIT");
});
