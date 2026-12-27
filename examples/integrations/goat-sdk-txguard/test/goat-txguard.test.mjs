import test from "node:test";
import assert from "node:assert/strict";
import {
  txguard,
  guardGoatWalletClient,
  resolveGoatChain,
  TxGuardBlockedError,
  SUPPORTED_CHAINS,
} from "../index.mjs";

function mockGoatWallet({
  address = "0x2222222222222222222222222222222222222222",
  chain = { type: "evm", id: 8453 },
} = {}) {
  const sent = [];
  return {
    sent,
    getAddress: () => address,
    getChain: () => chain,
    sendTransaction: async (tx) => {
      sent.push(tx);
      return { hash: "0xabcdef1234" };
    },
  };
}

function mockFetch(responses) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const parsedUrl = new URL(url);
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push({ path: parsedUrl.pathname, headers: init.headers || {}, body });
    const handler = responses[parsedUrl.pathname];
    const payload = typeof handler === "function" ? handler(body, init.headers || {}) : handler;
    return {
      ok: true,
      status: 200,
      json: async () => payload || { verdict: "ALLOW", reasonCodes: [] },
    };
  };
  return { fn, calls };
}

test("supportsChain covers all 12 TxGuard EVM chains + Solana and rejects unsupported chains", () => {
  const plugin = txguard();
  assert.equal(SUPPORTED_CHAINS.length, 13);
  for (const id of [1, 10, 56, 100, 130, 137, 324, 8453, 42161, 43114, 59144, 534352]) {
    assert.equal(plugin.supportsChain({ type: "evm", id }), true);
  }
  assert.equal(plugin.supportsChain({ type: "solana" }), true);
  assert.equal(plugin.supportsChain({ type: "evm", id: 77777777 }), false);
  assert.equal(plugin.supportsChain({ type: "aptos" }), false);
  assert.equal(resolveGoatChain({ type: "evm", id: 8453 }), "base");
});

test("uses free tier endpoints by default and infers chain/from from GOAT walletClient", async () => {
  const { fn, calls } = mockFetch({
    "/v1/verdict": { verdict: "ALLOW", reasonCodes: [] },
    "/v1/token-check": { verdict: "ALLOW", reasonCodes: [] },
    "/v1/typed-data-check": { verdict: "BLOCK", reasonCodes: ["SEAPORT_ZERO_CONSIDERATION"] },
    "/v1/address-check": { verdict: "ALLOW", reasonCodes: [] },
    "/v1/guard": { verdict: "ALLOW", reasonCodes: [] },
  });
  const wallet = mockGoatWallet();
  const plugin = txguard({ fetchImpl: fn });
  const tools = plugin.getTools(wallet);
  assert.equal(tools.length, 6);

  const byName = Object.fromEntries(tools.map((t) => [t.name, t]));

  const p = await byName.txguard_preflight_transaction.execute({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  assert.equal(p.tier, "free");
  assert.equal(p.endpoint, "/v1/verdict");
  assert.equal(calls[0].body.chain, "base");
  assert.equal(calls[0].body.from, wallet.getAddress());

  const tk = await byName.txguard_check_token.execute({ token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  assert.equal(tk.endpoint, "/v1/token-check");

  const td = await byName.txguard_check_typed_data.execute({ typedData: { primaryType: "OrderComponents", domain: {}, message: {} } });
  assert.equal(td.verdict, "BLOCK");
  assert.equal(td.endpoint, "/v1/typed-data-check");

  const addr = await byName.txguard_check_address.execute({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  assert.equal(addr.endpoint, "/v1/address-check");

  const g = await byName.txguard_wallet_guard.execute({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", policy: "strict" });
  assert.equal(g.endpoint, "/v1/guard");
  assert.equal(calls[4].body.policy, "strict");
});

test("uses x402 paid forensic endpoints when paidFetch or apiKey is configured", async () => {
  const freeMock = mockFetch({});
  const paidMock = mockFetch({
    "/v1/preflight": { verdict: "ALLOW", reasonCodes: [], riskScore: 1 },
    "/v1/guard-report": { verdict: "ALLOW", reasonCodes: [] },
  });

  const plugin = txguard({
    fetchImpl: freeMock.fn,
    paidFetch: paidMock.fn,
    apiKey: "txg_goat_pass_456",
  });
  const wallet = mockGoatWallet();

  const res = await plugin.preflightTransaction(wallet, { to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  assert.equal(res.tier, "paid");
  assert.equal(res.endpoint, "/v1/preflight");
  assert.equal(paidMock.calls[0].headers["X-TxGuard-Key"], "txg_goat_pass_456");
  assert.equal(freeMock.calls.length, 0);

  const freeOverride = await plugin.preflightTransaction(wallet, {
    to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    detailed: false,
  });
  assert.equal(freeOverride.tier, "free");
  assert.equal(freeOverride.endpoint, "/v1/verdict");
  assert.equal(freeMock.calls.length, 1);
});

test("txguard_guard_send_transaction blocks malicious tx and sends safe tx", async () => {
  const { fn } = mockFetch({
    "/v1/verdict": (body) =>
      body.to === "0xbad0000000000000000000000000000000000bad"
        ? { verdict: "BLOCK", reasonCodes: ["DRAINER_CALL"] }
        : { verdict: "ALLOW", reasonCodes: [] },
  });

  const wallet = mockGoatWallet();
  const plugin = txguard({ fetchImpl: fn });

  const blocked = await plugin.guardSendTransaction(wallet, {
    to: "0xbad0000000000000000000000000000000000bad",
    data: "0x",
  });
  assert.equal(blocked.sent, false);
  assert.equal(blocked.blocked, true);
  assert.equal(wallet.sent.length, 0);

  const sent = await plugin.guardSendTransaction(wallet, {
    to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    data: "0x",
  });
  assert.equal(sent.sent, true);
  assert.equal(sent.hash, "0xabcdef1234");
  assert.equal(wallet.sent.length, 1);
});

test("guardGoatWalletClient intercepts sendTransaction across all GOAT plugins", async () => {
  let verdict = "BLOCK";
  const { fn } = mockFetch({
    "/v1/verdict": () => ({ verdict, reasonCodes: [verdict] }),
  });

  const rawWallet = mockGoatWallet();
  const safeWallet = guardGoatWalletClient(rawWallet, { fetchImpl: fn, blockOnWarn: true });

  await assert.rejects(
    () => safeWallet.sendTransaction({ to: "0xbad0000000000000000000000000000000000bad" }),
    (err) => err instanceof TxGuardBlockedError && err.verdict === "BLOCK",
  );
  assert.equal(rawWallet.sent.length, 0);

  verdict = "ALLOW";
  const receipt = await safeWallet.sendTransaction({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  assert.equal(receipt.hash, "0xabcdef1234");
  assert.equal(rawWallet.sent.length, 1);
});

test("live API smoke test: free /v1/token-check on Base USDC returns ALLOW", async () => {
  const plugin = txguard();
  const wallet = mockGoatWallet();
  const res = await plugin.checkToken(wallet, {
    chain: "base",
    token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  });
  assert.equal(res.tier, "free");
  assert.equal(res.verdict, "ALLOW");
});
