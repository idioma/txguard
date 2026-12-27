import test from "node:test";
import assert from "node:assert/strict";
import {
  txGuardActionProvider,
  wrapWalletProviderWithTxGuard,
  resolveTxGuardChain,
  TxGuardBlockedError,
  SUPPORTED_CHAINS,
} from "../index.mjs";

function mockWalletProvider({
  address = "0x1111111111111111111111111111111111111111",
  network = { protocolFamily: "evm", networkId: "base-mainnet", chainId: "8453" },
  sendHash = "0xdeadbeef",
} = {}) {
  const sent = [];
  return {
    sent,
    getAddress: () => address,
    getNetwork: () => network,
    sendTransaction: async (tx) => {
      sent.push(tx);
      return sendHash;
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

test("supportsNetwork covers all 12 TxGuard EVM chains + Solana and rejects unsupported networks", () => {
  const provider = txGuardActionProvider();
  assert.equal(SUPPORTED_CHAINS.length, 13);
  for (const chainId of [1, 10, 56, 100, 130, 137, 324, 8453, 42161, 43114, 59144, 534352]) {
    assert.equal(provider.supportsNetwork({ protocolFamily: "evm", chainId }), true);
  }
  assert.equal(provider.supportsNetwork({ protocolFamily: "evm", networkId: "base-mainnet" }), true);
  assert.equal(provider.supportsNetwork({ protocolFamily: "svm", networkId: "solana-mainnet" }), true);
  assert.equal(provider.supportsNetwork({ protocolFamily: "evm", chainId: 99999999, networkId: "unknown" }), false);
  assert.equal(resolveTxGuardChain("base-mainnet"), "base");
});

test("uses free tier endpoints by default and infers chain/from from walletProvider", async () => {
  const { fn, calls } = mockFetch({
    "/v1/verdict": { verdict: "ALLOW", reasonCodes: [], riskScore: 0 },
    "/v1/token-check": { verdict: "ALLOW", reasonCodes: [] },
    "/v1/typed-data-check": { verdict: "BLOCK", reasonCodes: ["PERMIT_UNLIMITED_EOA"] },
    "/v1/address-check": { verdict: "ALLOW", reasonCodes: [] },
    "/v1/guard": { verdict: "ALLOW", reasonCodes: [] },
  });
  const wallet = mockWalletProvider();
  const provider = txGuardActionProvider({ fetchImpl: fn });
  const actions = provider.getActions(wallet);
  assert.equal(actions.length, 6);

  const byName = Object.fromEntries(actions.map((a) => [a.name, a]));

  const preflight = JSON.parse(await byName.txguard_preflight_tx.invoke({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }));
  assert.equal(preflight.tier, "free");
  assert.equal(preflight.endpoint, "/v1/verdict");
  assert.equal(calls[0].body.chain, "base");
  assert.equal(calls[0].body.from, wallet.getAddress());

  const token = JSON.parse(await byName.txguard_check_token.invoke({ token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }));
  assert.equal(token.endpoint, "/v1/token-check");

  const td = JSON.parse(await byName.txguard_check_typed_data.invoke({ typedData: { primaryType: "Permit", domain: {}, message: {} } }));
  assert.equal(td.verdict, "BLOCK");
  assert.equal(td.endpoint, "/v1/typed-data-check");

  const addr = JSON.parse(await byName.txguard_check_address.invoke({ address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }));
  assert.equal(addr.endpoint, "/v1/address-check");

  const guard = JSON.parse(await byName.txguard_wallet_guard.invoke({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", policy: "strict" }));
  assert.equal(guard.endpoint, "/v1/guard");
  assert.equal(calls[4].body.policy, "strict");
});

test("routes to x402 paid forensic endpoints when paidFetch or apiKey is configured", async () => {
  const freeMock = mockFetch({});
  const paidMock = mockFetch({
    "/v1/preflight": { verdict: "ALLOW", reasonCodes: [], riskScore: 2, simulation: { gasUsed: "21000" } },
    "/v1/token-verdict": { verdict: "ALLOW", reasonCodes: [], buyTaxBps: 0, sellTaxBps: 0 },
  });

  const provider = txGuardActionProvider({
    fetchImpl: freeMock.fn,
    paidFetch: paidMock.fn,
    apiKey: "txg_test_key_123",
  });
  const wallet = mockWalletProvider();

  const res1 = await provider.preflightTx(wallet, { to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" });
  assert.equal(res1.tier, "paid");
  assert.equal(res1.endpoint, "/v1/preflight");
  assert.equal(paidMock.calls[0].headers["X-TxGuard-Key"], "txg_test_key_123");
  assert.equal(freeMock.calls.length, 0);

  // Explicit detailed: false forces free tier even when paidFetch is configured
  const resFree = await provider.checkToken(wallet, {
    token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    detailed: false,
  });
  assert.equal(resFree.tier, "free");
  assert.equal(resFree.endpoint, "/v1/token-check");
  assert.equal(freeMock.calls.length, 1);
});

test("txguard_safe_send_transaction blocks malicious tx and broadcasts safe tx", async () => {
  const { fn } = mockFetch({
    "/v1/verdict": (body) =>
      body.to === "0xbad0000000000000000000000000000000000bad"
        ? { verdict: "BLOCK", reasonCodes: ["APPROVAL_TO_EOA"], remediation: "Do not approve an EOA." }
        : { verdict: "ALLOW", reasonCodes: [] },
  });

  const wallet = mockWalletProvider();
  const provider = txGuardActionProvider({ fetchImpl: fn });

  const blocked = await provider.safeSendTransaction(wallet, {
    to: "0xbad0000000000000000000000000000000000bad",
    data: "0x095ea7b3",
  });
  assert.equal(blocked.sent, false);
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.verdict, "BLOCK");
  assert.equal(wallet.sent.length, 0);

  const allowed = await provider.safeSendTransaction(wallet, {
    to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    data: "0x",
    value: "0",
  });
  assert.equal(allowed.sent, true);
  assert.equal(allowed.blocked, false);
  assert.equal(allowed.txHash, "0xdeadbeef");
  assert.equal(wallet.sent.length, 1);
});

test("wrapWalletProviderWithTxGuard intercepts sendTransaction and throws TxGuardBlockedError on BLOCK/WARN", async () => {
  let nextVerdict = "BLOCK";
  const { fn } = mockFetch({
    "/v1/verdict": () => ({ verdict: nextVerdict, reasonCodes: [nextVerdict === "ALLOW" ? "OK" : "HIGH_RISK"] }),
  });

  const rawWallet = mockWalletProvider();
  const guarded = wrapWalletProviderWithTxGuard(rawWallet, { fetchImpl: fn, blockOnWarn: true });

  await assert.rejects(
    () => guarded.sendTransaction({ to: "0xbad0000000000000000000000000000000000bad", data: "0x" }),
    (err) => err instanceof TxGuardBlockedError && err.verdict === "BLOCK",
  );
  assert.equal(rawWallet.sent.length, 0);

  nextVerdict = "WARN";
  await assert.rejects(
    () => guarded.sendTransaction({ to: "0xwarn000000000000000000000000000000000000", data: "0x" }),
    (err) => err instanceof TxGuardBlockedError && err.verdict === "WARN",
  );
  assert.equal(rawWallet.sent.length, 0);

  nextVerdict = "ALLOW";
  const hash = await guarded.sendTransaction({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: "0x" });
  assert.equal(hash, "0xdeadbeef");
  assert.equal(rawWallet.sent.length, 1);
});

test("live API smoke test: free /v1/token-check on Base USDC returns ALLOW", async () => {
  const provider = txGuardActionProvider();
  const wallet = mockWalletProvider();
  const res = await provider.checkToken(wallet, {
    chain: "base",
    token: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  });
  assert.equal(res.tier, "free");
  assert.equal(res.verdict, "ALLOW");
});
