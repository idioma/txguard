// Drop-in pre-sign guard wrappers for viem / EVM & x402 agents using TxGuard.
import { TxGuardClient, guardViemClient, guardX402Fetch } from "../sdk/txguard.mjs";

// Recommended (v2.26+): 1-line Proxy wrapper around any viem WalletClient.
// Pass @x402/fetch wrapFetchWithPayment as paidFetch to automatically pay $0.01 USDC on Base
// for full EIP-191 signed forensic receipts, USD telemetry, and revoke calldata remediation.
export function createSafeViemWallet(walletClient, { paidFetch = null, preset = "balanced", policy, blockOnWarn = false, onReceipt } = {}) {
  return guardViemClient(walletClient, { paidFetch, preset, policy, blockOnWarn, onReceipt });
}

// Recommended (v2.26+): 1-line x402 merchant firewall around @x402/fetch.
export function createSafeX402Fetch(paidFetch, { txguardPaidFetch = null, blockOnWarn = false, onReceipt } = {}) {
  return guardX402Fetch(paidFetch, { txguardPaidFetch, blockOnWarn, onReceipt });
}

const tg = new TxGuardClient();

export async function safeSendTransaction(walletClient, tx, { chain = "base", blockOnWarn = false } = {}) {
  const verdict = await tg.guardOrThrow(
    tg.checkTx({
      chain,
      from: walletClient.account.address,
      to: tx.to,
      data: tx.data ?? "0x",
      value: (tx.value ?? 0n).toString(),
    }),
    { blockOnWarn }
  );
  // Only sign & broadcast once TxGuard returns ALLOW (or WARN if permitted)
  const hash = await walletClient.sendTransaction(tx);
  return { hash, verdict };
}

export async function safeSignTypedData(walletClient, typedData, { chain = "base", expectedSpender, expectedAmount } = {}) {
  const verdict = await tg.guardOrThrow(
    tg.checkTypedData({ chain, typedData, signer: walletClient.account.address, expectedSpender, expectedAmount })
  );
  const signature = await walletClient.signTypedData(typedData);
  return { signature, verdict };
}
