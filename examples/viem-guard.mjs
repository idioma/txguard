// Drop-in pre-sign guard wrapper for viem / EVM agents using TxGuard.
import { TxGuardClient } from "../sdk/txguard.mjs";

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
