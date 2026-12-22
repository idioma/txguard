// Solana pre-sign middleware using TxGuard: call before signing any base64 transaction.
import { TxGuardClient, TxGuardBlockedError } from "../sdk/txguard.mjs";

/**
 * guardSolanaTransaction(txBase64, { preset, policy, blockOnWarn, client })
 * Returns the TxGuard verdict; throws TxGuardBlockedError on BLOCK (or WARN when blockOnWarn).
 */
export async function guardSolanaTransaction(txBase64, { preset = "strict", policy, blockOnWarn = false, client } = {}) {
  if (typeof txBase64 !== "string" || !/^[A-Za-z0-9+/=]+$/.test(txBase64)) throw new TypeError("txBase64 must be a base64-encoded Solana transaction");
  const tg = client || new TxGuardClient();
  const res = await tg.guardWallet({ chain: "solana", tx: txBase64, preset, policy });
  if (res.verdict === "BLOCK" || (blockOnWarn && res.verdict === "WARN")) throw new TxGuardBlockedError(res);
  return res;
}

/** Escalate a free verdict to the paid x402 report when a paid fetch (x402-capable) is supplied. */
export async function escalateSolana(freeResult, txBase64, paidFetch, { client } = {}) {
  const tg = client || new TxGuardClient();
  return tg.escalate(freeResult, { chain: "solana", tx: txBase64 }, paidFetch);
}

export default guardSolanaTransaction;
