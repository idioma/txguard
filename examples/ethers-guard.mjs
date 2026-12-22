// Ethers.js v6 pre-sign guard for agent wallets using TxGuard.
// const guarded = createGuardedSigner(wallet, { chain: "base" }); await guarded.sendTransaction(tx);
import { TxGuardClient, TxGuardBlockedError } from "../sdk/txguard.mjs";

function toStr(v) { return v === undefined || v === null ? "0" : (typeof v === "bigint" ? v.toString() : String(v)); }

/** Check an ethers v6 TransactionRequest; throws TxGuardBlockedError on BLOCK (or WARN if blockOnWarn). */
export async function guardEthersTx(tx, { from, chain = "base", blockOnWarn = false, client, paidFetch, escalateOnWarn = false } = {}) {
  const tg = client || new TxGuardClient();
  const body = { chain, from: from || tx.from, to: tx.to, data: tx.data ?? "0x", value: toStr(tx.value) };
  let res = await tg.checkTx(body);
  if (escalateOnWarn && res.verdict === "WARN" && paidFetch && res.upgrade?.endpoint) res = await tg.escalate(res, body, paidFetch);
  if (res.verdict === "BLOCK" || (blockOnWarn && res.verdict === "WARN")) throw new TxGuardBlockedError(res);
  return res;
}

/** Wrap an ethers v6 Signer: sendTransaction and signTypedData are checked by TxGuard first. */
export function createGuardedSigner(signer, opts = {}) {
  const tg = opts.client || new TxGuardClient();
  const chain = opts.chain || "base";
  return new Proxy(signer, {
    get(target, prop, recv) {
      if (prop === "sendTransaction") {
        return async (tx) => {
          const from = await target.getAddress();
          const verdict = await guardEthersTx(tx, { ...opts, from, chain, client: tg });
          opts.onVerdict?.(verdict);
          return target.sendTransaction(tx);
        };
      }
      if (prop === "signTypedData") {
        return async (domain, types, value) => {
          const signer = await target.getAddress();
          const primaryType = Object.keys(types).find((k) => k !== "EIP712Domain");
          const res = await tg.checkTypedData({ chain, typedData: { domain, types, primaryType, message: value }, signer });
          opts.onVerdict?.(res);
          if (res.verdict === "BLOCK" || (opts.blockOnWarn && res.verdict === "WARN")) throw new TxGuardBlockedError(res);
          return target.signTypedData(domain, types, value);
        };
      }
      const v = Reflect.get(target, prop, recv);
      return typeof v === "function" ? v.bind(target) : v;
    },
  });
}

export default createGuardedSigner;
