// Verify a TxGuard attestation: node verify-attest.mjs response.json [request.json]
import { readFileSync } from "fs"; import { recoverMessageAddress } from "viem"; import { createHash } from "crypto";
const SIGNER = "0xf28447Bc4609Bf319B5aFA9468C5Bd9EcC1f8A25";
export function canon(v) { if (v === null || typeof v !== "object") return JSON.stringify(v); if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]"; return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}"; }
const sha = (s) => "0x" + createHash("sha256").update(s).digest("hex");
export async function verify(resp, reqBody) {
  const a = resp.attestation; if (!a) return { ok: false, why: "no attestation" };
  const rec = await recoverMessageAddress({ message: a.message, signature: a.signature });
  const { attestation, billing, ...rest } = resp;
  const rh = sha(canon(rest));
  const out = { recovered: rec, signerOk: rec.toLowerCase() === SIGNER.toLowerCase(), reportHashOk: rh === a.reportHash };
  if (reqBody) out.inputHashOk = sha(canon(reqBody)) === a.inputHash;
  out.ok = out.signerOk && out.reportHashOk && (reqBody ? out.inputHashOk : true);
  return out;
}
if (process.argv[1].endsWith("verify-attest.mjs")) {
  const resp = JSON.parse(readFileSync(process.argv[2], "utf8")); const req = process.argv[3] ? JSON.parse(readFileSync(process.argv[3], "utf8")) : null;
  console.log(await verify(resp, req));
}
