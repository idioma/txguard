// Public domain-ownership proofs for the custom domain. Legacy hosts keep serving their existing public files.
const proofs = {
  "txguard.app": {
    "/.well-known/402index-verify.txt": "873e7a359deec6e09a6700afafe0fc7c80f8fcb1d83187ff9a1e75bdd0687d17\n",
    "/.well-known/a2a-marketplace-claim.txt": "handora_claim_4a72c096f36a99a27e2a2073c9ec123d\nhandora_claim_837042af6ec8210f49794b1572a99c1e\nhandora_claim_409658888e31657869ce2f67dae2cc8c\nhandora_claim_706242c3ced449de361414ae37a1b401\nhandora_claim_cc7bb945aa69178693aa8a79eecb3c1c\nhandora_claim_eb67d352e423dfeed9e3702ae421894d\nhandora_claim_2d33141ac36b7a7bf5325e24ce6d6246\nhandora_claim_771ae036e013ecf748d6e1deeb0f3718\nhandora_claim_1dd1f18a0ce0b10f7a7e90184e363d17\nhandora_claim_c1e4ba9b45466851e77af8d8a3546c85\n"
  }
};

export function domainVerification(req) {
  if (req.method !== "GET" && req.method !== "HEAD") return null;
  const url = new URL(req.url);
  const host = proofs[url.hostname];
  if (!host || !Object.hasOwn(host, url.pathname)) return null;
  return new Response(req.method === "HEAD" ? null : host[url.pathname], { status: 200, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-cache" } });
}
