// Discovery metadata for x402 Bazaar. Public 402 responses stay below proxy header limits; v2 payments carry the full declaration to the facilitator.
const SERVICE = "TxGuard";
export const DISCOVERY = {
  "/v1/preflight": {
    "description": "TxGuard simulates an unsigned EVM or Solana blockchain transaction before an AI agent or wallet signs it. Detects wallet drainers, dangerous token approvals and phishing, and reports asset changes, USD at risk and token sell-back results. Returns an EIP-191 signed ALLOW, WARN or BLOCK verdict. Price: 0.01 USDC.",
    "short": "TxGuard ($0.01 USDC): EVM/Solana transaction simulation, drainer checks, asset changes and USD at risk.",
    "output": {
      "verdict": "BLOCK",
      "riskScore": 88,
      "riskLevel": "CRITICAL",
      "reasonCodes": [
        "UNLIMITED_APPROVAL_TO_EOA"
      ],
      "reasons": [
        "BLOCK: unlimited USDC approval to an EOA spender"
      ],
      "assetChanges": [],
      "approvals": [
        {
          "token": "USDC",
          "spender": "0x000000000000000000000000000000000000dEaD",
          "unlimited": true
        }
      ]
    }
  },
  "/v1/token-verdict": {
    "description": "TxGuard token security report for ERC-20 tokens on EVM chains and SPL tokens on Solana. Simulates buying and selling a token to detect honeypots, rug pulls, hidden buy and sell taxes and transfer restrictions. Includes GoPlus contract audit data and a signed ALLOW, WARN or BLOCK risk verdict. Price: 0.01 USDC.",
    "short": "TxGuard ($0.01 USDC): EVM/Solana token security, honeypot simulation, buy/sell taxes and GoPlus audit.",
    "output": {
      "verdict": "ALLOW",
      "riskScore": 5,
      "riskLevel": "LOW",
      "reasonCodes": [
        "ROUND_TRIP_OK"
      ],
      "reasons": [
        "INFO: buy and sell both succeed with normal costs (round trip loss 0.27%)"
      ],
      "chain": "base",
      "token": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "symbol": "USDC",
      "roundTrip": {
        "spentWei": "2000000000000000",
        "receivedBackWei": "1994456264430924",
        "roundTripLossPct": 0.27
      }
    }
  },
  "/v1/batch-token-verdict": {
    "description": "TxGuard batch token security scanner for one to five ERC-20 or Solana tokens in parallel. Detects honeypots and rug pulls through buy and sell simulations, token taxes, proxy and owner checks. Returns one signed risk report for a watchlist or portfolio screening. Price: 0.03 USDC per batch.",
    "short": "TxGuard ($0.03 USDC): batch honeypot and rug-pull scan for 1-5 EVM or Solana tokens.",
    "output": {
      "verdict": "ALLOW",
      "worstVerdict": "ALLOW",
      "counts": {
        "ALLOW": 1,
        "WARN": 0,
        "BLOCK": 0
      },
      "total": 1,
      "reasonCodes": [
        "ROUND_TRIP_OK"
      ],
      "items": [
        {
          "chain": "base",
          "token": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
          "verdict": "ALLOW"
        }
      ]
    }
  },
  "/v1/address-report": {
    "description": "TxGuard wallet address and smart contract analysis for EVM chains and Solana. Identifies wallets versus contracts and inspects bytecode, proxy implementations, token metadata, owner and admin controls, paused state, GoPlus security risks, native balance and transaction count. Returns a signed risk report. Price: 0.01 USDC.",
    "short": "TxGuard ($0.01 USDC): EVM/Solana address and smart contract analysis, bytecode, proxy and owner risks.",
    "output": {
      "verdict": "ALLOW",
      "riskScore": 10,
      "riskLevel": "LOW",
      "address": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
      "isContract": true,
      "knownLabel": "Circle (USDC)",
      "reasons": [
        "INFO: known protocol or canonical token (Circle (USDC))"
      ],
      "forensics": {
        "erc20": {
          "symbol": "USDC",
          "decimals": 6
        },
        "governance": {
          "owner": null,
          "paused": null
        }
      }
    }
  },
  "/v1/typed-data-report": {
    "description": "TxGuard checks EIP-712 typed data before a wallet or AI agent signs it. Detects signature phishing and malicious approvals in ERC-2612 Permit, Permit2, Seaport NFT orders and EIP-3009 payment authorizations, and inspects the spender and verifying contract. Returns a signed ALLOW, WARN or BLOCK verdict. Price: 0.01 USDC.",
    "short": "TxGuard ($0.01 USDC): EIP-712 signature phishing check for Permit, Permit2, Seaport and EIP-3009.",
    "output": {
      "verdict": "WARN",
      "riskScore": 45,
      "riskLevel": "MEDIUM",
      "recommendedAction": "REVIEW_BEFORE_SIGNING",
      "primaryType": "Permit",
      "reasonCodes": [
        "PERMIT_LONG_DEADLINE"
      ],
      "reasons": [
        "WARN: Permit deadline is valid for more than 30 days"
      ]
    }
  },
  "/v1/guard-report": {
    "description": "TxGuard AI agent wallet firewall in a single call: simulates an unsigned EVM or Solana transaction, checks token approvals and optional token safety, and enforces spending limits and wallet security policies. Returns a signed ALLOW, WARN or BLOCK verdict, USD at risk and remediation calldata. Price: 0.01 USDC.",
    "short": "TxGuard ($0.01 USDC): AI agent wallet firewall, transaction simulation, token checks and spending policies.",
    "output": {
      "verdict": "BLOCK",
      "policyPassed": false,
      "riskScore": 88,
      "riskLevel": "CRITICAL",
      "recommendedAction": "REJECT_DO_NOT_SIGN",
      "reasonCodes": [
        "UNLIMITED_APPROVAL_TO_EOA",
        "POLICY_UNLIMITED_APPROVAL_BLOCKED"
      ],
      "policyViolations": [
        {
          "code": "POLICY_UNLIMITED_APPROVAL_BLOCKED",
          "severity": "BLOCK",
          "message": "unlimited token/NFT approval blocked by policy.blockUnlimitedApproval"
        }
      ]
    }
  },
  "/v1/batch-guard-report": {
    "description": "TxGuard batch transaction security audit for AI agents. Simulates one to five unsigned EVM or Solana transactions in parallel, detects wallet drainers and dangerous approvals, and applies strict, balanced, DeFi trader or custom wallet policies. Returns a single signed report. Price: 0.03 USDC per batch.",
    "short": "TxGuard ($0.03 USDC): batch simulation of 1-5 EVM/Solana transactions, drainer checks and wallet policies.",
    "output": {
      "verdict": "BLOCK",
      "count": 1,
      "blockedIndex": 0,
      "allPassed": false,
      "riskScore": 85,
      "riskLevel": "CRITICAL",
      "reasonCodes": [
        "TX_REVERTS"
      ],
      "results": [
        {
          "verdict": "BLOCK",
          "reasonCodes": [
            "TX_REVERTS"
          ]
        }
      ]
    }
  },
  "/v1/x402-report": {
    "description": "TxGuard x402 payment verification for AI agents before paying an API. Inspects an HTTP 402 payment challenge from a URL or supplied object, analyzes the payTo recipient on-chain, verifies the official USDC token contract, checks Bazaar discovery metadata and compares an optional EIP-3009 authorization. Returns a signed audit. Price: 0.01 USDC.",
    "short": "TxGuard ($0.01 USDC): x402 payment verification, payTo analysis, official USDC and Bazaar checks."
  },
  "/v1/pump-check": {
    "description": "TxGuard fast memecoin and new token safety check on Base, other EVM chains and Solana. Detects honeypots and rug pulls before buying by checking DEX exit liquidity, buy and sell taxes, mint and freeze authorities and proxy flags. Returns a signed SAFE, CAUTION or AVOID verdict and risk score. Price: 0.005 USDC.",
    "short": "TxGuard ($0.005 USDC): EVM/Solana memecoin check for honeypots, rug pulls, DEX liquidity and taxes."
  },
  "/v1/address-screen": {
    "description": "TxGuard crypto wallet address screening for EVM chains and Solana. Screens a recipient or counterparty before a transfer or token approval for sanctions, phishing, wallet drainers, mixers and other malicious-address signals. Returns a signed risk verdict and known labels. Price: 0.005 USDC.",
    "short": "TxGuard ($0.005 USDC): EVM/Solana wallet address screening for sanctions, phishing, drainers and mixers.",
    "output": {
      "kind": "address-screen",
      "verdict": "ALLOW",
      "screenResult": "CLEAN",
      "riskScore": 5,
      "riskLevel": "LOW",
      "sanctioned": false,
      "phishing": false,
      "drainer": false,
      "mixer": false,
      "knownLabel": "Circle (USDC)"
    }
  },
  "/v1/safe-swap": {
    "description": "TxGuard builds a non-custodial unsigned DEX token swap transaction on EVM chains. Checks the output token for honeypots and sell taxes, obtains the best SwapRail swap quote and simulates the transaction before signing. The unsigned transaction is omitted when the verdict is BLOCK. Swap execution includes a 0.15% SwapRail fee. API price: 0.015 USDC.",
    "short": "TxGuard ($0.015 USDC): unsigned DEX swap transaction with token safety check, best quote and simulation.",
    "amountIn": "100000000000000"
  },
  "/v1/wallet-audit": {
    "description": "TxGuard audits an EVM crypto wallet across up to four chains. Finds active and unlimited ERC-20 token approvals and NFT operator approvals, EIP-7702 delegations, token balances and USD exposure, and generates unsigned revoke transactions for risky permissions. Returns a signed wallet security report. Price: 0.05 USDC.",
    "short": "TxGuard ($0.05 USDC): EVM wallet audit, token and NFT approvals, EIP-7702 and revoke calldata."
  },
  "/v1/credit-pass": {
    "description": "TxGuard prepaid API credit pass for AI agents and developers needing frequent blockchain security checks. A payment of 1.00 USDC on Base creates or tops up an API key with 150 credits, valid for 90 days, for TxGuard transaction simulation, token honeypot detection, address screening and wallet audit endpoints.",
    "short": "TxGuard prepaid API key ($1.00 USDC): 150 credits for blockchain security checks, valid for 90 days."
  },
  "/v1/starter-pass": {
    "description": "TxGuard starter prepaid API credit pass. A payment of 0.10 USDC on Base creates or tops up an API key with 12 credits, valid for 90 days, for TxGuard transaction simulation, token honeypot detection, address screening and other security reports without signing an x402 payment for every call.",
    "short": "TxGuard starter prepaid API key ($0.10 USDC): 12 credits for blockchain security checks, valid 90 days."
  }
};

const FIELD_DOCS = {
 kind: "Type of report returned by this endpoint.",
 verdict: "Security decision: ALLOW, WARN or BLOCK.",
 riskScore: "Risk score from 0 (lowest risk) to 100 (highest risk).",
 riskLevel: "Risk category derived from the risk score.",
 recommendedAction: "Suggested course of action based on the risk assessment.",
 reasonCodes: "Machine-readable codes explaining the assessment.",
 reasons: "Human-readable explanations of the assessment.",
 pumpVerdict: "Memecoin safety assessment: SAFE, CAUTION or AVOID.",
 screenResult: "Address screening result.",
 honeypot: "Whether the token appears to prevent selling.",
 buyTaxPct: "Detected buy tax percentage, or null when unavailable.",
 sellTaxPct: "Detected sell tax percentage, or null when unavailable.",
 liquidityUsd: "DEX liquidity in USD, or null when unavailable.",
 priceUsd: "Current token price in US dollars.",
 priceImpactPct: "Estimated price impact percentage.",
 liquidityStatus: "Assessment of available DEX liquidity.",
 amountOut: "Expected output amount in the output token's smallest unit.",
 safetyVerdict: "TxGuard security decision for the swap.",
 safeToSign: "Whether the swap passed the pre-sign safety checks.",
 txOmitted: "Whether the unsigned transaction was withheld for safety.",
 feeBps: "Swap service fee in basis points (100 basis points = 1%).",
 recommendedSlippageBps: "Recommended slippage tolerance in basis points.",
 data: "Encoded hexadecimal transaction calldata.",
 to: "Target contract address.",
 value: "Native coin value to send with the transaction, in wei.",
 apiKey: "Prepaid API key returned only after a successful purchase; the public example is a placeholder.",
 credits: "Number of remaining prepaid credits.",
 results: "Individual results for the requested items.",
 items: "Individual token reports.",
 unsignedTx: "Unsigned transaction for the caller to review and sign.",
 attestation: "EIP-191 attestation of the report, signed by TxGuard."
};
const NULLABLE = new Set(["buyTaxPct","sellTaxPct","liquidityUsd","priceUsd","priceImpactPct","change24hPct","knownLabel","blockedIndex","gasUsd","amountOutUsd"]);

function infer(v, key = "") {
 let s;
 if (v === null) s = {};
 else if (Array.isArray(v)) {
   s = { type: "array", items: v.length ? infer(v[0]) : {} };
 } else if (typeof v === "number") s = { type: "number" };
 else if (typeof v === "object") {
   s = { type: "object" };
   const props = {};
   for (const [k, x] of Object.entries(v)) props[k] = infer(x, k);
   if (Object.keys(props).length) s.properties = props;
 } else s = { type: typeof v === "boolean" ? "boolean" : "string" };
 if (NULLABLE.has(key) && typeof s.type === "string") s.type = [s.type, "null"];
 if (FIELD_DOCS[key]) s.description = FIELD_DOCS[key];
 return s;
}
const clone = (o) => JSON.parse(JSON.stringify(o ?? null));

export function discoveryDescription(R, fallback) {
 return DISCOVERY[R.path]?.short || fallback;
}
export function discoveryInputExample(R, fallback) {
 const m = DISCOVERY[R.path];
 if (m?.amountIn) return { ...clone(fallback), amountIn: m.amountIn };
 return fallback;
}
function outputSample(R) {
 const m = DISCOVERY[R.path] || {};
 const base = clone(m.output || R.outputExample || {});
 return m.addOutput ? { ...base, ...clone(m.addOutput) } : base;
}
export function fullOutputSchema(R) {
 const out = infer(outputSample(R));
 if (SERVICE === "TxGuard") {
   out.properties ||= {};
   out.properties.verdict ||= { type: "string", description: FIELD_DOCS.verdict };
   if (R.path.endsWith("-pass")) {
     delete out.properties.verdict;
   } else {
     out.properties.verdict.enum = ["ALLOW", "WARN", "BLOCK"];
     out.properties.riskScore ||= { type: "number", minimum: 0, maximum: 100, description: FIELD_DOCS.riskScore };
     out.properties.attestation = { type: "object", description: FIELD_DOCS.attestation, properties: { scheme: { type: "string" }, reportHash: { type: "string" }, signature: { type: "string" }, signer: { type: "string" }, verify: { type: "string" } } };
   }
 }
 return out;
}
export function fullDiscovery(R, pr2) {
 const m = DISCOVERY[R.path];
 if (!m) return pr2;
 const pr = clone(pr2);
 const input = clone(R.schema || { type: "object" });
 if (m.fields) input.properties = { ...(input.properties || {}), ...clone(m.fields) };
 for (const [k, v] of Object.entries(input.properties || {})) {
   if (v && typeof v === "object") {
     const ex = pr.extensions.bazaar.info.input.body?.[k];
     if (ex !== undefined && (typeof ex !== "object" || ex === null)) v.examples = [ex];
   }
 }
 for (const k of Object.keys(input.properties || {})) {
   const v = input.properties[k];
   if (v?.type === "array" && !v.items) v.items = { type: k === "args" || k === "accepts" ? "object" : "string" };
   if (k === "args" && v?.type === "array") v.items = {};
 }
 if (R.path === "/v1/batch-guard-report") {
   input.properties.txs.items = { type: "object", description: "Unsigned EVM transaction { from, to, data?, value? } or Solana transaction { transaction }.", properties: {
     from: { type: "string", description: "EVM wallet that would sign." },
     to: { type: "string", description: "EVM target address." },
     data: { type: "string", description: "Hexadecimal calldata." },
     value: { type: "string", description: "Native value in wei." },
     transaction: { type: "string", description: "Base64-encoded Solana transaction." }
   } };
 }
 if (R.path === "/v1/guard-report") {
   input.properties.tx.properties = clone(TX_PROPS);
 }
 if (R.path === "/v1/typed-data-report") {
   input.properties.typedData.properties = {
     domain: { type: "object", description: "EIP-712 domain, including chainId and verifyingContract." },
     primaryType: { type: "string", description: "Primary EIP-712 type, such as Permit." },
     types: { type: "object", description: "EIP-712 type definitions." },
     message: { type: "object", description: "Typed message that the wallet would sign." }
   };
   input.properties.typedData.required = ["domain", "message"];
 }
 pr.resource = { ...pr.resource, description: m.description };
 const out = outputSample(R);
 pr.extensions = { ...pr.extensions, bazaar: {
   info: { discoverable: true, input: { ...pr.extensions.bazaar.info.input }, output: { type: "json", example: out } },
   schema: {
     $schema: "https://json-schema.org/draft/2020-12/schema",
     type: "object",
     required: ["input"],
     properties: {
       input: { ...pr.extensions.bazaar.schema.properties.input, properties: { ...pr.extensions.bazaar.schema.properties.input.properties, body: input } },
       output: { type: "object", properties: { type: { type: "string", enum: ["json"] }, example: fullOutputSchema(R) } }
     }
   }
 } };
 return pr;
}
const TX_PROPS = {
 from: { type: "string", description: "EVM wallet that would sign." },
 to: { type: "string", description: "EVM target address." },
 data: { type: "string", description: "Hexadecimal calldata." },
 value: { type: "string", description: "Native value in wei." },
 transaction: { type: "string", description: "Base64-encoded Solana transaction." }
};

// The server is authoritative for discovery metadata. Payment authorization and other extensions are unchanged.
export function withCanonicalDiscovery(payload, R, prFactory, fallback) {
 try {
   if (!payload || typeof payload !== "object" || Array.isArray(payload) || payload.x402Version !== 2) return fallback(payload, prFactory());
   const pr = fullDiscovery(R, prFactory());
   return { ...payload, resource: pr.resource, extensions: { ...(payload.extensions && typeof payload.extensions === "object" ? payload.extensions : {}), bazaar: pr.extensions.bazaar } };
 } catch {
   return fallback(payload, prFactory());
 }
}

// CDP catalogs the public 402 response. Publish as much discovery metadata as fits while keeping
// PAYMENT-REQUIRED below 3500 bytes: larger headers were previously truncated by 4096-byte proxies.
export function enrichCompactDiscovery(R, pr2, body402) {
 const m = DISCOVERY[R.path];
 if (!m) return;
 const fits = () => {
   const json = JSON.stringify(pr2);
   const header = Math.ceil(new TextEncoder().encode(json).length / 3) * 4;
   return header < 3490 && new TextEncoder().encode(JSON.stringify(body402)).length < 5990;
 };
 const attempt = (fn) => {
   const before = clone(pr2);
   fn();
   // callers mirror pr2 inside body402
   if (!fits()) {
     for (const k of Object.keys(pr2)) delete pr2[k];
     Object.assign(pr2, before);
     return false;
   }
   return true;
 };
 const complete = fullDiscovery(R, pr2);
 if (attempt(() => { pr2.resource = complete.resource; pr2.extensions = complete.extensions; })) return;
 const bz = () => pr2.extensions.bazaar;
 const fullInput = fullDiscovery(R, pr2).extensions.bazaar.schema.properties.input.properties.body;

 const bodyProps = () => bz().schema.properties.input.properties.body.properties ||= {};
 const inputBody = () => bz().schema.properties.input.properties.body;

 // Small output schema is useful to every buyer and comes first.
 bz().schema.properties.output = { type: "object", properties: { example: { type: "object", properties: {} } } };
 const initial = bz().info.output.example || {};
 if (m.output) {
   const example = {};
   for (const [k, v] of Object.entries(m.output)) {
     if (["verdict","worstVerdict","total","riskScore","riskLevel","screenResult","primaryType","policyPassed"].includes(k)) example[k] = clone(v);
   }
   if (!attempt(() => { bz().info.output.example = example; })) {
     // Keep a short, accurate example if the original is smaller.
   }
   if (JSON.stringify(bz().info.output.example) === JSON.stringify(initial) && JSON.stringify(initial) !== JSON.stringify(example)) {
     const minimal = m.output.riskScore !== undefined ? { verdict: m.output.verdict, riskScore: m.output.riskScore } : { verdict: m.output.verdict, total: m.output.total };
     attempt(() => { bz().info.output.example = minimal; });
   }
 }
 for (const k of Object.keys(bz().info.output.example || {})) {
   const v = bz().info.output.example[k];
   const inferred = infer(v, k);
   const compact = inferred.type ? { type: inferred.type } : {};
   attempt(() => { bz().schema.properties.output.properties.example.properties[k] = compact; });
 }

 // CDP catalogs the live 402 response, so give search description priority.
 const sentences = m.description.split(/(?<=[.!?])\s+/);
 const price = sentences.filter(s => /(?:API )?price:|Price:/.test(s)).join(" ");
 const candidates = [m.description];
 for (let n = sentences.length - 1; n >= 1; n--) {
   const prefix = sentences.slice(0, n).filter(s => s !== price).join(" ");
   candidates.push(prefix + (price && !prefix.includes(price) ? " " + price : ""));
 }
 // Use the compact description followed by additional complete sentences when possible.
 candidates.sort((a, b) => b.length - a.length);
 for (const candidate of candidates) {
   if (candidate.length <= pr2.resource.description.length) continue;
   if (attempt(() => { pr2.resource.description = candidate; })) break;
 }

 const required = inputBody().required || [];
 const entries = Object.entries(fullInput.properties || {}).sort(([a], [b]) => Number(required.includes(b)) - Number(required.includes(a)));
 const compactDescriptions = {
   chain: SERVICE === "SwapRail" ? "EVM chain name; default base." : "Chain name; default base.",
   token: SERVICE === "SwapRail" ? "ERC-20 address (0x) or 'native'." : "ERC-20 address or Solana token mint.",
   address: R.path === "/v1/wallet-audit" ? "EVM wallet address (0x)." : "EVM or Solana address.",
   amountIn: "Input amount in base units.",
   tokenIn: "Input token address or 'native'.",
   tokenOut: "Output token address or 'native'.",
   sender: "Wallet address that will sign.",
   recipient: "Recipient address (0x).",
   op: "Operation to encode.",
   spender: "Spender address (0x).",
   amount: "Amount in base units.",
   typedData: "EIP-712 { domain, primaryType, types, message }.",
   tx: "Unsigned EVM or Solana transaction.",
   txs: "Unsigned transactions.",
   tokens: "Token addresses or 'native'.",
   items: "Token objects { chain, token }.",
   url: "HTTPS URL of the x402 endpoint.",
   data: "Hexadecimal calldata.",
   from: "Wallet address that will sign.",
   to: "Target address (0x).",
   value: "Native value in wei.",
   transaction: "Base64-encoded Solana transaction.",
   label: "Optional API key label.",
   existingKey: "Existing API key to top up."
 };
 // Nested input fields let a buyer construct a valid request directly from the catalog.
 for (const [k, p] of entries) {
   if (p.type === "object" && p.properties && bodyProps()[k]) {
     const nested = Object.fromEntries(Object.entries(p.properties).map(([n, v]) => [n, v && v.type ? { type: v.type } : {}]));
     attempt(() => { bodyProps()[k].properties = nested; });
   } else if (p.type === "array" && p.items && bodyProps()[k]) {
     const it = clone(p.items);
     if (it.properties) it.properties = Object.fromEntries(Object.entries(it.properties).map(([n, v]) => [n, v && v.type ? { type: v.type } : {}]));
     delete it.description;
     attempt(() => { bodyProps()[k].items = it; });
   }
   if (bodyProps()[k] && !bodyProps()[k].description && compactDescriptions[k]) {
     attempt(() => { bodyProps()[k].description = compactDescriptions[k]; });
   }
 }

 // Some names have endpoint-specific meanings; use concise overrides only for compatible fields.
 for (const [k, p] of entries) {
   if (!p.description || !bodyProps()[k]) continue;
   let d = p.description;
   if (d.length > 55 && compactDescriptions[k]) {
     if ((k === "token" && R.path !== "/v1/token-price") || (k === "recipient" && R.path === "/v1/encode-call")) {
       d = k === "token" ? (SERVICE === "SwapRail" ? "Token or NFT contract address (0x)." : compactDescriptions[k]) : compactDescriptions[k];
     } else d = compactDescriptions[k];
   }
   const short = d;
   attempt(() => { bodyProps()[k].description = p.description.length <= short.length ? p.description : short; });
 }

 // Nested structures needed to construct array and object inputs.
 for (const [k, p] of entries) {
   if (p.type === "array" && p.items && JSON.stringify(p.items).length <= 180) {
     attempt(() => { if (bodyProps()[k]) bodyProps()[k].items = clone(p.items); });
   }
   for (const field of ["minItems", "maxItems", "enum"]) {
     if (p[field] !== undefined) attempt(() => { if (bodyProps()[k]) bodyProps()[k][field] = clone(p[field]); });
   }
 }
 for (const k of Object.keys(bz().schema.properties.output.properties.example.properties)) {
   if (FIELD_DOCS[k]) {
     const shortDocs = { verdict: "ALLOW, WARN or BLOCK.", riskScore: "0-100, higher means more risk.", priceUsd: "Price in USD.", kind: "Report type." };
     const d = shortDocs[k] || FIELD_DOCS[k];
     attempt(() => { bz().schema.properties.output.properties.example.properties[k].description = d; });
   }
 }
 attempt(() => { bz().info.output.example = outputSample(R); });
 if (JSON.stringify(bz().info.output.example) === JSON.stringify(outputSample(R))) {
   for (const [k, v] of Object.entries(bz().info.output.example)) {
     const pp = bz().schema.properties.output.properties.example.properties;
     if (!(k in pp)) {
       const inferred = infer(v, k);
       attempt(() => { bz().schema.properties.output.properties.example.properties[k] = inferred.type ? { type: inferred.type } : {}; });
     }
   }
 }
 for (const [k, p] of entries) {
   if (!bodyProps()[k]) {
     attempt(() => { bodyProps()[k] = { type: p.type || "string", description: p.description }; }) ||
       attempt(() => { bodyProps()[k] = { type: p.type || "string" }; });
   } else if (p.description) {
     attempt(() => { bodyProps()[k].description = p.description; });
   }
 }
}

export function pickDiscovery(pr) {
 return { description: pr.resource.description, extensions: pr.extensions };
}
