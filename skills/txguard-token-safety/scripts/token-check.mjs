#!/usr/bin/env node
import { TxGuardClient } from "../../../src/txguard-client.mjs";

const [chain, token] = process.argv.slice(2);
if (!chain || !token) {
  console.error("Usage: node token-check.mjs <chain> <token_address>");
  console.error("Example: node token-check.mjs base 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  process.exit(1);
}

const client = new TxGuardClient();
const res = await client.tokenCheck({ chain, token });
console.log(JSON.stringify(res.data, null, 2));
if (res.data?.verdict === "BLOCK") process.exit(2);
