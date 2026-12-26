#!/usr/bin/env node
import { TxGuardClient } from "../../../src/txguard-client.mjs";

const [chain, from, to, data = "0x", value = "0"] = process.argv.slice(2);
if (!chain || !from || !to) {
  console.error("Usage: node preflight.mjs <chain> <from> <to> [data=0x] [value=0]");
  console.error("Example: node preflight.mjs base 0x000000000000000000000000000000000000dEaD 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 0x 0");
  process.exit(1);
}

const client = new TxGuardClient();
const res = await client.verdict({ chain, from, to, data, value });
console.log(JSON.stringify(res.data, null, 2));
if (res.data?.verdict === "BLOCK") process.exit(2);
