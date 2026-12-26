#!/usr/bin/env node
import fs from "node:fs";
import { TxGuardClient } from "../../../src/txguard-client.mjs";

const [chain, filePath] = process.argv.slice(2);
if (!chain || !filePath) {
  console.error("Usage: node typed-data-check.mjs <chain> <typed_data.json>");
  process.exit(1);
}

const typed_data = JSON.parse(fs.readFileSync(filePath, "utf8"));
const client = new TxGuardClient();
const res = await client.typedDataCheck({ chain, typed_data });
console.log(JSON.stringify(res.data, null, 2));
if (res.data?.verdict === "BLOCK") process.exit(2);
