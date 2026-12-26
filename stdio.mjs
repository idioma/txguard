#!/usr/bin/env node
// Lightweight stdio JSON-RPC MCP bridge for TxGuard (forwards to remote Streamable HTTP MCP endpoint).
import { createInterface } from "node:readline";
import { readFileSync } from "node:fs";

const PKG = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));
export const VERSION = PKG.version;

if (process.argv.includes("--version") || process.argv.includes("-v")) {
  process.stdout.write(VERSION + "\n");
  process.exit(0);
}

const MCP_URL = process.env.TXGUARD_MCP_URL || "https://txguard.aiutino-sfida.workers.dev/mcp";
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try { req = JSON.parse(trimmed); } catch {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
    return;
  }
  if (req.method && req.method.startsWith("notifications/")) return;
  try {
    const res = await fetch(MCP_URL, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", "x-txguard-bridge-version": VERSION },
      body: JSON.stringify(req),
      signal: AbortSignal.timeout(30000),
    });
    if (res.status === 202 || res.status === 204) return;
    const text = await res.text();
    if (text.trim()) { try { process.stdout.write(JSON.stringify(JSON.parse(text)) + "\n"); } catch { process.stdout.write(text.trim().replace(/\s+/g, " ") + "\n"); } }
  } catch (e) {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: req.id ?? null, error: { code: -32603, message: String(e.message || e) } }) + "\n");
  }
});
