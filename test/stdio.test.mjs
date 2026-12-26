import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";

test("v2.31.0: stdio.mjs bridges JSON-RPC MCP requests, handles parse errors, and ignores notifications", async () => {
  const received = [];
  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const msg = JSON.parse(body);
      received.push(msg);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true, method: msg.method } }));
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;

  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
  const child = spawn(process.execPath, [path.join(root, "stdio.mjs")], {
    env: { ...process.env, TXGUARD_MCP_URL: "http://127.0.0.1:" + port + "/mcp" },
    stdio: ["pipe", "pipe", "pipe"],
  });

  const lines = [];
  let buf = "";
  child.stdout.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      lines.push(JSON.parse(buf.slice(0, idx)));
      buf = buf.slice(idx + 1);
    }
  });

  child.stdin.write("not-json\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 42, method: "tools/list", params: {} }) + "\n");
  child.stdin.end();

  await new Promise((r) => child.on("close", r));
  server.close();

  assert.equal(lines.length, 2);
  assert.equal(lines[0].error?.code, -32700);
  assert.equal(lines[1].id, 42);
  assert.equal(lines[1].result?.method, "tools/list");
  assert.equal(received.length, 1, "notifications/* must not be forwarded");
});
