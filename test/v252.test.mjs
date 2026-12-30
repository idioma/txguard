import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import worker from "../src/index.js";

test("MCP declares prepaid credit access on every credit-payable report", async () => {
  const req = new Request("https://txguard.aiutino-sfida.workers.dev/mcp", {
    method: "POST", headers: { "content-type": "application/json", "x-own-test": "1" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  });
  const j = await (await worker.fetch(req, { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60" }, { waitUntil() {} })).json();
  const tools = j.result.tools;
  const paid = tools.filter(t => t.inputSchema?.properties?.x402_payment && !["starter_pass", "credit_pass"].includes(t.name));
  assert.equal(paid.length, 12);
  for (const t of paid) {
    assert.equal(t.inputSchema.properties.txguard_key?.type, "string", t.name);
    assert.ok(!(t.inputSchema.required || []).includes("txguard_key"), t.name);
  }
  for (const t of tools.filter(t => t.description.startsWith("FREE"))) {
    assert.ok(!t.inputSchema?.properties?.txguard_key || t.name === "credit_balance", t.name);
  }
});

test("Python x402 SDK test suite", () => {
  const python = process.env.TXGUARD_TEST_PYTHON || "python3";
  const r = spawnSync(python, ["-m", "unittest", "discover", "-s", "test", "-p", "test_python_x402.py"], {
    cwd: fileURLToPath(new URL("..", import.meta.url)), encoding: "utf8", timeout: 60000,
  });
  assert.equal(r.status, 0, (r.stdout || "") + (r.stderr || ""));
});
