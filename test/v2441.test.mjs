import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";

describe("skill scripts resolve their TxGuard client import", () => {
  it("src/txguard-client.mjs re-exports TxGuardClient", async () => {
    assert.ok(existsSync("src/txguard-client.mjs"));
    const m = await import("../src/txguard-client.mjs");
    assert.equal(typeof m.TxGuardClient, "function");
    assert.equal(typeof m.default, "function");
  });
  for (const f of [
    "skills/txguard-preflight/scripts/preflight.mjs",
    "skills/txguard-token-safety/scripts/token-check.mjs",
    "skills/txguard-eip712-firewall/scripts/typed-data-check.mjs",
  ]) {
    it(f + " loads (no missing module)", () => {
      const r = spawnSync(process.execPath, [f], { encoding: "utf8", timeout: 20000 });
      const err = (r.stderr || "") + (r.stdout || "");
      assert.ok(!err.includes("ERR_MODULE_NOT_FOUND"), err.slice(0, 300));
      assert.equal(r.status, 1, "usage error exit code expected without args");
      assert.ok(err.includes("Usage:"), err.slice(0, 300));
    });
  }
});
