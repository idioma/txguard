import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";

const hosts = ["txguard.app", "api.txguard.app", "txguard.aiutino-sfida.workers.dev"];
const path = "/v1/pump-check";
const body = "{\"chain\":\"base\",\"token\":\"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\"}";
const env = { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60", FEE_RECEIVER: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60" };

test("custom and legacy domains return payment challenges for the requested host", async () => {
  for (const host of hosts) {
    const origin = "https://" + host;
    const pending = [];
    const ctx = { waitUntil(p) { pending.push(p); } };
    const h = await worker.fetch(new Request(origin + "/health"), env, ctx);
    assert.equal(h.status, 200, host);
    assert.equal((await h.json()).version, "2.52.10");
    const r = await worker.fetch(new Request(origin + path, { method: "POST", headers: { "content-type": "application/json" }, body }), env, ctx);
    assert.equal(r.status, 402, host);
    const challenge = JSON.parse(Buffer.from(r.headers.get("payment-required"), "base64").toString());
    assert.equal(challenge.resource.url, origin + path);
    assert.equal(challenge.accepts[0].payTo.toLowerCase(), env.PAY_TO.toLowerCase());
    const pricing = await worker.fetch(new Request(origin + "/v1/pricing"), env, ctx);
    assert.equal(pricing.status, 200);
    for (const e of (await pricing.json()).paidEndpoints) assert.equal(e.url, origin + e.path);
    await Promise.allSettled(pending);
  }
});

test("Wrangler declares custom domains and keeps the legacy workers.dev address", () => {
  const config = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8");
  assert.match(config, /^workers_dev = true$/m);
  for (const host of hosts.filter(h => !h.endsWith(".workers.dev"))) {
    const route = config.split("[[routes]]").slice(1).find(r => r.includes('pattern = "' + host + '"'));
    assert.ok(route, host);
    assert.match(route, /^custom_domain = true$/m);
  }
  const manifest = JSON.parse(readFileSync(new URL("../server.json", import.meta.url), "utf8"));
  assert.equal(manifest.websiteUrl, "https://" + hosts[0]);
  assert.equal(manifest.remotes[0].url, "https://" + hosts[0] + "/mcp");
});
