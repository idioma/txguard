import { test } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";
const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
async function wk() {
  const r = await worker.fetch(new Request(ORIGIN + "/.well-known/x402"), { PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60" }, { waitUntil() {} });
  return r.json();
}
test("v2.48.0 /.well-known/x402 keeps 13 URL strings and adds 13 origin-attestation objects", async () => {
  const j = await wk();
  const urls = j.resources.filter((x) => typeof x === "string");
  const objs = j.resources.filter((x) => x && typeof x === "object");
  assert.equal(urls.length, 14);
  assert.equal(objs.length, 14);
  assert.deepEqual(j.resourceUrls, urls);
  for (const o of objs) {
    assert.ok(urls.includes(o.url), o.url);
    assert.equal(o.type, "http");
    assert.ok(o.description.length > 20 && o.description.length <= 400, o.url);
    assert.equal(o.accepts[0].payTo, "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60");
    assert.equal(o.accepts[0].network, "eip155:8453");
    assert.match(o.accepts[0].amount, /^\d+$/);
    assert.equal(o.metadata.provider, "TxGuard");
    assert.ok(o.metadata.tags.length <= 5);
  }
  const cp = objs.find((o) => o.url.endsWith("/v1/credit-pass"));
  assert.equal(cp.accepts[0].amount, "1000000");
  const pre = objs.find((o) => o.url.endsWith("/v1/preflight"));
  assert.match(pre.description, /^TxGuard pre-sign transaction firewall/);
});
