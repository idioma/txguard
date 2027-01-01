import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";

const hosts = ["txguard.app","api.txguard.app","txguard.aiutino-sfida.workers.dev"];
const canonical = hosts[0];
const asset = async (input) => {
  let path = new URL(typeof input === "string" ? input : input.url).pathname;
  if (path === "/" || ["/docs", "/x402-guide"].includes(path)) path = path === "/" ? "/index.html" : path + ".html";
  try { return new Response(readFileSync(new URL("../public" + path, import.meta.url))); }
  catch { return new Response("Not found", { status: 404 }); }
};
const env = {
  PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  FEE_RECEIVER: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  ASSETS: { fetch: asset }
};
const ctx = { waitUntil() {} };
const call = (host, path, method = "GET") => worker.fetch(new Request("https://" + host + path, { method }), env, ctx);

test("security.txt follows RFC 9116 on every host", async () => {
  for (const host of [...hosts, "unknown.example"]) {
    const advertised = hosts.includes(host) ? host : canonical;
    const r = await call(host, "/.well-known/security.txt");
    assert.equal(r.status, 200, host);
    assert.equal(r.headers.get("content-type"), "text/plain; charset=utf-8");
    assert.equal(r.headers.get("access-control-allow-origin"), "*");
    const body = await r.text();
    const fields = {};
    for (const line of body.trimEnd().split("\n")) {
      const m = /^([A-Za-z-]+): (.+)$/.exec(line);
      assert.ok(m, line);
      assert.equal(fields[m[1]], undefined, "duplicate " + m[1]);
      fields[m[1]] = m[2];
    }
    assert.equal(fields.Contact, "mailto:9yzaksc2@mail.grokbot.com");
    assert.match(fields.Expires, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    const remaining = Date.parse(fields.Expires) - Date.now();
    assert.ok(remaining > 0, "security.txt has expired; renew it");
    assert.ok(remaining <= 366 * 86400 * 1000, "security.txt expiry should be within a year");
    assert.equal(fields.Canonical, "https://" + advertised + "/.well-known/security.txt");
    assert.equal(fields.Policy, "https://" + canonical + "/security");
    if (host === canonical) assert.equal(readFileSync(new URL("../public/.well-known/security.txt", import.meta.url), "utf8"), body);
    const policy = await call(host, "/security");
    assert.equal(policy.status, 200);
    assert.match(policy.headers.get("content-type"), /^text\/html/);
    assert.ok((await policy.text()).includes(fields.Contact.slice(7)));
    for (const path of ["/.well-known/security.txt", "/security"]) {
      const head = await call(host, path, "HEAD");
      assert.equal(head.status, 200);
      assert.equal(await head.text(), "");
      const post = await call(host, path, "POST");
      assert.equal(post.status, 405);
      assert.equal(post.headers.get("allow"), "GET, HEAD, OPTIONS");
    }
    const legacy = await call(host, "/security.txt");
    assert.equal(legacy.status, 301);
    assert.equal(legacy.headers.get("location"), fields.Canonical);
  }
});

test("landing page and discovery documents link to consistent metadata", async () => {
  for (const host of hosts) {
    const health = await (await call(host, "/health")).json();
    const x402 = await (await call(host, "/.well-known/x402")).json();
    const card = await (await call(host, "/.well-known/agent-card.json")).json();
    const alias = await (await call(host, "/.well-known/agent.json")).json();
    assert.deepEqual(card, alias);
    assert.equal(card.version, health.version);
    assert.equal(x402.canonicalUrl, "https://" + canonical);
    assert.equal(x402.agentCard, new URL(x402.agentCard).href);
    assert.deepEqual(await (await worker.fetch(new Request(x402.agentCard), env, ctx)).json(), card);
    assert.deepEqual(await (await worker.fetch(new Request(card.x402Discovery), env, ctx)).json().then(d => d.resourceUrls.length), x402.resourceUrls.length);
    for (const link of [x402.securityTxt, card.securityTxt]) {
      assert.equal(link, "https://" + canonical + "/.well-known/security.txt");
      assert.equal((await worker.fetch(new Request(link), env, ctx)).status, 200);
    }
    for (const a of x402.accepts) {
      assert.equal(new URL(a.resource).hostname, host);
      assert.equal(a.payTo.toLowerCase(), env.PAY_TO.toLowerCase());
    }
    assert.equal(new Set(x402.resourceUrls).size, x402.accepts.length);
    const reports = x402.accepts.filter(a => !a.resource.endsWith("/credit-pass") && !a.resource.endsWith("/starter-pass"));
    assert.equal(x402.accepts.length, 14);
    assert.equal(reports.length, 12);
    assert.ok(card.description.includes("14 paid x402 v2 endpoints"));
    const registration = await (await call(host, "/.well-known/agent-registration.json")).json();
    assert.ok(registration.description.includes("12 EVM chains"));
    assert.ok(registration.description.includes("22 MCP tools"));
  }
  const landing = readFileSync(new URL("../public/index.html", import.meta.url), "utf8");
  assert.ok(landing.includes('<link rel="canonical" href="https://' + canonical + '/">'));
  assert.ok(landing.includes('href="/security"'));
  assert.equal((landing.match(/id='public-domain'/g) || []).length, 1);
  assert.ok(landing.indexOf("<footer") < landing.indexOf("id='public-domain'"));
  assert.ok(landing.includes("22 tools: 8 free"));
  assert.ok(!landing.includes("10 EVM chains"));
  assert.ok(!landing.includes("<b>MCP (Streamable HTTP):</b> <code>https://txguard.app/mcp</code> – 16 tools"));
});
