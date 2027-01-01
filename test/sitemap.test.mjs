import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import worker from "../src/index.js";

const hosts = ["txguard.app", "api.txguard.app", "txguard.aiutino-sfida.workers.dev"];
const env = {
  PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  FEE_RECEIVER: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
  ASSETS: {
    async fetch(input) {
      let path = new URL(typeof input === "string" ? input : input.url).pathname;
      try {
        if (path === "/" || ["/docs", "/x402-guide", "/x402"].includes(path)) {
          const candidate = path === "/" ? "/index.html" : path + ".html";
          path = candidate;
        }
        return new Response(readFileSync(new URL("../public" + path, import.meta.url)));
      } catch { return new Response("Not found", { status: 404 }); }
    }
  }
};
const ctx = { waitUntil() {} };
const call = (host, path, method = "GET") => worker.fetch(new Request("https://" + host + path, { method }), env, ctx);

test("each host serves its own sitemap and advertises it in robots.txt", async () => {
  for (const host of hosts) {
    const sitemap = await call(host, "/sitemap.xml");
    assert.equal(sitemap.status, 200, host);
    assert.equal(sitemap.headers.get("content-type"), "application/xml; charset=utf-8");
    assert.equal(sitemap.headers.get("access-control-allow-origin"), "*");
    const xml = await sitemap.text();
    assert.match(xml, /^<\?xml version="1.0" encoding="UTF-8"\?>\n<urlset xmlns="http:\/\/www.sitemaps.org\/schemas\/sitemap\/0.9">\n/);
    assert.ok(xml.endsWith("</urlset>\n"));
    const urls = [...xml.matchAll(/<url><loc>([^<]+)<\/loc><\/url>/g)].map(m => m[1]);
    assert.equal(new Set(urls).size, urls.length);
    assert.deepEqual(urls, ["/", "/docs", "/x402-guide", "/llms.txt", "/openapi.json", "/.well-known/402index-verify.txt", "/.well-known/a2a-marketplace-claim.txt", "/.well-known/agent-card.json", "/.well-known/agent-registration.json", "/.well-known/agent.json", "/.well-known/ai-catalog.json", "/.well-known/apis.json", "/.well-known/mcp-registry-auth", "/.well-known/mcp.json", "/.well-known/mcp/server-card.json", "/.well-known/security.txt", "/.well-known/x402", "/.well-known/x402-service.json", "/.well-known/x402-trust.txt", "/.well-known/x402.json"].map(path => "https://" + host + path));
    const published = (dir, prefix) => readdirSync(dir, { withFileTypes: true }).flatMap(e =>
      e.isDirectory() ? published(new URL(e.name + "/", dir), prefix + e.name + "/") : [prefix + e.name]);
    for (const file of published(new URL("../public/.well-known/", import.meta.url), "/.well-known/")) {
      assert.ok(urls.includes("https://" + host + file), file);
    }
    const robots = await call(host, "/robots.txt");
    assert.equal(robots.status, 200);
    assert.match(robots.headers.get("content-type"), /^text\/plain/);
    const text = await robots.text();
    assert.match(text, /User-agent: \*\nAllow: \//);
    assert.deepEqual(text.split("\n").filter(l => l.startsWith("Sitemap:")), ["Sitemap: https://" + host + "/sitemap.xml"]);
    for (const [path, body] of [["/sitemap.xml", xml], ["/robots.txt", text]]) {
      const head = await call(host, path, "HEAD");
      assert.equal(head.status, 200);
      assert.equal(await head.text(), "");
      const post = await call(host, path, "POST");
      assert.equal(post.status, 405);
      assert.equal(post.headers.get("allow"), "GET, HEAD, OPTIONS");
      assert.equal((await call(host, path, "OPTIONS")).status < 300, true);
      if (host === hosts[0]) assert.equal(readFileSync(new URL("../public" + path, import.meta.url), "utf8"), body);
    }
    for (const url of urls) {
      const response = await worker.fetch(new Request(url), env, ctx);
      assert.equal(response.status, 200, url);
      await response.arrayBuffer();
    }
  }
});

test("unknown hosts and query strings cannot change sitemap URLs", async () => {
  const xml = await (await call("unknown.example", "/sitemap.xml?host=evil.example")).text();
  assert.ok(xml.includes("<loc>https://txguard.app/</loc>"));
  assert.ok(!xml.includes("unknown.example") && !xml.includes("evil.example"));
  const robots = await (await call("unknown.example", "/robots.txt")).text();
  assert.ok(robots.includes("Sitemap: https://txguard.app/sitemap.xml"));
});
