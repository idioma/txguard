import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const ctx = { waitUntil() {}, passThroughOnException() {} };

function makeEnv() {
  const kvStore = new Map();
  return {
    PAY_TO: "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60",
    TXGUARD_KV: {
      async get(k) { return kvStore.get(k) ?? null; },
      async put(k, v) { kvStore.set(k, String(v)); },
      async list({ prefix = "" } = {}) {
        return { keys: [...kvStore.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true };
      },
    },
    ASSETS: { async fetch() { return new Response("asset", { status: 405 }); } },
  };
}

async function rpc(method, params, { path = "/a2a", version = "1.0", env } = {}) {
  const headers = { "content-type": "application/json" };
  if (version) headers["A2A-Version"] = version;
  const res = await worker.fetch(new Request(ORIGIN + path, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 7, method, params }) }), env || makeEnv(), ctx);
  return { status: res.status, body: await res.json() };
}

const textMsg = (messageId, extra = {}) => ({ message: { role: "ROLE_USER", parts: [{ text: "hello" }], messageId, ...extra } });

describe("v2.25.0 A2A TCK conformance", () => {
  it("accepts JSON-RPC posted to /a2a/ (TCK httpx base_url trailing slash)", async () => {
    const env = makeEnv();
    const r = await rpc("SendMessage", textMsg("tck-complete-task-slash"), { path: "/a2a/", env });
    assert.equal(r.status, 200);
    assert.equal(r.body.result.task.status.state, "TASK_STATE_COMPLETED");
  });

  it("returns TaskNotFoundError for a message referencing an unknown taskId", async () => {
    const r = await rpc("SendMessage", textMsg("tck-multi-004", { taskId: "tck-nonexistent-multi-004" }));
    assert.equal(r.body.error.code, -32001);
    assert.equal(r.body.error.data[0].reason, "TASK_NOT_FOUND");
  });

  it("returns ContentTypeNotSupportedError for unsupported part media types", async () => {
    const r = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ raw: "dGNr", mediaType: "application/x-unsupported-tck-type" }], messageId: "tck-send-003" } });
    assert.equal(r.body.error.code, -32005);
    assert.equal(r.body.error.data[0].reason, "CONTENT_TYPE_NOT_SUPPORTED");
    const ok = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "hi", mediaType: "text/plain; charset=utf-8" }], messageId: "ok-media" } });
    assert.equal(ok.body.error, undefined);
  });

  it("implements TCK artifact scenarios", async () => {
    const t = await rpc("SendMessage", textMsg("tck-artifact-text-1"));
    assert.equal(t.body.result.task.artifacts[0].parts[0].text, "Generated text content");
    const f = await rpc("SendMessage", textMsg("tck-artifact-file-1"));
    assert.equal(f.body.result.task.artifacts[0].parts[0].filename, "output.txt");
    assert.ok(f.body.result.task.artifacts[0].parts[0].raw);
    const u = await rpc("SendMessage", textMsg("tck-artifact-file-url-1"));
    assert.equal(u.body.result.task.artifacts[0].parts[0].url, "https://example.com/output.txt");
    const d = await rpc("SendMessage", textMsg("tck-artifact-data-1"));
    assert.deepEqual(d.body.result.task.artifacts[0].parts[0].data, { key: "value", count: 42 });
  });

  it("returns a direct Message for the tck-message-response scenario (v1 wrapper and v0.3 kind)", async () => {
    const v1 = await rpc("SendMessage", textMsg("tck-message-response-1"));
    assert.equal(v1.body.result.message.parts[0].text, "Direct message response");
    assert.equal(v1.body.result.message.role, "ROLE_AGENT");
    const v03 = await rpc("SendMessage", textMsg("tck-message-response-2"), { version: null });
    assert.equal(v03.body.result.kind, "message");
    assert.equal(v03.body.result.parts[0].text, "Direct message response");
  });

  it("ListTasks filters by context, paginates with cursors, omits artifacts by default", async () => {
    const env = makeEnv();
    const a = await rpc("SendMessage", textMsg("list-a", { contextId: "ctx-list-225" }), { env });
    await rpc("SendMessage", textMsg("list-b", { contextId: "ctx-list-225" }), { env });
    await rpc("SendMessage", textMsg("list-c", { contextId: "ctx-other-225" }), { env });
    const ida = a.body.result.task.id;
    const all = await rpc("ListTasks", { contextId: "ctx-list-225" }, { env });
    assert.equal(all.body.error, undefined, JSON.stringify(all.body));
    assert.equal(all.body.result.tasks.length, 2);
    assert.equal(all.body.result.totalSize, 2);
    assert.equal(all.body.result.nextPageToken, "");
    assert.equal(all.body.result.pageSize, 50);
    for (const t of all.body.result.tasks) {
      assert.equal(t.contextId, "ctx-list-225");
      assert.equal("artifacts" in t, false);
    }
    const withArt = await rpc("ListTasks", { context_id: "ctx-list-225", include_artifacts: true }, { env });
    assert.ok(Array.isArray(withArt.body.result.tasks[0].artifacts));
    const p1 = await rpc("ListTasks", { contextId: "ctx-list-225", pageSize: 1 }, { env });
    assert.equal(p1.body.result.tasks.length, 1);
    assert.notEqual(p1.body.result.nextPageToken, "");
    const p2 = await rpc("ListTasks", { contextId: "ctx-list-225", pageSize: 1, pageToken: p1.body.result.nextPageToken }, { env });
    assert.equal(p2.body.result.tasks.length, 1);
    assert.equal(p2.body.result.nextPageToken, "");
    assert.notEqual(p1.body.result.tasks[0].id, p2.body.result.tasks[0].id);
    const none = await rpc("ListTasks", {}, { env });
    assert.deepEqual(none.body.result.tasks, []);
    assert.equal(none.body.result.nextPageToken, "");
    const got = await rpc("GetTask", { id: ida }, { env });
    assert.equal(got.body.result.id, ida);
  });

  it("reports version 2.38.0", async () => {
    const res = await worker.fetch(new Request(ORIGIN + "/health"), makeEnv(), ctx);
    assert.equal((await res.json()).version, "2.52.11");
  });
});

describe("v2.25.0 x402 Bazaar discovery metadata", () => {
  const PAID = ["/v1/preflight", "/v1/token-verdict", "/v1/batch-token-verdict", "/v1/address-report", "/v1/typed-data-report", "/v1/guard-report", "/v1/batch-guard-report", "/v1/x402-report"];
  it("all 8 paid endpoints advertise a spec-shaped bazaar extension in PAYMENT-REQUIRED", async () => {
    for (const p of PAID) {
      const res = await worker.fetch(new Request(ORIGIN + p, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" }), makeEnv(), ctx);
      assert.equal(res.status, 402, p);
      const pr = JSON.parse(Buffer.from(res.headers.get("payment-required"), "base64").toString("utf8"));
      const bz = pr.extensions.bazaar;
      assert.equal(bz.info.input.type, "http", p);
      assert.equal(bz.info.input.method, "POST", p);
      assert.equal(bz.info.input.bodyType, "json", p);
      assert.equal(typeof bz.info.input.body, "object", p);
      assert.equal(bz.schema.$schema, "https://json-schema.org/draft/2020-12/schema", p);
      assert.deepEqual(bz.schema.required, ["input"], p);
      assert.equal(bz.schema.properties.input.properties.body.type, "object", p);
      assert.ok(/^https:\/\//.test(pr.resource.url), p);
      assert.equal(typeof pr.accepts[0].asset, "string", p);
    }
  });
});
