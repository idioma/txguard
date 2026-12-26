import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ORIGIN = "https://txguard.aiutino-sfida.workers.dev";
const PAY_TO = "0xf6C8EdA067CAd4784F1DfB0bf17498795D6C3D60";
const ctx = { waitUntil() {}, passThroughOnException() {} };

function makeEnv() {
  const kvStore = new Map();
  return {
    PAY_TO,
    TXGUARD_KV: {
      async get(k) { return kvStore.get(k) ?? null; },
      async put(k, v) { kvStore.set(k, String(v)); },
    },
    ASSETS: { async fetch() { return new Response("asset", { status: 405 }); } },
  };
}

async function call(path, { method = "POST", body, headers = {}, env = makeEnv() } = {}) {
  const init = { method, headers: { ...headers } };
  if (body !== undefined) {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
    if (!init.headers["content-type"]) init.headers["content-type"] = "application/json";
  }
  return worker.fetch(new Request(ORIGIN + path, init), env, ctx);
}

const PAID = [
  "/v1/preflight",
  "/v1/token-verdict",
  "/v1/batch-token-verdict",
  "/v1/x402-report",
  "/v1/batch-guard-report",
  "/v1/guard-report",
  "/v1/address-report",
  "/v1/typed-data-report",
];

function decodePr(res) {
  const h = res.headers.get("payment-required");
  assert.ok(h, "PAYMENT-REQUIRED header");
  return JSON.parse(Buffer.from(h, "base64").toString("utf8"));
}

describe("v2.24.0 paid endpoints reject invalid payment before body validation", () => {
  it("all 8 paid endpoints return 402 + PAYMENT-REQUIRED for missing, malformed, and invalid payment with {}", async () => {
    const real = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("/verify")) return Response.json({ isValid: false, invalidReason: "invalid_signature" });
      if (u.includes("/settle")) return Response.json({ success: false, errorReason: "invalid_signature" });
      return real(url);
    };
    try {
      for (const path of PAID) {
        for (const headers of [{}, { "payment-signature": "e30=" }, { "payment-signature": "%%%bad%%%" }, { "x-payment": "not-base64!!!" }]) {
          const res = await call(path, { body: {}, headers });
          assert.equal(res.status, 402, path + " " + JSON.stringify(headers));
          const pr = decodePr(res);
          assert.equal(pr.x402Version, 2);
          assert.ok(Array.isArray(pr.accepts) && pr.accepts.length > 0);
          const body = await res.json();
          assert.equal(typeof body.error, "string");
          assert.doesNotMatch(body.error, /must be a 0x address|tx' object is required/);
        }
      }
    } finally {
      globalThis.fetch = real;
    }
  });

  it("MCP invalid payment in _meta x402/payment is an x402 rejection even with placeholder arguments", async () => {
    const real = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("/verify")) return Response.json({ isValid: false, invalidReason: "invalid_signature" });
      return real(url);
    };
    try {
      const payment = {
        x402Version: 2,
        accepted: { scheme: "exact", network: "eip155:8453", payTo: PAY_TO },
        payload: { signature: "0x" + "00".repeat(65), authorization: { from: "0x000000000000000000000000000000000000dEaD", to: PAY_TO, value: "10000", validAfter: "0", validBefore: "9999999999", nonce: "0x" + "11".repeat(32) } },
      };
      const res = await call("/mcp", { body: { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "tx_preflight", arguments: {}, _meta: { "x402/payment": payment } } } });
      const j = await res.json();
      assert.equal(j.result.isError, true);
      const challenge = j.result.structuredContent;
      assert.equal(challenge.x402Version, 2);
      assert.ok(Array.isArray(challenge.accepts) && challenge.accepts.length > 0);
      assert.match(String(challenge.error), /payment invalid/);
      assert.doesNotMatch(JSON.stringify(j), /must be a 0x address/);
    } finally {
      globalThis.fetch = real;
    }
  });
});

describe("v2.24.0 A2A TCK JSON-RPC conformance", () => {
  const rpc = async (method, params, headers = {}, env = makeEnv(), path = "/a2a") => {
    const res = await call(path, { env, headers, body: { jsonrpc: "2.0", id: 1, method, params } });
    return res.json();
  };

  it("unsupported push notifications return -32003 and streaming returns -32004", async () => {
    const push = await rpc("CreateTaskPushNotificationConfig", { taskId: "t", pushNotificationConfig: { url: "https://example.com" } }, { "A2A-Version": "1.0" });
    assert.equal(push.error.code, -32003);
    assert.ok(Array.isArray(push.error.data));
    assert.equal(push.error.data[0].reason, "PUSH_NOTIFICATION_NOT_SUPPORTED");
    const stream = await rpc("SendStreamingMessage", { message: { role: "ROLE_USER", parts: [{ text: "x" }], messageId: "s" } }, { "A2A-Version": "1.0" });
    assert.equal(stream.error.code, -32004);
    const legacy = await rpc("message/stream", { message: { role: "user", parts: [{ kind: "text", text: "x" }], messageId: "s2" } });
    assert.equal(legacy.error.code, -32004);
  });

  it("unsupported A2A-Version returns -32009 and GetExtendedAgentCard is unsupported on 1.0", async () => {
    const v = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "version test" }], messageId: "v" } }, { "A2A-Version": "99.0" });
    assert.equal(v.error.code, -32009);
    assert.equal(v.result, undefined);
    const ext = await rpc("GetExtendedAgentCard", {}, { "A2A-Version": "1.0" });
    assert.equal(ext.error.code, -32004);
  });

  it("unknown task errors use -32001 and ErrorInfo data array", async () => {
    const g = await rpc("GetTask", { id: "nonexistent-err-test" }, { "A2A-Version": "1.0" });
    assert.equal(g.error.code, -32001);
    assert.ok(Array.isArray(g.error.data));
    assert.equal(g.error.data[0]["@type"], "type.googleapis.com/google.rpc.ErrorInfo");
    assert.equal(g.error.data[0].domain, "a2a-protocol.org");
    assert.equal(g.error.data[0].reason, "TASK_NOT_FOUND");
  });

  it("POST / accepts A2A JSON-RPC and v1 SendMessage wraps result.task with TASK_STATE enums", async () => {
    const j = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "hello" }], messageId: "tck-complete-task-1" } }, { "A2A-Version": "1.0" }, makeEnv(), "/");
    assert.equal(j.error, undefined, JSON.stringify(j).slice(0, 300));
    assert.ok(j.result.task, JSON.stringify(j).slice(0, 400));
    assert.equal(j.result.task.status.state, "TASK_STATE_COMPLETED");
    assert.equal(j.result.task.kind, undefined);
    assert.equal(j.result.task.status.message.role, "ROLE_AGENT");
    assert.equal(j.result.task.status.message.kind, undefined);
  });

  it("0.3 clients still receive an unwrapped task", async () => {
    const j = await rpc("message/send", { message: { role: "user", messageId: "m", parts: [{ kind: "text", text: "hello" }] } });
    assert.equal(j.result.kind, "task");
    assert.equal(j.result.status.state, "completed");
  });

  it("TCK input-required scenario stays cancelable, terminal cancel is -32002, terminal send is -32004", async () => {
    const env = makeEnv();
    const working = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "TCK prerequisite task creation" }], messageId: "tck-input-required-abc" } }, { "A2A-Version": "1.0" }, env);
    assert.equal(working.result.task.status.state, "TASK_STATE_INPUT_REQUIRED", JSON.stringify(working).slice(0, 400));
    const wid = working.result.task.id;
    const canceled = await rpc("CancelTask", { id: wid }, { "A2A-Version": "1.0" }, env);
    assert.equal(canceled.error, undefined, JSON.stringify(canceled));
    assert.equal(canceled.result.status.state, "TASK_STATE_CANCELED");

    const done = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "done" }], messageId: "tck-complete-task-abc" } }, { "A2A-Version": "1.0" }, env);
    const tid = done.result.task.id;
    const got = await rpc("GetTask", { id: tid }, { "A2A-Version": "1.0" }, env);
    assert.equal(got.result.id, tid);
    assert.equal(got.result.status.state, "TASK_STATE_COMPLETED");
    const cancelDone = await rpc("CancelTask", { id: tid }, { "A2A-Version": "1.0" }, env);
    assert.equal(cancelDone.error.code, -32002);
    const follow = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "Follow-up to terminal task" }], messageId: "tck-terminal", taskId: tid } }, { "A2A-Version": "1.0" }, env);
    assert.equal(follow.error.code, -32004, JSON.stringify(follow));
    const mismatch = await rpc("SendMessage", { message: { role: "ROLE_USER", parts: [{ text: "bad ctx" }], messageId: "mm", taskId: tid, contextId: "wrong" } }, { "A2A-Version": "1.0" }, env);
    assert.ok(mismatch.error, JSON.stringify(mismatch));
  });
});
