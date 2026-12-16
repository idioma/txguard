// Reproducible TxGuard benchmark. Uses only FREE endpoints of TxGuard. node run-benchmark.mjs > results.json
import { readFileSync } from "fs";
const B = "https://txguard.aiutino-sfida.workers.dev";
const cases = JSON.parse(readFileSync(new URL("./cases.json", import.meta.url), "utf8"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const results = [];
for (const c of cases) {
  let res, ms, tries = 0;
  do {
    const t0 = Date.now();
    const r = await fetch(B + c.endpoint, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(c.input) });
    res = await r.json().catch(() => ({ error: "non-json " + r.status })); ms = Date.now() - t0; tries++;
    if (res.error) await sleep(4000);
  } while (res.error && tries < 3);
  const got = res.verdict || ("ERROR: " + res.error);
  const ok = c.expected.includes(got);
  results.push({ id: c.id, category: c.category, endpoint: c.endpoint, input: c.input, expected: c.expected, label_source: c.label_source, txguard: { verdict: got, reasonCodes: res.reasonCodes || [], block: res.simulatedAtBlock ?? null, latencyMs: ms, attempts: tries, signed: !!res.attestation }, pass: ok });
  console.error(c.id, got, ok ? "PASS" : "FAIL", ms + "ms");
  await sleep(1500);
}
const pass = results.filter((r) => r.pass).length;
const lat = results.map((r) => r.txguard.latencyMs).sort((a, b) => a - b);
console.log(JSON.stringify({ generatedAt: new Date().toISOString(), summary: { cases: results.length, passed: pass, medianLatencyMs: lat[Math.floor(lat.length / 2)] }, results }, null, 1));
