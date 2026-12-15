import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";

delete process.env.GEMINI_API_KEY; // exercise the offline (rule-based) path
const { default: app, heuristicAnalysis } = await import("../api/index.ts");

let server: Server;
let base = "";

before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());

test("GET /api/stats returns dashboard telemetry", async () => {
  const res = await fetch(`${base}/api/stats`);
  assert.equal(res.status, 200);
  const s = await res.json();
  assert.equal(typeof s.activeUsers, "number");
  assert.match(s.uptime, /^\d+d \d+h \d+m$/);
  assert.equal(s.cpuUsage.length, 12);
  for (const p of s.cpuUsage) assert.ok(p.value >= 0 && p.value <= 100);
  assert.equal(s.threatDistribution.length, 4);
});

test("GET /api/alerts returns recent, valid alerts", async () => {
  const alerts = await (await fetch(`${base}/api/alerts`)).json();
  assert.ok(alerts.length > 0);
  for (const a of alerts) {
    assert.ok(["CRITICAL", "WARNING", "INFO"].includes(a.type));
    assert.ok(Date.parse(a.timestamp) <= Date.now());
  }
});

test("GET /api/active-blocks are always active (expiry in the future, <= 30 min)", async () => {
  const blocks = await (await fetch(`${base}/api/active-blocks`)).json();
  assert.ok(blocks.length > 0);
  for (const b of blocks) {
    const remaining = Date.parse(b.expiry) - Date.now();
    assert.ok(remaining > 0 && remaining <= 30 * 60_000, `remaining=${remaining}`);
  }
});

test("POST /api/analyze validates input", async () => {
  const post = (body: unknown) =>
    fetch(`${base}/api/analyze`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  assert.equal((await post({})).status, 400);
  assert.equal((await post({ logEntry: "   " })).status, 400);
  assert.equal((await post({ logEntry: 42 })).status, 400);
  assert.equal((await post({ logEntry: "x".repeat(4001) })).status, 413);
  const bad = await fetch(`${base}/api/analyze`, { method: "POST", headers: { "content-type": "application/json" }, body: "{not json" });
  assert.equal(bad.status, 400);
  assert.ok((await bad.json()).error);
});

test("POST /api/analyze works without a Gemini key (rule-based fallback)", async () => {
  const res = await fetch(`${base}/api/analyze`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ logEntry: "sshd[1]: Failed password for root from 185.220.101.4 port 22 ssh2" }),
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.source, "rules");
  assert.match(data.analysis, /HIGH severity/);
  assert.match(data.analysis, /185\.220\.101\.4/);
});

test("unknown /api route returns JSON 404", async () => {
  const res = await fetch(`${base}/api/nope`);
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: "Not found" });
});

test("heuristicAnalysis classifies common log lines", () => {
  assert.match(heuristicAnalysis("sudo:  guest : user NOT in sudoers ; TTY=pts/0 ; USER=root ; COMMAND=/bin/sh"), /Unauthorized sudo/);
  assert.match(heuristicAnalysis('1.2.3.4 - - [x] "GET /?id=1 UNION SELECT pass FROM users HTTP/1.1" 200 1'), /Web attack/);
  assert.match(heuristicAnalysis("Out of memory: Killed process 1 (java)"), /Out-of-memory/);
  assert.match(heuristicAnalysis("systemd[1]: Started Daily apt upgrade."), /No known threat/);
});
