import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http, { type Server } from "node:http";
import type { AddressInfo } from "node:net";

const TOKEN = "test-ingest-token-0123456789";
process.env.SENTINEL_INGEST_TOKEN = TOKEN;
delete process.env.VERCEL;
const api = await import("../api/index.ts");
const { default: app, MemoryStore, RedisStore, setStore, parseIngest, findRedisRestEnv } = api;

let server: Server;
let base = "";
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => server.close());
beforeEach(() => setStore(new MemoryStore()));

const ingest = (body: unknown, token: string | null = TOKEN) =>
  fetch(`${base}/api/ingest`, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
const dashboard = async () => (await fetch(`${base}/api/dashboard`)).json();

const batch = (host = "web-01") => ({
  host,
  events: [
    { timestamp: new Date().toISOString(), category: "BRUTE_FORCE", impact: "HIGH", ip: "185.220.101.4", details: { user: "root", failures_in_window: 5 } },
    { timestamp: new Date().toISOString(), category: "SUDO_VIOLATION", impact: "MEDIUM", details: { user: "guest", command: "/bin/sh" } },
  ],
  blocks: [{ action: "block", ip: "185.220.101.4", reason: "Automated response to BRUTE_FORCE", expiry: new Date(Date.now() + 30 * 60_000).toISOString(), dryRun: false }],
  heartbeat: { uptimeSeconds: 3600, linesPerMinute: 240, totalLines: 5000, cpuPercent: 37.5, dryRun: false, agentVersion: "1.0" },
});

test("dashboard is in demo mode until a server reports", async () => {
  const d = await dashboard();
  assert.equal(d.mode, "demo");
  assert.equal(d.storage.kind, "memory");
  assert.equal(d.storage.ingestEnabled, true);
  assert.ok(d.alerts.length > 0);
});

test("ingest rejects missing or wrong tokens", async () => {
  assert.equal((await ingest(batch(), null)).status, 401);
  assert.equal((await ingest(batch(), "wrong-token-wrong-token")).status, 401);
  assert.equal((await dashboard()).mode, "demo");
});

test("ingest validates the payload", async () => {
  assert.equal((await ingest({ events: [] })).status, 400);
  assert.equal((await ingest({ host: "bad host!" })).status, 400);
  assert.equal((await ingest({ host: "h", events: Array(201).fill({}) })).status, 400);
  const res = await ingest({ host: "h", events: [{ category: "X", impact: "NOPE" }, { category: "OK", impact: "LOW", ip: "not-an-ip" }] });
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).accepted, { events: 1, blocks: 0, unblocks: 0 });
});

test("ingested data switches the dashboard to live mode", async () => {
  const res = await ingest(batch());
  assert.equal(res.status, 200);
  const d = await dashboard();
  assert.equal(d.mode, "live");
  assert.equal(d.hosts.length, 1);
  assert.equal(d.hosts[0].name, "web-01");
  assert.equal(d.hosts[0].online, true);
  assert.equal(d.stats.logRatePerMinute, 240);
  assert.equal(d.stats.uptime, "0d 1h 0m");
  assert.equal(d.stats.threatsDetected, 2);
  assert.equal(d.stats.cpuUsage.at(-1).value, 38);
  assert.deepEqual(d.stats.threatDistribution.map((t: { name: string }) => t.name).sort(), ["SSH Brute Force", "Unauthorized Sudo"]);
  assert.equal(d.blocks.length, 1);
  assert.equal(d.blocks[0].ip, "185.220.101.4");
  const messages = d.alerts.map((a: { message: string }) => a.message);
  assert.ok(messages.includes("Failed SSH login for 'root' from 185.220.101.4 (5 failures in window)"));
  assert.ok(messages.includes("Blocked 185.220.101.4: SSH Brute Force"));
  assert.equal(d.blocks[0].reason, "SSH Brute Force");
  assert.ok(messages.includes("Unauthorized sudo by 'guest': /bin/sh"));
  // legacy endpoints serve the same live data
  assert.equal((await (await fetch(`${base}/api/active-blocks`)).json()).length, 1);
});

test("unblock removes the block and expired blocks are hidden", async () => {
  await ingest(batch());
  await ingest({ host: "web-01", blocks: [{ action: "unblock", ip: "185.220.101.4" }] });
  let d = await dashboard();
  assert.equal(d.blocks.length, 0);
  assert.match(d.alerts[0].message, /^Unblocked 185\.220\.101\.4/);
  assert.equal(d.alerts[0].type, "INFO");

  await ingest({ host: "web-01", blocks: [{ action: "block", ip: "203.0.113.9", reason: "x", expiry: new Date(Date.now() - 1000).toISOString() }] });
  d = await dashboard();
  assert.equal(d.blocks.length, 0);
});

test("block extensions update the expiry without a new event", async () => {
  await ingest(batch());
  const later = new Date(Date.now() + 60 * 60_000).toISOString();
  await ingest({ host: "web-01", blocks: [{ action: "block", ip: "185.220.101.4", reason: "r", expiry: later, extended: true }] });
  const d = await dashboard();
  assert.equal(d.alerts.filter((a: { source: string }) => a.source === "Firewall").length, 1);
  assert.equal(d.blocks[0].expiry, later);
});

test("event-only batches keep the last heartbeat metrics", async () => {
  await ingest(batch());
  await ingest({ host: "web-01", events: [{ category: "WEB_ATTACK", impact: "HIGH", ip: "103.77.192.4", details: { path: "/?id=1 UNION SELECT" } }] });
  const d = await dashboard();
  assert.equal(d.stats.logRatePerMinute, 240);
  assert.equal(d.alerts[0].message, "Attack payload in HTTP request from 103.77.192.4: /?id=1 UNION SELECT");
});

test("DELETE /api/ingest resets to demo mode (token required)", async () => {
  await ingest(batch());
  assert.equal((await fetch(`${base}/api/ingest`, { method: "DELETE" })).status, 401);
  const res = await fetch(`${base}/api/ingest`, { method: "DELETE", headers: { authorization: `Bearer ${TOKEN}` } });
  assert.equal(res.status, 200);
  assert.equal((await dashboard()).mode, "demo");
});

test("without storage (Vercel, no database) ingest returns 503 and dashboard stays demo", async () => {
  setStore(null);
  const res = await ingest(batch());
  assert.equal(res.status, 503);
  assert.match((await res.json()).error, /Upstash Redis/);
  const d = await dashboard();
  assert.equal(d.mode, "demo");
  assert.equal(d.storage.configured, false);
});

test("future timestamps are clamped and details are sanitised", () => {
  const now = Date.parse("2026-12-15T12:00:00Z");
  const p = parseIngest({
    host: "h",
    events: [{ category: "brute force!", impact: "HIGH", timestamp: "2030-01-01T00:00:00Z", details: { a: "x".repeat(1000), b: { nested: 1 }, c: 5 } }],
  }, now);
  assert.equal(p.events[0].timestamp, "2026-12-15T12:00:00.000Z");
  assert.equal(p.events[0].category, "BRUTE_FORCE_");
  assert.equal((p.events[0].details.a as string).length, 300);
  assert.equal(p.events[0].details.b, undefined);
  assert.equal(p.events[0].details.c, 5);
});

// --- Redis store against a fake Upstash REST server -------------------------

function fakeUpstash(token: string) {
  const lists = new Map<string, string[]>();
  const hashes = new Map<string, Map<string, string>>();
  const run = (cmd: string[]): unknown => {
    const [name, key, ...args] = cmd;
    switch (name.toUpperCase()) {
      case "LPUSH": { const l = lists.get(key) ?? []; for (const v of args) l.unshift(v); lists.set(key, l); return l.length; }
      case "LTRIM": { const l = lists.get(key) ?? []; lists.set(key, l.slice(Number(args[0]), Number(args[1]) + 1)); return "OK"; }
      case "LRANGE": return (lists.get(key) ?? []).slice(Number(args[0]), Number(args[1]) + 1);
      case "HSET": { const h = hashes.get(key) ?? new Map(); let n = 0; for (let i = 0; i < args.length; i += 2) { if (!h.has(args[i])) n++; h.set(args[i], args[i + 1]); } hashes.set(key, h); return n; }
      case "HDEL": { const h = hashes.get(key); let n = 0; for (const f of args) if (h?.delete(f)) n++; return n; }
      case "HGET": return hashes.get(key)?.get(args[0]) ?? null;
      case "HGETALL": return [...(hashes.get(key) ?? new Map()).entries()].flat();
      case "DEL": { let n = 0; for (const k of [key, ...args]) { if (lists.delete(k)) n++; if (hashes.delete(k)) n++; } return n; }
      default: throw new Error(`ERR unknown command '${name}'`);
    }
  };
  return http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.headers.authorization !== `Bearer ${token}`) { res.writeHead(401); return res.end('{"error":"Unauthorized"}'); }
      if (req.url !== "/pipeline") { res.writeHead(404); return res.end(); }
      const cmds = JSON.parse(body) as string[][];
      assert.ok(cmds.every((c) => c.every((x) => typeof x === "string")), "all args must be strings");
      const out = cmds.map((c) => { try { return { result: run(c) }; } catch (e) { return { error: (e as Error).message }; } });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(out));
    });
  });
}

test("RedisStore works end-to-end through the API", async () => {
  const fake = fakeUpstash("upstash-token");
  fake.listen(0);
  await new Promise((r) => fake.once("listening", r));
  const url = `http://127.0.0.1:${(fake.address() as AddressInfo).port}/`;
  try {
    setStore(new RedisStore(url, "upstash-token"));
    assert.equal((await ingest(batch("db-01"))).status, 200);
    await ingest(batch("db-01"));
    const d = await dashboard();
    assert.equal(d.mode, "live");
    assert.equal(d.storage.kind, "redis");
    assert.equal(d.hosts[0].name, "db-01");
    assert.equal(d.alerts.length, 6);
    assert.equal(d.blocks.length, 1);
    const reset = await fetch(`${base}/api/ingest`, { method: "DELETE", headers: { authorization: `Bearer ${TOKEN}` } });
    assert.equal(reset.status, 200);
    assert.equal((await dashboard()).mode, "demo");

    setStore(new RedisStore(url, "wrong"));
    const bad = await dashboard();
    assert.equal(bad.mode, "demo");
    assert.equal(bad.storage.error, "Database unreachable");
  } finally {
    fake.close();
  }
});

test("finds Upstash variables with default, custom-prefixed and Upstash-console names", () => {
  assert.equal(findRedisRestEnv({ KV_REST_API_URL: "u", KV_REST_API_TOKEN: "t" })?.name, "KV_REST_API_URL");
  assert.deepEqual(findRedisRestEnv({ STORAGE_KV_REST_API_URL: "u2", STORAGE_KV_REST_API_TOKEN: "t2" }), { url: "u2", token: "t2", name: "STORAGE_KV_REST_API_URL" });
  assert.equal(findRedisRestEnv({ UPSTASH_REDIS_REST_URL: "u", UPSTASH_REDIS_REST_TOKEN: "t" })?.name, "UPSTASH_REDIS_REST_URL");
  assert.equal(findRedisRestEnv({ MY_UPSTASH_REDIS_REST_URL: "u", MY_UPSTASH_REDIS_REST_TOKEN: "t" })?.name, "MY_UPSTASH_REDIS_REST_URL");
  assert.equal(findRedisRestEnv({ REDIS_URL: "redis://x" }), null);
  assert.equal(findRedisRestEnv({ KV_REST_API_URL: "u" }), null);
});
