// The program's start (main.ts), run as a program: the keys come from two owner-only files, the margin has no
// default, and the send operator is checked before the journal is even opened. A local JSON-RPC server stands in for
// the operators and records what it was asked.

import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

let server: Server;
let url = "";
/** How the server answers the txpool methods: with a pool, with null (nothing to show), or as an unknown method. */
let pool: "shows" | "null" | "unknown" = "unknown";
/** The one txpool method `pool` holds for (the others unknown), or all of them. */
let poolOnly: string | null = null;
/** When set, every gas key's nonce, so the program starts and ticks (every read of the stream still fails). */
let nonce: string | null = null;
const asked: string[] = [];
const dirs: string[] = [];

before(async () => {
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const msgs = JSON.parse(body) as { id: number; method: string }[] | { id: number; method: string };
      const list = Array.isArray(msgs) ? msgs : [msgs];
      const out = list.map((m) => {
        asked.push(m.method);
        if (m.method === "eth_getTransactionCount" && nonce !== null) return { jsonrpc: "2.0", id: m.id, result: nonce };
        if (m.method.startsWith("txpool_") && pool !== "unknown" && (poolOnly === null || m.method === poolOnly)) {
          return { jsonrpc: "2.0", id: m.id, result: pool === "shows" ? { pending: {}, queued: {} } : null };
        }
        return { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "method not found" } };
      });
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(Array.isArray(msgs) ? out : out[0]));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const a = server.address();
  url = `http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`;
});
after(() => {
  server.close();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

const key = () => `0x${randomBytes(32).toString("hex")}`;

/** Runs main.ts on a config (with key files written owner-only unless `mode` says otherwise). */
async function run(cfg: Record<string, unknown>, mode = 0o600, stopAfterMs = 60_000): Promise<{ code: number; err: string; out: string; dataDir: string }> {
  const { path, dataDir } = configured(cfg, mode);
  return new Promise((resolve) => {
    execFile(process.execPath, ["--import", "tsx", MAIN, path], { timeout: stopAfterMs }, (e, out, err) => {
      resolve({ code: e ? ((e as { code?: number }).code ?? -1) : 0, err: String(err), out: String(out), dataDir });
    });
  });
}

const MAIN = new URL("../src/main.ts", import.meta.url).pathname;

/**
 * The program, stopped once its output shows `done` or at `limitMs`: what a test waits for is a condition, so a loaded
 * machine makes it wait longer, never fail.
 */
async function runUntil(cfg: Record<string, unknown>, done: (out: string) => boolean, limitMs: number): Promise<{ out: string; err: string; done: boolean }> {
  const { path } = configured(cfg, 0o600);
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", MAIN, path], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    let reached = false;
    const limit = setTimeout(() => child.kill(), limitMs);
    child.stdout.on("data", (d) => {
      out += String(d);
      if (!reached && done(out)) {
        reached = true;
        child.kill();
      }
    });
    child.stderr.on("data", (d) => (err += String(d)));
    child.on("close", () => {
      clearTimeout(limit);
      resolve({ out, err, done: reached });
    });
  });
}

function configured(cfg: Record<string, unknown>, mode: number): { path: string; dataDir: string } {
  const d = mkdtempSync(join(tmpdir(), "rp-main-"));
  dirs.push(d);
  const posterKeysFile = join(d, "poster-keys.json");
  const gasKeysFile = join(d, "gas-keys.json");
  writeFileSync(posterKeysFile, JSON.stringify([key()]));
  writeFileSync(gasKeysFile, JSON.stringify([key()]));
  chmodSync(posterKeysFile, mode);
  chmodSync(gasKeysFile, 0o600);
  const dataDir = join(d, "data");
  const full = {
    mode: "poster",
    chainId: "84532",
    stream: `0x${"11".repeat(20)}`,
    operators: [
      { name: "a", url },
      { name: "b", url },
    ],
    sendUrl: url,
    posterKeysFile,
    gasKeysFile,
    tills: [],
    dataDir,
    inbox: { host: "127.0.0.1", port: 0, openPerMinute: 10 },
    ...cfg,
  };
  const path = join(d, "config.json");
  writeFileSync(path, JSON.stringify(full));
  return { path, dataDir };
}

test("a send operator that shows its pool is refused before the journal is opened, unless the config says it is the poster's own", async () => {
  pool = "shows";
  asked.length = 0;
  const shown = await run({ marginSeconds: 30 });
  assert.equal(shown.code, 1);
  assert.match(shown.err, /shows its pool/);
  assert.equal(existsSync(shown.dataDir), false, "nothing opened, nothing sent");
  assert.deepEqual(asked, ["txpool_status"]);
  asked.length = 0;
  const own = await run({ marginSeconds: 30, sendPrivate: true });
  assert.equal(own.code, 1);
  assert.ok(asked.includes("eth_getTransactionCount"), "past the check: the engine's start reads the gas key's nonce");
  // A null answer shows nothing; every method is asked before the start goes on.
  pool = "null";
  asked.length = 0;
  const nothing = await run({ marginSeconds: 30 });
  assert.doesNotMatch(nothing.err, /shows its pool/);
  assert.deepEqual(asked.slice(0, 3), ["txpool_status", "txpool_content", "txpool_inspect"]);
  assert.ok(asked.includes("eth_getTransactionCount"));
  // txpool_content or txpool_inspect alone shows the pool too.
  pool = "shows";
  for (const [only, upTo] of [["txpool_content", 2], ["txpool_inspect", 3]] as const) {
    poolOnly = only;
    asked.length = 0;
    const one = await run({ marginSeconds: 30 });
    assert.equal(one.code, 1);
    assert.match(one.err, new RegExp(`answers ${only}, so it shows its pool`));
    assert.equal(existsSync(one.dataDir), false);
    assert.deepEqual(asked, ["txpool_status", "txpool_content", "txpool_inspect"].slice(0, upTo));
  }
  poolOnly = null;
  pool = "unknown";
});

test("a config naming a setting turns replaced is refused, with the reason", async () => {
  for (const gone of [{ deadlineSeconds: 600 }, { handoverQuietBlocks: "3000" }, { standbyWindows: { under: 7, over: 13 } }]) {
    const r = await run({ marginSeconds: 30, ...gone });
    assert.equal(r.code, 1);
    assert.match(r.err, new RegExp(`${Object.keys(gone)[0]} is gone: turns from block times`));
    assert.equal(existsSync(r.dataDir), false);
  }
  const standby = await run({ marginSeconds: 30, mode: "standby" });
  assert.equal(standby.code, 1);
  assert.match(standby.err, /needs the main poster's published keys/);
});

test("the margin has no default; every other sending setting does", async () => {
  const none = await run({});
  assert.equal(none.code, 1);
  assert.match(none.err, /marginSeconds: required/);
  asked.length = 0;
  const set = await run({ marginSeconds: 30 });
  assert.equal(set.code, 1);
  assert.doesNotMatch(set.err, /Seconds/, "the engine took the defaults");
  assert.ok(asked.includes("eth_getTransactionCount"));
  assert.equal(existsSync(set.dataDir), true);
  // A setting given is the one the engine checks: a block time that is not whole seconds is refused.
  const block = await run({ marginSeconds: 30, blockSeconds: 0.5 });
  assert.equal(block.code, 1);
  assert.match(block.err, /blockSeconds: a whole number of seconds/);
});

test("a read that fails is logged on every tick it fails, never once for a run of them", async () => {
  nonce = "0x0";
  try {
    // A local server sets no rate limit: unpaced, ticks come every 0.2 s.
    const failed = (out: string, tag: string) => out.split("\n").filter((l) => l.includes(` read failed: ${tag}: `)).length;
    const tags = ["finalized", "safe", "latest"];
    const r = await runUntil({ marginSeconds: 30, tickSeconds: 0.2, rpc: { callsPerSecond: 1000 } }, (out) => tags.every((t) => failed(out, t) >= 3), 60_000);
    assert.ok(r.done, r.out + r.err);
    // Each tick logs all three, so the counts differ only by the tick cut short at the stop.
    const counts = tags.map((t) => failed(r.out, t));
    assert.ok(Math.max(...counts) - Math.min(...counts) <= 1, `${counts}`);
  } finally {
    nonce = null;
  }
});

test("a key file anyone else may read is refused", async () => {
  const r = await run({ marginSeconds: 30 }, 0o644);
  assert.equal(r.code, 1);
  assert.match(r.err, /readable by others/);
});
