import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { inbox } from "../src/inbox.ts";
import { Store } from "../src/store.ts";

let dir: string, store: Store, server: Server, url: string;
const now = { t: 1_000_000_000_000 };
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rp-inbox-"));
  store = Store.open(dir);
  server = createServer(inbox(store, { tillTokens: ["till-secret"], openPerMinute: 3 }, () => now.t));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => {
  server.close();
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

const post = (path: string, body: Uint8Array | string, token?: string) =>
  fetch(url + path, { method: "POST", body: typeof body === "string" ? body : Buffer.from(body), headers: token ? { authorization: `Bearer ${token}` } : {} });

test("open: the same answer whatever comes in; only 160 bytes under the rate limit are kept", async () => {
  const before = store.entries.size;
  const answers = [];
  for (const body of [randomBytes(160), randomBytes(10), randomBytes(161), randomBytes(160), randomBytes(160), randomBytes(160)]) {
    const r = await post("/v1/open", body);
    answers.push([r.status, await r.text()]);
  }
  assert.ok(answers.every(([s, t]) => s === 204 && t === ""));
  assert.equal(store.entries.size - before, 3, "three of the four good ones: the limit is 3 a minute");
  now.t += 60_000;
  await post("/v1/open", randomBytes(160));
  assert.equal(store.entries.size - before, 4);
  assert.ok([...store.entries.values()].every((x) => x.source === "open"));
});

test("open: a limit of 0 turns the endpoint off, with the same answer", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-inbox-off-"));
  const s = Store.open(d);
  const off = createServer(inbox(s, { tillTokens: [], openPerMinute: 0 }, () => now.t));
  await new Promise<void>((r) => off.listen(0, "127.0.0.1", r));
  const r = await fetch(`http://127.0.0.1:${(off.address() as AddressInfo).port}/v1/open`, { method: "POST", body: randomBytes(160) });
  assert.equal(r.status, 204);
  assert.equal(s.entries.size, 0);
  off.close();
  s.close();
  rmSync(d, { recursive: true, force: true });
});

test("till: a token, exactly 160 bytes, on disk before the answer", async () => {
  assert.equal((await post("/v1/till", randomBytes(160))).status, 401);
  assert.equal((await post("/v1/till", randomBytes(160), "wrong")).status, 401);
  assert.equal((await post("/v1/till", randomBytes(159), "till-secret")).status, 400);
  const e = randomBytes(160);
  assert.equal((await post("/v1/till", e, "till-secret")).status, 204);
  const reopened = Store.open(dir);
  assert.ok(reopened.entries.has(`0x${e.toString("hex")}`), "a second reader of the journal already sees it");
  reopened.close();
  assert.equal((await post("/v1/till", e, "till-secret")).status, 204, "a duplicate gets the same answer");
});

test("booking: an hour ahead, kept once", async () => {
  const s = Math.floor(now.t / 1000);
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 100 }))).status, 401);
  const soon = await post("/v1/booking", JSON.stringify({ start: s + 60, supply: 100 }), "till-secret");
  assert.equal(soon.status, 400);
  const ok = await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 100 }), "till-secret");
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { id: `${s + 3600}-6`, start: s + 3600, count: 6 });
  await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 100 }), "till-secret");
  assert.equal(store.bookings.length, 1);
  assert.equal((await post("/v1/nothing", "x", "till-secret")).status, 404);
});

test("booking: a bad body is a 400, never a crash; the number waiting is capped", async () => {
  const s = Math.floor(now.t / 1000);
  for (const body of ["null", "[]", "7", '"x"', '{"start":"1","supply":2}', '{"start":1}', "{", ""]) {
    assert.equal((await post("/v1/booking", body, "till-secret")).status, 400, body);
  }
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 100_001 }), "till-secret")).status, 400);
  // Still serving after all that.
  assert.equal((await post("/v1/till", randomBytes(160), "till-secret")).status, 204);

  const d = mkdtempSync(join(tmpdir(), "rp-inbox-cap-"));
  const st = Store.open(d);
  const capped = createServer(inbox(st, { tillTokens: ["t"], openPerMinute: 1, maxActiveBookings: 2 }, () => now.t));
  await new Promise<void>((r) => capped.listen(0, "127.0.0.1", r));
  const u = `http://127.0.0.1:${(capped.address() as AddressInfo).port}/v1/booking`;
  const book = (start: number) => fetch(u, { method: "POST", body: JSON.stringify({ start, supply: 100 }), headers: { authorization: "Bearer t" } });
  assert.equal((await book(s + 3600)).status, 200);
  assert.equal((await book(s + 3700)).status, 200);
  assert.equal((await book(s + 3800)).status, 429);
  assert.equal((await book(s + 3600)).status, 200, "a repeat of one held is still answered");
  capped.close();
  st.close();
  rmSync(d, { recursive: true, force: true });
});

test("a failed write is a 500 to the till, and the inbox keeps serving", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-inbox-broken-"));
  const st = Store.open(d);
  st.close(); // every write now fails
  const broken = createServer(inbox(st, { tillTokens: ["t"], openPerMinute: 5 }, () => now.t));
  await new Promise<void>((r) => broken.listen(0, "127.0.0.1", r));
  const u = `http://127.0.0.1:${(broken.address() as AddressInfo).port}`;
  const s = Math.floor(now.t / 1000);
  const h = { authorization: "Bearer t" };
  assert.equal((await fetch(`${u}/v1/booking`, { method: "POST", body: JSON.stringify({ start: s + 3600, supply: 10 }), headers: h })).status, 500);
  assert.equal((await fetch(`${u}/v1/till`, { method: "POST", body: randomBytes(160), headers: h })).status, 500);
  assert.equal((await fetch(`${u}/v1/open`, { method: "POST", body: randomBytes(160) })).status, 204);
  assert.equal((await fetch(`${u}/v1/booking`, { method: "POST", body: JSON.stringify({ start: s + 3601, supply: 10 }), headers: h })).status, 500);
  broken.close();
  rmSync(d, { recursive: true, force: true });
});
