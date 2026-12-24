import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { addressOf, keccakString, toHex, type Bytes } from "../../src/index.ts";
import { inbox } from "../src/inbox.ts";
import { signSubmission } from "../src/till.ts";
import { Store } from "../src/store.ts";

type Hex = `0x${string}`;
// Test keys from public labels.
const KEY = keccakString("receipt-pool poster test: till A");
const ME = toHex(addressOf(KEY)) as Hex;
const STRANGER = keccakString("receipt-pool poster test: not a till");
const TILLS = new Set([ME]);

let dir: string, store: Store, server: Server, url: string;
const now = { t: 1_000_000_000_000 };
before(async () => {
  dir = mkdtempSync(join(tmpdir(), "rp-inbox-"));
  store = Store.open(dir);
  server = createServer(inbox(store, { tills: TILLS, openPerMinute: 3 }, () => now.t));
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
after(() => {
  server.close();
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

const bytes = (b: Uint8Array | string): Bytes => (typeof b === "string" ? new TextEncoder().encode(b) : new Uint8Array(b));

interface Signer {
  key?: Bytes;
  /** The address claimed in the header (default: the key's own). */
  as?: Hex;
  /** The path the signature is made for (default: the request's). */
  path?: string;
  /** The body the signature is made over (default: the request's). */
  over?: Uint8Array | string;
}

function headers(path: string, body: Uint8Array | string, s: Signer | null): Record<string, string> {
  if (!s) return {};
  const key = s.key ?? KEY;
  return signSubmission(key, s.path ?? path, bytes(s.over ?? body), s.as ?? (toHex(addressOf(key)) as Hex));
}

const post = (path: string, body: Uint8Array | string, s: Signer | null = {}, base = url) =>
  fetch(base + path, { method: "POST", body: typeof body === "string" ? body : Buffer.from(body), headers: headers(path, body, s) });

test("open: the same answer whatever comes in; only 160 bytes under the rate limit are kept", async () => {
  const before = store.entries.size;
  const answers = [];
  for (const body of [randomBytes(160), randomBytes(10), randomBytes(161), randomBytes(160), randomBytes(160), randomBytes(160)]) {
    const r = await post("/v1/open", body, null);
    answers.push([r.status, await r.text()]);
  }
  assert.ok(answers.every(([s, t]) => s === 204 && t === ""));
  assert.equal(store.entries.size - before, 3, "three of the four good ones: the limit is 3 a minute");
  now.t += 60_000;
  await post("/v1/open", randomBytes(160), null);
  assert.equal(store.entries.size - before, 4);
  assert.ok([...store.entries.values()].every((x) => x.source === "open"));
});

test("open: a limit of 0 turns the endpoint off, with the same answer", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-inbox-off-"));
  const s = Store.open(d);
  const off = createServer(inbox(s, { tills: new Set(), openPerMinute: 0 }, () => now.t));
  await new Promise<void>((r) => off.listen(0, "127.0.0.1", r));
  const r = await fetch(`http://127.0.0.1:${(off.address() as AddressInfo).port}/v1/open`, { method: "POST", body: randomBytes(160) });
  assert.equal(r.status, 204);
  assert.equal(s.entries.size, 0);
  off.close();
  s.close();
  rmSync(d, { recursive: true, force: true });
});

test("till: signed by a listed till over this path and these bytes, exactly 160 bytes, on disk before the answer", async () => {
  const e = randomBytes(160);
  assert.equal((await post("/v1/till", e, null)).status, 401, "unsigned");
  assert.equal((await post("/v1/till", e, { key: STRANGER })).status, 401, "a till not listed");
  assert.equal((await post("/v1/till", e, { key: STRANGER, as: ME })).status, 401, "a listed address, another key");
  assert.equal((await post("/v1/till", e, { path: "/v1/booking" })).status, 401, "signed for another path");
  assert.equal((await post("/v1/till", e, { over: randomBytes(160) })).status, 401, "signed over other bytes");
  assert.equal((await post("/v1/till", randomBytes(159))).status, 400);
  assert.equal(store.entries.has(`0x${e.toString("hex")}`), false, "nothing refused was kept");
  assert.equal((await post("/v1/till", e)).status, 204);
  const reopened = Store.open(dir);
  const kept = reopened.entries.get(`0x${e.toString("hex")}`);
  assert.equal(kept?.source, ME, "kept under the till that signed it, read back from the journal");
  reopened.close();
  assert.equal((await post("/v1/till", e)).status, 204, "a repeat (a replay too) gets the same answer and changes nothing");
  const sameTag = Buffer.from(e);
  sameTag[100] = sameTag[100]! ^ 1;
  assert.equal((await post("/v1/till", sameTag)).status, 409, "another entry of this till's is waiting at the tag");
  assert.equal(store.entries.has(`0x${sameTag.toString("hex")}`), false);
});

test("booking: signed by a till, an hour ahead, kept once, for that till", async () => {
  const s = Math.floor(now.t / 1000);
  const body = JSON.stringify({ start: s + 3600, supply: 100, ref: "gig-1" });
  assert.equal((await post("/v1/booking", body, null)).status, 401);
  assert.equal((await post("/v1/booking", body, { key: STRANGER, as: ME })).status, 401);
  assert.equal((await post("/v1/booking", body, { path: "/v1/till" })).status, 401);
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 60, supply: 100, ref: "gig-1" }))).status, 400);
  const held = { id: `${ME}-gig-1`, start: s + 3600, supply: 100, count: 17, till: ME };
  const ok = await post("/v1/booking", body);
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), held);
  // Sent again because the first answer was lost: the same answer, though its start is less than an hour off by now.
  now.t += 3_000_000;
  const again = await post("/v1/booking", body);
  now.t -= 3_000_000;
  assert.deepEqual([again.status, await again.json()], [200, held]);
  assert.deepEqual(store.bookings, [held]);
  // Never changed under its name; another of the same start and supply is another booking.
  for (const other of [{ start: s + 3601, supply: 100 }, { start: s + 3600, supply: 101 }]) assert.equal((await post("/v1/booking", JSON.stringify({ ...other, ref: "gig-1" }))).status, 409);
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 100, ref: "gig-2" }))).status, 200);
  assert.equal(store.bookings.length, 2);
  const reopened = Store.open(dir);
  assert.deepEqual(reopened.bookings, store.bookings, "on disk as answered");
  reopened.close();
  assert.equal((await post("/v1/nothing", "x")).status, 404);
});

test("booking: a bad body is a 400, never a crash; the number waiting is capped", async () => {
  const s = Math.floor(now.t / 1000);
  for (const body of ["null", "[]", "7", '"x"', '{"start":"1","supply":2,"ref":"a"}', '{"start":1,"ref":"a"}', `{"start":${s + 3600},"supply":2}`, `{"start":${s + 3600},"supply":2,"ref":7}`, `{"start":${s + 3600},"supply":2,"ref":"a b"}`, "{", ""]) {
    assert.equal((await post("/v1/booking", body)).status, 400, body);
  }
  assert.equal((await post("/v1/booking", "x".repeat(1025))).status, 400);
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 100_001, ref: "a" }))).status, 400);
  // Still serving after all that.
  assert.equal((await post("/v1/till", randomBytes(160))).status, 204);

  const d = mkdtempSync(join(tmpdir(), "rp-inbox-cap-"));
  const st = Store.open(d);
  const capped = createServer(inbox(st, { tills: TILLS, openPerMinute: 1, maxActiveBookings: 2 }, () => now.t));
  await new Promise<void>((r) => capped.listen(0, "127.0.0.1", r));
  const u = `http://127.0.0.1:${(capped.address() as AddressInfo).port}`;
  const book = (start: number) => post("/v1/booking", JSON.stringify({ start, supply: 100, ref: `at-${start}` }), {}, u);
  assert.equal((await book(s + 3600)).status, 200);
  assert.equal((await book(s + 3700)).status, 200);
  assert.equal((await book(s + 3800)).status, 429);
  assert.equal((await book(s + 3600)).status, 200, "a repeat of one held is still answered");
  // Time alone ends none: this set may still have them to post. The other set's batch at or past the first
  // one's last item (the 17th, due 3,388 s in) does.
  const was = now.t;
  now.t += 9 * 3_600_000;
  assert.equal((await book(s + 11 * 3600)).status, 429);
  st.bookedFrom = s + 3600 + 3387;
  assert.equal((await book(s + 11 * 3600)).status, 429);
  st.bookedFrom = s + 3600 + 3388;
  assert.equal((await book(s + 11 * 3600)).status, 200);
  now.t = was;
  capped.close();
  st.close();
  rmSync(d, { recursive: true, force: true });
});

test("a failed write is a 500 to the till, and the inbox keeps serving", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-inbox-broken-"));
  const st = Store.open(d);
  st.close(); // every write now fails
  const broken = createServer(inbox(st, { tills: TILLS, openPerMinute: 5 }, () => now.t));
  await new Promise<void>((r) => broken.listen(0, "127.0.0.1", r));
  const u = `http://127.0.0.1:${(broken.address() as AddressInfo).port}`;
  const s = Math.floor(now.t / 1000);
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 3600, supply: 10, ref: "a" }), {}, u)).status, 500);
  assert.equal((await post("/v1/till", randomBytes(160), {}, u)).status, 500);
  assert.equal((await post("/v1/open", randomBytes(160), null, u)).status, 204);
  assert.equal((await post("/v1/booking", JSON.stringify({ start: s + 3601, supply: 10, ref: "b" }), {}, u)).status, 500);
  broken.close();
  rmSync(d, { recursive: true, force: true });
});

test("the inbox refuses a till list that is not lowercase addresses", () => {
  assert.throws(() => inbox(store, { tills: new Set([ME.toUpperCase()]), openPerMinute: 1 }));
});
