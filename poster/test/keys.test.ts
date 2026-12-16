import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keccakString, toHex } from "../../src/index.ts";
import { readKeyFile, readPosterSet } from "../src/keys.ts";

const key = (label: string) => toHex(keccakString(`receipt-pool poster test: ${label}`));
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function file(dir: string, name: string, body: unknown, mode = 0o600): string {
  const p = join(dir, name);
  writeFileSync(p, typeof body === "string" ? body : JSON.stringify(body));
  chmodSync(p, mode);
  return p;
}

test("poster keys and gas keys come from two owner-only files, paired one to one", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-keys-"));
  dirs.push(d);
  const poster = file(d, "poster.json", [key("p0"), key("p1")]);
  const gas = file(d, "gas.json", [key("g0"), key("g1")]);
  assert.deepEqual(readPosterSet(poster, gas), { poster: [key("p0"), key("p1")], gas: [key("g0"), key("g1")] });
  for (const mode of [0o640, 0o604, 0o660, 0o644]) {
    assert.throws(() => readPosterSet(file(d, `p${mode}.json`, [key("p0")], mode), file(d, `g${mode}.json`, [key("g0")])), /readable by others/, `poster file mode ${mode.toString(8)}`);
    assert.throws(() => readPosterSet(file(d, `p2${mode}.json`, [key("p0")]), file(d, `g2${mode}.json`, [key("g0")], mode)), /readable by others/, `gas file mode ${mode.toString(8)}`);
  }
  assert.throws(() => readPosterSet(poster, poster), /separate files/);
  assert.throws(() => readPosterSet(poster, file(d, "one.json", [key("g0")])), /one gas key per poster key/);
  assert.throws(() => readPosterSet(poster, file(d, "cross.json", [key("g0"), key("p1")])), /listed twice/);
  assert.throws(() => readKeyFile(file(d, "empty.json", [])), /JSON array/);
  assert.throws(() => readKeyFile(file(d, "obj.json", { k: key("p0") })), /JSON array/);
  assert.throws(() => readKeyFile(file(d, "short.json", [key("p0").slice(0, 64)])), /64 hex digits/);
  assert.throws(() => readKeyFile(file(d, "num.json", [7])), /64 hex digits/);
});
