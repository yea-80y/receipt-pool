// The ticket secret of a sold seat: vectors/seat-secret.json holds every input of the formula and its result; the formula
// is recomputed here from the inputs alone, and for the cases that name a world, the library's reader must make the same
// secret (or refuse the sale as no-secret).

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { fromHex, toHex } from "../src/index.ts";
import { secretByReader, seatSecretOf } from "../scripts/lib/seat-secret-vectors.ts";
import { W } from "../scripts/lib/world-v2.ts";

const file = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors", "seat-secret.json");
const vectors = JSON.parse(readFileSync(file, "utf8")) as { cases: any[] };

test("the vectors hold a small-order case, a top-bit case and a plain one", () => {
  const names = vectors.cases.map((c) => c.name);
  for (const n of ["plain", "top-bit-set", "small-order-zero", "small-order-p"]) assert.ok(names.includes(n), n);
  assert.ok(vectors.cases.some((c) => c.secret === null) && vectors.cases.some((c) => c.secret !== null));
});

for (const c of vectors.cases) {
  test(`seat secret ${c.name}: the formula`, () => {
    const got = seatSecretOf({
      chainId: BigInt(c.chainId),
      pool: fromHex(c.pool),
      eventKey: fromHex(c.eventKey),
      book: fromHex(c.book),
      claimSecret: fromHex(c.claimSecret),
      keyPart: fromHex(c.keyPart),
      slot: c.slot,
    });
    assert.equal(got === null ? null : toHex(got), c.secret);
  });
  if (c.viaReader) {
    test(`seat secret ${c.name}: the reader`, () => {
      const book = fromHex(c.book);
      assert.ok(toHex(book) === toHex(W.book.addr) || toHex(book) === toHex(W.book2.addr));
      const got = secretByReader({ world: c.world, book, keyPart: fromHex(c.keyPart), slot: c.slot });
      assert.equal(got === null ? null : toHex(got), c.secret);
    });
  }
}
