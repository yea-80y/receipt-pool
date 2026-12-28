// Loaded before main.ts by stop.test.ts (node --import): the journal opens and reads as ever, and no write to it works.

import { openSync } from "node:fs";
import { join } from "node:path";
import { Store } from "../src/store.ts";

const open = Store.open;
Store.open = (dir: string) => {
  const store = open(dir);
  (store as unknown as { fd: number }).fd = openSync(join(dir, "journal"), "r");
  return store;
};
