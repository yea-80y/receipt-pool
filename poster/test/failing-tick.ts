// Loaded before main.ts by stop.test.ts (node --import): every tick fails after its reads, at the cancels at the read,
// with an error of its own (not a cut), as a fault the tick does not expect would.

import { Engine } from "../src/engine.ts";

(Engine.prototype as unknown as { cancelCarried: () => Promise<void> }).cancelCarried = async () => {
  throw new Error("the cancels at the read failed (planted by the test)");
};
