// Loaded before main.ts by stop.test.ts (node --import): every tick of the engine never ends, whatever its signal, as a
// tick held by a request no signal reaches. Only the program's own limit on a cut tick can end the program.

import { Engine } from "../src/engine.ts";

Engine.prototype.tick = () => new Promise(() => {});
