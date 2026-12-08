// The poster's inbox over HTTP. Tills (bearer token) hand in entries and announce bookings; a till's answer comes
// after the entry is on disk. The open endpoint takes a holder's entry: exactly 160 bytes in, nothing kept but the
// rate limit's counters, and the answer is sent BEFORE anything is checked or stored, so not even its timing says
// whether the entry was new, a repeat, over the limit, or carried a tag already waiting. A holder learns the
// outcome only from the stream, as anyone does.

import { createHash, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { makeBooking } from "./schedule.ts";
import type { Store } from "./store.ts";

export interface InboxConfig {
  tillTokens: string[];
  /** Open submissions per client address per minute; the rest are not stored (same answer). */
  openPerMinute: number;
}

const ENTRY = 160;

function readBody(req: IncomingMessage, limit: number): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const parts: Buffer[] = [];
    let size = 0;
    let over = false;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > limit) over = true;
      else parts.push(c);
    });
    req.on("end", () => resolve(over ? null : Buffer.concat(parts)));
    req.on("error", () => resolve(null));
  });
}

const digest = (s: string) => createHash("sha256").update(s).digest();

export function inbox(store: Store, cfg: InboxConfig, clock: () => number = () => Date.now()) {
  const tokens = cfg.tillTokens.map(digest);
  const isTill = (req: IncomingMessage) => {
    const h = req.headers.authorization ?? "";
    if (!h.startsWith("Bearer ")) return false;
    const d = digest(h.slice(7));
    let ok = false;
    for (const t of tokens) ok = timingSafeEqual(t, d) || ok;
    return ok;
  };
  const counts = new Map<string, { minute: number; n: number }>();
  const underLimit = (who: string) => {
    const minute = Math.floor(clock() / 60_000);
    const c = counts.get(who);
    if (!c || c.minute !== minute) {
      if (counts.size > 100_000) counts.clear();
      counts.set(who, { minute, n: 1 });
      return 1 <= cfg.openPerMinute;
    }
    c.n++;
    return c.n <= cfg.openPerMinute;
  };

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const end = (status: number, body?: string) => {
      res.writeHead(status, body ? { "content-type": "application/json" } : {});
      res.end(body);
    };
    if (req.method !== "POST") return end(404);
    if (req.url === "/v1/open") {
      const body = await readBody(req, ENTRY);
      const who = req.socket.remoteAddress ?? "";
      end(204);
      try {
        if (body && body.length === ENTRY && underLimit(who)) store.add(new Uint8Array(body), "open", clock());
      } catch {
        // A failed write loses this holder's entry; they see it missing from the stream and send it again.
      }
      return;
    }
    if (req.url === "/v1/till") {
      if (!isTill(req)) return end(401);
      const body = await readBody(req, ENTRY);
      if (!body || body.length !== ENTRY) return end(400, JSON.stringify({ error: "an entry is exactly 160 bytes" }));
      try {
        store.add(new Uint8Array(body), "till", clock());
      } catch {
        return end(500, JSON.stringify({ error: "not stored: send it again" }));
      }
      return end(204);
    }
    if (req.url === "/v1/booking") {
      if (!isTill(req)) return end(401);
      const body = await readBody(req, 1024);
      let q: { start?: unknown; supply?: unknown };
      try {
        q = JSON.parse(body?.toString("utf8") ?? "");
      } catch {
        return end(400, JSON.stringify({ error: "a booking is JSON {start, supply}" }));
      }
      const b = makeBooking(Math.floor(clock() / 1000), Number(q.start), Number(q.supply));
      if (typeof b === "string") return end(400, JSON.stringify({ error: b }));
      if (store.bookings.some((x) => x.id === b.id)) return end(200, JSON.stringify(b));
      store.addBooking(b, clock());
      return end(200, JSON.stringify(b));
    }
    return end(404);
  };
}
