// The poster's inbox over HTTP. Tills hand in entries and announce bookings, each request signed by the till's
// own key (till.ts); the poster knows tills by address only. A till's answer comes after the entry is on disk. The open endpoint takes a holder's entry: exactly 160 bytes in, nothing kept but the
// rate limit's counters, and the answer is sent BEFORE anything is checked or stored, so not even its timing says
// whether the entry was new, a repeat, over the limit, or carried a tag already waiting. A holder learns the
// outcome only from the stream, as anyone does.

import type { IncomingMessage, ServerResponse } from "node:http";
import { BOOKED_PLACES_PER_TICKET, bookingId, makeBooking } from "./schedule.ts";
import { signedBy } from "./till.ts";
import type { Store } from "./store.ts";

export interface InboxConfig {
  /** The tills' addresses, lowercase. */
  tills: ReadonlySet<string>;
  /** Open submissions per client address per minute; the rest are not stored (same answer). */
  openPerMinute: number;
  /** Bookings with items still to post, at most; a new one past this is refused (default 200). */
  maxActiveBookings?: number;
  /** Till places a booking gives each ticket (default BOOKED_PLACES_PER_TICKET); the same for both poster sets. */
  bookedPlacesPerTicket?: number;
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

const header = (req: IncomingMessage, name: string): string | undefined => {
  const v = req.headers[name];
  return typeof v === "string" ? v : undefined;
};

export function inbox(store: Store, cfg: InboxConfig, clock: () => number = () => Date.now()) {
  for (const s of cfg.tills) if (!/^0x[0-9a-f]{40}$/.test(s)) throw new Error(`till ${s}: a lowercase address`);
  /** A known till's address in the header: checked before the body is read, so strangers cost no signature check. */
  const claimsTill = (req: IncomingMessage) => cfg.tills.has((header(req, "x-till") ?? "").toLowerCase());
  const till = (req: IncomingMessage, path: string, body: Buffer) =>
    signedBy(cfg.tills, header(req, "x-till"), header(req, "x-till-signature"), path, new Uint8Array(body));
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

  // No request may take the process down: an unhandled rejection in a handler ends a Node process.
  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      await handle(req, res);
    } catch {
      if (!res.headersSent) {
        res.writeHead(500);
        res.end();
      }
    }
  };

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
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
      if (!claimsTill(req)) return end(401);
      const body = await readBody(req, ENTRY);
      if (!body || body.length !== ENTRY) return end(400, JSON.stringify({ error: "an entry is exactly 160 bytes" }));
      const from = till(req, "/v1/till", body);
      if (!from) return end(401);
      let got;
      try {
        got = store.add(new Uint8Array(body), from, clock());
      } catch {
        return end(500, JSON.stringify({ error: "not stored: send it again" }));
      }
      // Seen again, waiting or final, is success: requests are idempotent. Only a second, different entry at a tag
      // this till already has one waiting at is refused (spec: a till never has two entries for one tag waiting).
      if (got === "tag-waiting") return end(409, JSON.stringify({ error: "you have another entry waiting at this tag" }));
      return end(204);
    }
    if (req.url === "/v1/booking") {
      if (!claimsTill(req)) return end(401);
      const body = await readBody(req, 1024);
      if (!body) return end(400, JSON.stringify({ error: "a booking is at most 1,024 bytes" }));
      const from = till(req, "/v1/booking", body);
      if (!from) return end(401);
      let q: unknown;
      try {
        q = JSON.parse(body.toString("utf8"));
      } catch {
        q = null;
      }
      if (typeof q !== "object" || q === null || typeof (q as { start?: unknown }).start !== "number" || typeof (q as { supply?: unknown }).supply !== "number" || typeof (q as { ref?: unknown }).ref !== "string") {
        return end(400, JSON.stringify({ error: "a booking is JSON {start, supply, ref}: two numbers and the till's own name for it" }));
      }
      const { start, supply, ref } = q as { start: number; supply: number; ref: string };
      // One held is answered whenever it is sent again, its start past or not: a till whose first answer was lost must
      // not take it for refused. It is never changed: the same name for anything else is refused.
      const held = store.bookings.find((x) => x.id === bookingId(from, ref));
      if (held) return held.start === start && held.supply === supply ? end(200, JSON.stringify(held)) : end(409, JSON.stringify({ error: "you have another booking of this ref" }));
      const b = makeBooking(Math.floor(clock() / 1000), start, supply, from, ref, cfg.bookedPlacesPerTicket ?? BOOKED_PLACES_PER_TICKET);
      if (typeof b === "string") return end(400, JSON.stringify({ error: b }));
      if (store.activeBookings() >= (cfg.maxActiveBookings ?? 200)) return end(429, JSON.stringify({ error: "too many bookings waiting" }));
      store.addBooking(b, clock());
      return end(200, JSON.stringify(b));
    }
    return end(404);
  }
}
