import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { mkdirSync, rmSync } from "node:fs";
import { loadConfig } from "../src/config.ts";
import { Semaphore, QueueFullError } from "../src/core/semaphore.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { StoredObject } from "../src/storage/types.ts";
import pkg from "../package.json" with { type: "json" };
import { cleanupSpoolDirs, fakeUpstream, makeApp, sleep, sri, type FakeUpstream } from "./helpers.ts";

afterAll(cleanupSpoolDirs);

let upstreams: FakeUpstream[] = [];
function upstream(handler: Parameters<typeof fakeUpstream>[0]): FakeUpstream {
  const u = fakeUpstream(handler);
  upstreams.push(u);
  return u;
}
afterEach(() => {
  for (const u of upstreams) u.stop();
  upstreams = [];
});

const ZIP = "/golang.org/x/text/@v/v0.14.0.zip";
const zipBytes = new TextEncoder().encode("PK fake zip bytes");

describe("immutable", () => {
  test("a hit never touches upstream, even from a fresh process", async () => {
    const up = upstream((_req, path) => (path === ZIP ? new Response(zipBytes) : new Response("nope", { status: 404 })));
    const t = makeApp(up.url);

    const r1 = await t.get(`/go${ZIP}`);
    expect(r1.status).toBe(200);
    expect(r1.headers.get("x-bunten-cache")).toBe("MISS");
    expect(r1.headers.get("content-type")).toBe("application/zip");
    expect(new Uint8Array(await r1.arrayBuffer())).toEqual(zipBytes);

    const r2 = await t.get(`/go${ZIP}`);
    expect(r2.headers.get("x-bunten-cache")).toBe("HIT");
    expect(r2.headers.get("etag")).toBe(r1.headers.get("etag"));
    expect(new Uint8Array(await r2.arrayBuffer())).toEqual(zipBytes);

    // A second, independent instance sharing the storage (another pod).
    const t2 = makeApp(up.url, { storage: t.storage });
    const r3 = await t2.get(`/go${ZIP}`);
    expect(r3.headers.get("x-bunten-cache")).toBe("HIT");
    expect(r3.headers.get("etag")).toBe(r1.headers.get("etag"));
    await r3.arrayBuffer();

    expect(up.count(ZIP)).toBe(1);
    expect(t.app.metrics.cache.get({ ecosystem: "go", class: "immutable", result: "hit" })).toBe(1);
    expect(t.app.metrics.cache.get({ ecosystem: "go", class: "immutable", result: "miss" })).toBe(1);
  });

  test("write-once: an existing object is never overwritten", async () => {
    const storage = new MemoryStorage();
    expect(await storage.putIfAbsent("go/m/@v/v1.0.0.zip", new Blob([new Uint8Array([1])]), "application/zip")).toBe(true);
    expect(await storage.putIfAbsent("go/m/@v/v1.0.0.zip", new Blob([new Uint8Array([2])]), "application/zip")).toBe(false);
    const o = await storage.get("go/m/@v/v1.0.0.zip");
    expect(new Uint8Array(await new Response(o!.body).arrayBuffer())).toEqual(new Uint8Array([1]));
  });

  test("singleflight: concurrent misses cause one upstream fetch", async () => {
    const up = upstream(async () => {
      await sleep(50);
      return new Response(zipBytes);
    });
    const t = makeApp(up.url);
    const responses = await Promise.all(Array.from({ length: 20 }, () => t.get(`/go${ZIP}`)));
    for (const r of responses) {
      expect(r.status).toBe(200);
      expect(new Uint8Array(await r.arrayBuffer())).toEqual(zipBytes);
    }
    expect(up.count(ZIP)).toBe(1);
    expect(t.storage.writes).toBe(1);
  });

  test("If-None-Match on an immutable object returns 304", async () => {
    const up = upstream(() => new Response(zipBytes));
    const t = makeApp(up.url);
    const etag = (await t.get(`/go${ZIP}`)).headers.get("etag")!;
    const r = await t.get(`/go${ZIP}`, { headers: { "if-none-match": `"other", ${etag}` } });
    expect(r.status).toBe(304);
    expect(await r.text()).toBe("");
    expect(r.headers.get("etag")).toBe(etag);
  });

  test("HEAD returns headers without a body", async () => {
    const up = upstream(() => new Response(zipBytes));
    const t = makeApp(up.url);
    await (await t.get(`/go${ZIP}`)).arrayBuffer();
    const r = await t.get(`/go${ZIP}`, { method: "HEAD" });
    expect(r.status).toBe(200);
    expect(r.headers.get("etag")).toBeTruthy();
    expect(await r.text()).toBe("");
  });

  test("upstream 5xx on immutable -> 502 and nothing stored", async () => {
    const up = upstream(() => new Response("boom", { status: 500 }));
    const t = makeApp(up.url);
    const r = await t.get(`/go${ZIP}`);
    expect(r.status).toBe(502);
    expect(t.storage.writes).toBe(0);
    expect(t.app.metrics.upstreamErrors.get({ ecosystem: "go" })).toBe(1);
  });
});

describe("immutable fills: spooling, races and limits", () => {
  test("loser of a put race serves the stored (winner's) bytes, not its download", async () => {
    const winner = new TextEncoder().encode("bytes stored by another pod");
    class RacingStorage extends MemoryStorage {
      override async putIfAbsent(key: string, data: Blob, type: string): Promise<boolean> {
        await super.putIfAbsent(key, new Blob([winner]), type); // another pod wins first
        return super.putIfAbsent(key, data, type); // -> false
      }
    }
    const up = upstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { storage: new RacingStorage() });
    const r = await t.get(`/go${ZIP}`);
    expect(r.status).toBe(200);
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(winner);
    expect(t.spoolFiles()).toEqual([]);
  });

  test("winner of the put also serves by reading back from storage", async () => {
    let reads = 0;
    class CountingStorage extends MemoryStorage {
      override async get(key: string): Promise<StoredObject | null> {
        reads++;
        return super.get(key);
      }
    }
    const up = upstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { storage: new CountingStorage() });
    const r = await t.get(`/go${ZIP}`);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(zipBytes);
    expect(reads).toBe(2); // initial miss + read-back after the put
  });

  test("object missing on read-back -> 502", async () => {
    class VanishingStorage extends MemoryStorage {
      override async get(): Promise<StoredObject | null> {
        return null;
      }
    }
    const up = upstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { storage: new VanishingStorage() });
    expect((await t.get(`/go${ZIP}`)).status).toBe(502);
  });

  test("storage write failure -> 502 (not served from the spool), counted, spool cleaned", async () => {
    class BrokenStorage extends MemoryStorage {
      override async putIfAbsent(): Promise<boolean> {
        throw new Error("bucket unavailable");
      }
    }
    const up = upstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { storage: new BrokenStorage() });
    const r = await t.get(`/go${ZIP}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("storage write failed");
    expect(t.app.metrics.storageErrors.get({ ecosystem: "go" })).toBe(1);
    expect(t.spoolFiles()).toEqual([]);
  });

  test.each([
    ["with Content-Length", (body: Uint8Array) => new Response(body)],
    [
      "streamed without Content-Length",
      (body: Uint8Array) =>
        new Response(
          new ReadableStream({
            start(c) {
              for (let i = 0; i < body.byteLength; i += 1024) c.enqueue(body.subarray(i, i + 1024));
              c.close();
            },
          }),
        ),
    ],
  ])("body larger than BUNTEN_MAX_OBJECT_BYTES (%s) -> 502, nothing stored, spool empty", async (_n, make) => {
    const big = new Uint8Array(64 * 1024).fill(7);
    const up = upstream(() => make(big));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_OBJECT_BYTES: "8KiB" } });
    const r = await t.get(`/go${ZIP}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("too large");
    expect(t.storage.writes).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
  });

  test("a body under the cap is spooled, stored and the spool is emptied", async () => {
    const body = new Uint8Array(256 * 1024).map((_, i) => i % 251);
    const up = upstream(() => new Response(body));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_OBJECT_BYTES: "1MiB" } });
    const r = await t.get(`/go${ZIP}`);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(body);
    expect(t.storage.writes).toBe(1);
    expect(t.spoolFiles()).toEqual([]);
  });

  test("the fill semaphore limits concurrent upstream fetches for distinct keys", async () => {
    let inflight = 0;
    let peak = 0;
    const up = upstream(async () => {
      inflight++;
      peak = Math.max(peak, inflight);
      await sleep(30);
      inflight--;
      return new Response(zipBytes);
    });
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_FILLS: "2" } });
    const rs = await Promise.all(Array.from({ length: 8 }, (_, i) => t.get(`/go/m.io/x/@v/v1.0.${i}.zip`)));
    for (const r of rs) expect(r.status).toBe(200);
    expect(peak).toBe(2);
    expect(up.requests.length).toBe(8);
  });

  test("a full fill queue answers 503 with Retry-After", async () => {
    const up = upstream(async () => {
      await sleep(50);
      return new Response(zipBytes);
    });
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_FILLS: "1", BUNTEN_FILL_QUEUE: "1" } });
    const rs = await Promise.all(Array.from({ length: 3 }, (_, i) => t.get(`/go/m.io/x/@v/v1.0.${i}.zip`)));
    const statuses = rs.map((r) => r.status).sort();
    expect(statuses).toEqual([200, 200, 503]);
    const busy = rs.find((r) => r.status === 503)!;
    expect(busy.headers.get("retry-after")).toBe("1");
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "go", class: "immutable" })).toBe(1);
  });

  test("singleflight followers do not consume fill slots or queue places", async () => {
    const up = upstream(async () => {
      await sleep(30);
      return new Response(zipBytes);
    });
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_FILLS: "1", BUNTEN_FILL_QUEUE: "0" } });
    const rs = await Promise.all(Array.from({ length: 10 }, () => t.get(`/go${ZIP}`)));
    for (const r of rs) expect(r.status).toBe(200);
    expect(up.count(ZIP)).toBe(1);
  });
});

/** Storage whose write waits for `open()`, so a fill can be held while it owns its spool file. */
class GatedStorage extends MemoryStorage {
  private readonly gate = Promise.withResolvers<void>();
  private readonly reached = Promise.withResolvers<void>();
  /** Resolves when the first write has started. */
  readonly writing = this.reached.promise;
  open(): void {
    this.gate.resolve();
  }
  override async putIfAbsent(key: string, data: Blob, contentType: string): Promise<boolean> {
    this.reached.resolve();
    await this.gate.promise;
    return super.putIfAbsent(key, data, contentType);
  }
}

const chunked = (body: Uint8Array) =>
  new Response(
    new ReadableStream({
      start(c) {
        c.enqueue(body);
        c.close();
      },
    }),
  );

describe("spool disk budget", () => {
  const body = new Uint8Array(600).fill(7);

  test.each([
    ["with Content-Length", () => new Response(body)],
    ["streamed without Content-Length", () => chunked(body)],
  ])("a fill that does not fit in BUNTEN_SPOOL_MAX_BYTES answers 503 and is not stored (%s)", async (_name, respond) => {
    const up = upstream(() => respond());
    const storage = new GatedStorage();
    const t = makeApp(up.url, { storage, env: { BUNTEN_MAX_OBJECT_BYTES: "1KiB", BUNTEN_SPOOL_MAX_BYTES: "1KiB" } });
    const first = t.get("/go/m.io/x/@v/v1.0.0.zip");
    await storage.writing; // the first fill now holds 600 of the 1024 bytes

    const second = await t.get("/go/m.io/x/@v/v1.0.1.zip");
    expect(second.status).toBe(503);
    expect(second.headers.get("retry-after")).toBe("1");
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "go", class: "immutable" })).toBe(1);
    expect(t.spoolFiles().length).toBe(1); // only the first fill's file

    storage.open();
    expect((await first).status).toBe(200);
    expect(t.spoolFiles()).toEqual([]);
    // The budget is given back with the spool file: the retry fits.
    const retry = await t.get("/go/m.io/x/@v/v1.0.1.zip");
    expect(retry.status).toBe(200);
    expect(new Uint8Array(await retry.arrayBuffer())).toEqual(body);
    expect(storage.writes).toBe(2);
  });

  test("the budget is given back when a fill fails", async () => {
    let fail = true;
    // Two chunks of 600 bytes: the first is reserved and written, the second
    // puts the body over BUNTEN_MAX_OBJECT_BYTES.
    const tooLong = () =>
      new Response(
        new ReadableStream({
          async start(c) {
            c.enqueue(body);
            await sleep(30);
            c.enqueue(body);
            c.close();
          },
        }),
      );
    const up = upstream(() => (fail ? tooLong() : new Response(body)));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_OBJECT_BYTES: "1KiB", BUNTEN_SPOOL_MAX_BYTES: "1KiB", BUNTEN_GO_NEGATIVE_TTL: "0" } });
    const failed = await t.get("/go/m.io/x/@v/v1.0.0.zip");
    // An error, not an overload.
    expect(failed.status).toBe(502);
    expect(await failed.text()).toContain("too large");
    expect(t.spoolFiles()).toEqual([]);
    fail = false;
    for (let i = 1; i <= 3; i++) expect((await t.get(`/go/m.io/x/@v/v1.0.${i}.zip`)).status).toBe(200);
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "go", class: "immutable" })).toBe(0);
  });

  test("nothing stays reserved when the spool file cannot be created", async () => {
    const up = upstream(() => new Response(body));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_OBJECT_BYTES: "1KiB", BUNTEN_SPOOL_MAX_BYTES: "1KiB", BUNTEN_GO_NEGATIVE_TTL: "0" } });
    rmSync(t.spoolDir, { recursive: true });
    for (let i = 0; i < 3; i++) expect((await t.get("/go/m.io/x/@v/v1.0.0.zip")).status).toBe(502);
    mkdirSync(t.spoolDir);
    expect((await t.get("/go/m.io/x/@v/v1.0.0.zip")).status).toBe(200);
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "go", class: "immutable" })).toBe(0);
  });

  test("defaults and validation", () => {
    expect(loadConfig({}).spoolMaxBytes).toBe(2 * 1024 ** 3);
    expect(loadConfig({}).mutableFetchBudgetBytes).toBe(512 * 1024 ** 2);
    // The default always holds one body of the largest accepted size.
    expect(loadConfig({ BUNTEN_MAX_OBJECT_BYTES: "4GiB" }).spoolMaxBytes).toBe(4 * 1024 ** 3);
    expect(loadConfig({ BUNTEN_MUTABLE_MAX_FETCH_BYTES: "1GiB" }).mutableFetchBudgetBytes).toBe(2 * 1024 ** 3);
    expect(loadConfig({ BUNTEN_MUTABLE_FETCH_BUDGET_BYTES: "256MiB" }).mutableFetchBudgetBytes).toBe(256 * 1024 ** 2);
    expect(loadConfig({ BUNTEN_SPOOL_MAX_BYTES: "512MiB" }).spoolMaxBytes).toBe(512 * 1024 ** 2);
    expect(() => loadConfig({ BUNTEN_SPOOL_MAX_BYTES: "100MiB" })).toThrow(/BUNTEN_SPOOL_MAX_BYTES must be at least BUNTEN_MAX_OBJECT_BYTES/);
    expect(() => loadConfig({ BUNTEN_MUTABLE_FETCH_BUDGET_BYTES: "200MiB" })).toThrow(
      /BUNTEN_MUTABLE_FETCH_BUDGET_BYTES must be at least twice BUNTEN_MUTABLE_MAX_FETCH_BYTES/,
    );
  });
});

describe("clients that disconnect while waiting", () => {
  /** An upstream whose first request waits until `open()`; later requests answer at once. */
  function gatedUpstream(respond: () => Response) {
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    let first = true;
    const up = upstream(async () => {
      if (first) {
        first = false;
        reached.resolve();
        await gate.promise;
      }
      return respond();
    });
    return { up, open: () => gate.resolve(), holding: reached.promise };
  }

  test("a queued fill is not started once its only client is gone", async () => {
    const { up, open, holding } = gatedUpstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_FILLS: "1" } });
    const first = t.get("/go/m.io/x/@v/v1.0.0.zip");
    await holding; // the only fill slot is taken

    const gone = new AbortController();
    const queued = t.get("/go/m.io/x/@v/v1.0.1.zip", { signal: gone.signal });
    const kept = t.get("/go/m.io/x/@v/v1.0.2.zip");
    await sleep(10);
    gone.abort();
    open();

    expect((await first).status).toBe(200);
    expect((await kept).status).toBe(200);
    expect((await queued).status).toBe(503);
    expect(up.count("/m.io/x/@v/v1.0.1.zip")).toBe(0);
    expect(up.count("/m.io/x/@v/v1.0.2.zip")).toBe(1);
    // Nobody was turned away for lack of capacity.
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "go", class: "immutable" })).toBe(0);
  });

  test("a queued fill still runs while another client waits for the same key", async () => {
    const { up, open, holding } = gatedUpstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_FILLS: "1" } });
    const first = t.get("/go/m.io/x/@v/v1.0.0.zip");
    await holding;

    const gone = new AbortController();
    const leader = t.get("/go/m.io/x/@v/v1.0.1.zip", { signal: gone.signal });
    const follower = t.get("/go/m.io/x/@v/v1.0.1.zip");
    await sleep(10);
    gone.abort();
    open();

    expect((await first).status).toBe(200);
    expect((await follower).status).toBe(200);
    expect((await leader).status).toBe(200);
    expect(up.count("/m.io/x/@v/v1.0.1.zip")).toBe(1);
  });

  test("a queued mutable fetch is not started once its only client is gone", async () => {
    const { up, open, holding } = gatedUpstream(() => new Response("{}"));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "1" } });
    const first = t.get("/npm/pkg-a");
    await holding;

    const gone = new AbortController();
    const queued = t.get("/npm/pkg-b", { signal: gone.signal });
    await sleep(10);
    gone.abort();
    open();

    expect((await first).status).toBe(200);
    expect((await queued).status).toBe(503);
    expect(up.count("/pkg-b")).toBe(0);
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "npm", class: "mutable" })).toBe(0);
  });

  test("a client that closes its connection is seen as gone (real socket)", async () => {
    const { up, open, holding } = gatedUpstream(() => new Response(zipBytes));
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_FILLS: "1" } });
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: t.app.fetch });
    try {
      const base = `http://127.0.0.1:${server.port}`;
      const first = fetch(`${base}/go/m.io/x/@v/v1.0.0.zip`);
      await holding;

      const gone = new AbortController();
      const queued = fetch(`${base}/go/m.io/x/@v/v1.0.1.zip`, { signal: gone.signal }).catch(() => null);
      await sleep(50);
      gone.abort();
      expect(await queued).toBeNull();
      await sleep(100); // let the server notice the closed connection
      open();

      expect((await first).status).toBe(200);
      await sleep(50);
      expect(up.count("/m.io/x/@v/v1.0.1.zip")).toBe(0);
    } finally {
      server.stop(true);
    }
  });
});

describe("mutable fetch limits", () => {
  test("bodies being fetched share BUNTEN_MUTABLE_FETCH_BUDGET_BYTES; over it -> 503, or the stale copy", async () => {
    const gate = Promise.withResolvers<void>();
    const up = upstream((_req, path) => {
      if (path !== "/slow") return new Response("x".repeat(600));
      // 1000 bytes arrive, then the body stays open until the gate opens. A
      // body without a Content-Length is reserved twice (chunks + joined copy).
      return new Response(
        new ReadableStream({
          async start(c) {
            c.enqueue(new TextEncoder().encode("y".repeat(1000)));
            await gate.promise;
            c.close();
          },
        }),
      );
    });
    const clock = { now: 1_700_000_000_000 };
    const t = makeApp(up.url, { clock, env: { BUNTEN_MUTABLE_MAX_FETCH_BYTES: "1KiB", BUNTEN_MUTABLE_FETCH_BUDGET_BYTES: "2KiB" } });
    // A cached copy of /cached that has expired by the time the budget is full.
    expect((await t.get("/npm/cached")).status).toBe(200);
    clock.now += 10 * 60_000;

    const slow = t.get("/npm/slow");
    await sleep(80); // 2000 of the 2048 bytes are now held

    const refused = await t.get("/npm/other");
    expect(refused.status).toBe(503);
    expect(refused.headers.get("retry-after")).toBe("1");
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "npm", class: "mutable" })).toBe(1);
    const stale = await t.get("/npm/cached");
    expect(stale.status).toBe(200);
    expect(stale.headers.get("x-bunten-cache")).toBe("STALE");

    gate.resolve();
    expect((await slow).status).toBe(200);
    // The budget is given back when the fetch ends.
    const retry = await t.get("/npm/other");
    expect(retry.status).toBe(200);
    expect(retry.headers.get("x-bunten-cache")).toBe("MISS");
  });

  test("body above BUNTEN_MUTABLE_MAX_FETCH_BYTES -> 502", async () => {
    const up = upstream(() => new Response("x".repeat(10_000)));
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_MAX_FETCH_BYTES: "1KiB" } });
    const r = await t.get("/go/golang.org/x/text/@v/list");
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("too large");
  });

  test("gzip-encoded upstream body is decoded (Content-Length is not trusted for it)", async () => {
    const text = "v0.1.0\n".repeat(1000);
    const gz = Bun.gzipSync(text);
    const up = upstream(() => new Response(gz, { headers: { "content-encoding": "gzip" } }));
    const t = makeApp(up.url);
    const r = await t.get("/go/golang.org/x/text/@v/list");
    expect(r.status).toBe(200);
    expect(r.headers.get("content-encoding")).toBeNull();
    expect(await r.text()).toBe(text);
  });

  test("the mutable fetch semaphore limits concurrent upstream fetches", async () => {
    let inflight = 0;
    let peak = 0;
    const up = upstream(async () => {
      inflight++;
      peak = Math.max(peak, inflight);
      await sleep(30);
      inflight--;
      return new Response("{}");
    });
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "3" } });
    const rs = await Promise.all(Array.from({ length: 9 }, (_, i) => t.get(`/npm/pkg${i}`)));
    for (const r of rs) expect(r.status).toBe(200);
    expect(peak).toBe(3);
  });
});

describe("Semaphore", () => {
  test("bounded concurrency, FIFO hand-off, bounded queue", async () => {
    const s = new Semaphore(1, 1);
    const r1 = await s.acquire();
    const order: number[] = [];
    const p2 = s.acquire().then((r) => {
      order.push(2);
      return r;
    });
    await expect(s.acquire()).rejects.toBeInstanceOf(QueueFullError);
    expect(s.waiting).toBe(1);
    r1();
    r1(); // double release is a no-op
    const r2 = await p2;
    expect(order).toEqual([2]);
    expect(s.active).toBe(1);
    r2();
    expect(s.active).toBe(0);
  });
});

describe("go negative caching", () => {
  test("upstream 404/410 is cached briefly", async () => {
    const up = upstream(() => new Response("not found", { status: 404 }));
    const t = makeApp(up.url, { env: { BUNTEN_GO_NEGATIVE_TTL: "1m" } });
    const path = "/example.com/missing/@v/v1.0.0.info";
    expect((await t.get(`/go${path}`)).status).toBe(404);
    const r2 = await t.get(`/go${path}`);
    expect(r2.status).toBe(404);
    expect(r2.headers.get("x-bunten-cache")).toBe("NEGATIVE");
    expect(up.count(path)).toBe(1);

    const latest = "/example.com/missing/@latest";
    await t.get(`/go${latest}`);
    await t.get(`/go${latest}`);
    expect(up.count(latest)).toBe(1);

    t.clock.now += 61_000;
    expect((await t.get(`/go${path}`)).status).toBe(404);
    expect(up.count(path)).toBe(2);
  });
});

describe("mutable", () => {
  const LIST = "/golang.org/x/text/@v/list";

  test("TTL, then stale-if-error", async () => {
    let version = 1;
    let fail = false;
    const up = upstream(() =>
      fail ? new Response("down", { status: 503 }) : new Response(`v0.${version}.0\n`, { headers: { "content-type": "text/plain" } }),
    );
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_TTL: "5m" } });

    const r1 = await t.get(`/go${LIST}`);
    expect(r1.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r1.text()).toBe("v0.1.0\n");

    version = 2;
    t.clock.now += 60_000;
    const r2 = await t.get(`/go${LIST}`);
    expect(r2.headers.get("x-bunten-cache")).toBe("HIT");
    expect(await r2.text()).toBe("v0.1.0\n");
    expect(up.count(LIST)).toBe(1);

    t.clock.now += 5 * 60_000;
    const r3 = await t.get(`/go${LIST}`);
    expect(r3.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r3.text()).toBe("v0.2.0\n");
    expect(up.count(LIST)).toBe(2);

    fail = true;
    t.clock.now += 10 * 60_000;
    const r4 = await t.get(`/go${LIST}`);
    expect(r4.status).toBe(200);
    expect(r4.headers.get("x-bunten-cache")).toBe("STALE");
    expect(await r4.text()).toBe("v0.2.0\n");
    expect(t.app.metrics.cache.get({ ecosystem: "go", class: "mutable", result: "stale" })).toBe(1);
  });

  test("upstream error with no stale copy -> 502", async () => {
    const up = upstream(() => new Response("down", { status: 503 }));
    const t = makeApp(up.url);
    expect((await t.get(`/go${LIST}`)).status).toBe(502);
  });

  test("upstream unreachable with stale copy -> stale", async () => {
    const up = upstream(() => new Response("v1\n"));
    const t = makeApp(up.url);
    await (await t.get(`/go${LIST}`)).text();
    up.stop();
    t.clock.now += 10 * 60_000;
    const r = await t.get(`/go${LIST}`);
    expect(r.headers.get("x-bunten-cache")).toBe("STALE");
    expect(await r.text()).toBe("v1\n");
  });

  test("bunten answers If-None-Match itself with 304", async () => {
    const up = upstream(() => new Response('{"name":"is-odd"}', { headers: { etag: 'W/"abc123"', "content-type": "application/json" } }));
    const t = makeApp(up.url);
    const r1 = await t.get("/npm/is-odd");
    expect(r1.headers.get("etag")).toBe('W/"abc123"');
    await r1.text();
    for (let i = 0; i < 5; i++) {
      const r = await t.get("/npm/is-odd", { headers: { "if-none-match": 'W/"abc123"' } });
      expect(r.status).toBe(304);
      expect(await r.text()).toBe("");
    }
    // Also works when upstream sent no ETag (bunten computes one from the bytes).
    expect(up.count("/is-odd")).toBe(1);
  });

  test("generated ETag when upstream sends none", async () => {
    const up = upstream(() => new Response("v1.0.0\n"));
    const t = makeApp(up.url);
    const etag = (await t.get(`/go${LIST}`)).headers.get("etag");
    expect(etag).toMatch(/^"bc-[0-9a-f]+"$/);
    expect((await t.get(`/go${LIST}`, { headers: { "if-none-match": etag! } })).status).toBe(304);
  });

  test("npm metadata variants are cached separately with normalized Accept upstream", async () => {
    const up = upstream((req) => {
      const abbrev = req.headers.get("accept") === "application/vnd.npm.install-v1+json";
      return new Response(abbrev ? '{"abbrev":true}' : '{"full":true}', { headers: { "content-type": "application/json" } });
    });
    const t = makeApp(up.url);
    const a = await t.get("/npm/is-odd", { headers: { accept: "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*" } });
    const f = await t.get("/npm/is-odd", { headers: { accept: "application/json" } });
    const f2 = await t.get("/npm/is-odd", { headers: { accept: "*/*" } });
    expect(await a.text()).toBe('{"abbrev":true}');
    expect(await f.text()).toBe('{"full":true}');
    expect(await f2.text()).toBe('{"full":true}');
    expect(f2.headers.get("x-bunten-cache")).toBe("HIT");
    expect(up.requests.map((r) => r.headers.get("accept")).sort()).toEqual([
      "application/json",
      "application/vnd.npm.install-v1+json",
    ]);
  });
});

describe("npm tarball integrity", () => {
  const good = new TextEncoder().encode("this is the real tarball");
  const evil = new TextEncoder().encode("this is a poisoned tarball");

  function registry(opts: { serve: Uint8Array; publishedVersions?: () => string[]; integrity?: string }) {
    return upstream((_req, path) => {
      if (path === "/is-odd") {
        const versions: Record<string, unknown> = {};
        for (const v of opts.publishedVersions?.() ?? ["1.0.0"]) {
          versions[v] = {
            dist: {
              tarball: `https://registry.npmjs.org/is-odd/-/is-odd-${v}.tgz`,
              integrity: opts.integrity ?? sri("sha512", good),
            },
          };
        }
        return Response.json({ name: "is-odd", versions });
      }
      if (path.startsWith("/is-odd/-/")) return new Response(opts.serve);
      return new Response("not found", { status: 404 });
    });
  }

  test("metadata that cannot be fetched for lack of capacity -> 503, not a failed verification", async () => {
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = registry({ serve: good });
    const up = upstream(async (req, path) => {
      if (path !== "/blocker") return fetch(new Request(reg.url + path, { headers: req.headers }));
      reached.resolve();
      await gate.promise;
      return Response.json({});
    });
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "1", BUNTEN_MUTABLE_FETCH_QUEUE: "0" } });
    const blocker = t.get("/npm/blocker");
    await reached.promise; // the only mutable fetch slot is taken, and nothing may wait

    const r = await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(503);
    expect(r.headers.get("retry-after")).toBe("1");
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(0);
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "npm", class: "immutable" })).toBe(1);

    gate.resolve();
    expect((await blocker).status).toBe(200);
    expect((await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz")).status).toBe(200);
  });

  test("a metadata refresh refused for lack of capacity -> 503, not a failed verification", async () => {
    let published = ["1.0.0"];
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = registry({ serve: good, publishedVersions: () => published });
    const up = upstream(async (req, path) => {
      if (path !== "/blocker") return fetch(new Request(reg.url + path, { headers: req.headers }));
      reached.resolve();
      await gate.promise;
      return Response.json({});
    });
    const t = makeApp(up.url, { env: { BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "1", BUNTEN_MUTABLE_FETCH_QUEUE: "0" } });
    expect((await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz")).status).toBe(200); // the metadata is cached, without 2.0.0
    published = ["1.0.0", "2.0.0"];
    const blocker = t.get("/npm/blocker");
    await reached.promise; // the refresh that would find 2.0.0 cannot be made

    const r = await t.get("/npm/is-odd/-/is-odd-2.0.0.tgz");
    expect(r.status).toBe(503);
    expect(r.headers.get("retry-after")).toBe("1");
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(0);
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-2.0.0.tgz")).toBe(false);

    gate.resolve();
    expect((await blocker).status).toBe(200);
    expect((await t.get("/npm/is-odd/-/is-odd-2.0.0.tgz")).status).toBe(200);
  });

  test("matching integrity is stored and served", async () => {
    const up = registry({ serve: good });
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(good);
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-1.0.0.tgz")).toBe(true);
    // Metadata used for verification is fetched in the abbreviated form.
    expect(up.requests.find((x) => x.path === "/is-odd")?.headers.get("accept")).toBe("application/vnd.npm.install-v1+json");
  });

  test("integrity mismatch is rejected and not stored", async () => {
    const up = registry({ serve: evil });
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("integrity mismatch");
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-1.0.0.tgz")).toBe(false);
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(1);
    expect(t.spoolFiles()).toEqual([]);
  });

  test("no version whose dist.tarball matches -> rejected", async () => {
    const up = registry({ serve: good });
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd/-/is-odd-9.9.9.tgz");
    expect(r.status).toBe(502);
    expect(t.storage.writes).toBe(0);
    // The digest is resolved before downloading, so the tarball is never fetched.
    expect(up.count("/is-odd/-/is-odd-9.9.9.tgz")).toBe(0);
    expect(up.count("/is-odd")).toBe(2); // cached metadata, then one forced refresh
  });

  test("version newer than cached metadata triggers one metadata refresh", async () => {
    let versions = ["1.0.0"];
    const up = registry({ serve: good, publishedVersions: () => versions });
    const t = makeApp(up.url);
    // Warm the abbreviated metadata cache with only 1.0.0.
    await (await t.get("/npm/is-odd", { headers: { accept: "application/vnd.npm.install-v1+json" } })).text();
    versions = ["1.0.0", "1.1.0"];
    const r = await t.get("/npm/is-odd/-/is-odd-1.1.0.tgz");
    expect(r.status).toBe(200);
    expect(up.count("/is-odd")).toBe(2);
  });

  test("sha1 shasum fallback when integrity is absent", async () => {
    const up = upstream((_req, path) => {
      if (path === "/old") {
        return Response.json({
          versions: {
            "0.1.0": {
              dist: { tarball: "https://registry.npmjs.org/old/-/old-0.1.0.tgz", shasum: new Bun.CryptoHasher("sha1").update(good).digest("hex") },
            },
          },
        });
      }
      return new Response(good);
    });
    const t = makeApp(up.url);
    expect((await t.get("/npm/old/-/old-0.1.0.tgz")).status).toBe(200);
  });

  test("scoped tarball verification", async () => {
    const up = upstream((_req, path) => {
      if (path === "/@scope%2fpkg") {
        return Response.json({
          versions: { "2.0.0": { dist: { tarball: "https://registry.npmjs.org/@scope/pkg/-/pkg-2.0.0.tgz", integrity: sri("sha512", good) } } },
        });
      }
      if (path === "/@scope/pkg/-/pkg-2.0.0.tgz") return new Response(good);
      return new Response("nf", { status: 404 });
    });
    const t = makeApp(up.url);
    const r = await t.get("/npm/@scope/pkg/-/pkg-2.0.0.tgz");
    expect(r.status).toBe(200);
    expect(t.storage.has("npm/tarballs/@scope/pkg/pkg-2.0.0.tgz")).toBe(true);
  });
});

describe("security", () => {
  test.each(["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])("%s is denied with 405", async (method) => {
    const up = upstream(() => new Response("should not be called"));
    const t = makeApp(up.url);
    for (const p of ["/npm/is-odd", "/go/golang.org/x/text/@v/list", "/healthz"]) {
      const r = await t.get(p, { method, body: method === "POST" || method === "PUT" ? "{}" : undefined });
      expect(r.status).toBe(405);
      expect(r.headers.get("allow")).toBe("GET, HEAD");
    }
    expect(up.requests.length).toBe(0);
  });

  test("Authorization, Cookie and Accept-Encoding are not forwarded", async () => {
    const up = upstream(() => new Response("{}", { headers: { "content-type": "application/json" } }));
    const t = makeApp(up.url);
    await t.get("/npm/is-odd", {
      headers: { authorization: "Bearer secret-token", cookie: "session=abc", "accept-encoding": "br, zstd", "x-forwarded-for": "1.2.3.4" },
    });
    expect(up.requests.length).toBe(1);
    const h = up.requests[0]!.headers;
    expect(h.get("authorization")).toBeNull();
    expect(h.get("cookie")).toBeNull();
    expect(h.get("x-forwarded-for")).toBeNull();
    // bunten's own choice for a mutable resource, whatever the client asked for.
    expect(h.get("accept-encoding")).toBe("gzip");
  });

  test("upstream requests carry bunten's own User-Agent with the package version", async () => {
    const up = upstream(() => new Response("{}", { headers: { "content-type": "application/json" } }));
    const t = makeApp(up.url);
    await t.get("/npm/is-odd", { headers: { "user-agent": "evil-client/9.9" } });
    expect(up.requests[0]!.headers.get("user-agent")).toBe(`bunten/${pkg.version} (+pull-through cache)`);
  });

  test("requests with Authorization share the anonymous cache entry", async () => {
    const up = upstream(() => new Response("{}"));
    const t = makeApp(up.url);
    await (await t.get("/npm/is-odd")).text();
    const r = await t.get("/npm/is-odd", { headers: { authorization: "Bearer x" } });
    expect(r.headers.get("x-bunten-cache")).toBe("HIT");
    expect(up.requests.length).toBe(1);
  });

  test("denied paths never reach upstream", async () => {
    const up = upstream(() => new Response("should not be called"));
    const t = makeApp(up.url);
    for (const p of ["/npm/-/v1/search?text=x", "/npm/-/user/org.couchdb.user:a", "/go/sumdb/sum.golang.org/supported", "/unknown", "/npm"]) {
      expect((await t.get(p)).status).toBe(404);
    }
    expect(up.requests.length).toBe(0);
  });

  test("query strings are ignored and never forwarded", async () => {
    const up = upstream(() => new Response("{}"));
    const t = makeApp(up.url);
    await (await t.get("/npm/is-odd?write=true&x=../../y")).text();
    expect(up.requests[0]!.path).toBe("/is-odd");
  });

  test("raw traversal attempts over a real socket are rejected", async () => {
    // Note: Bun.serve resolves dot segments (also "%2e%2e") and "\\" in the
    // request-target before the handler runs, so "/npm/../go/x" arrives as
    // "/go/x" and is routed as such; it can never escape a prefix. Encoded
    // slashes are passed through raw and rejected by bunten.
    const up = upstream(() => new Response("should not be called"));
    const t = makeApp(up.url);
    const server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: t.app.fetch });
    try {
      for (const p of [
        "/npm/%2e%2e/secret",
        "/../../etc/passwd",
        "/npm/a/../../go/sumdb/sum.golang.org/supported",
        "/go/a.com/b/@v/..%2f..%2fx.zip",
        "/npm/@a%2f..%2f..%2fb",
        "/npm/is-odd%2f-%2fis-odd-1.0.0.tgz",
        "/npm/is-odd/%2e%2e%2fx",
      ]) {
        expect(await rawGet(server.port!, p)).toBe(404);
      }
    } finally {
      server.stop(true);
    }
    expect(up.requests.length).toBe(0);
  });
});

describe("internal endpoints", () => {
  test("/healthz and /metrics", async () => {
    const up = upstream(() => new Response("v1\n"));
    const t = makeApp(up.url);
    await (await t.get("/go/golang.org/x/text/@v/list")).text();
    expect(await (await t.get("/healthz")).text()).toBe("ok\n");
    const m = await (await t.get("/metrics")).text();
    expect(m).toContain("# TYPE bunten_requests_total counter");
    expect(m).toContain('bunten_cache_results_total{class="mutable",ecosystem="go",result="miss"} 1');
    expect(m).toContain('bunten_bytes_served_total{class="mutable",ecosystem="go"} 3');
  });
});

/** Send a GET with an unnormalized request-target and return the status code. */
async function rawGet(port: number, target: string): Promise<number> {
  const { promise, resolve, reject } = Promise.withResolvers<number>();
  let buf = "";
  const sock = await Bun.connect({
    hostname: "127.0.0.1",
    port,
    socket: {
      data(s, chunk) {
        buf += new TextDecoder().decode(chunk);
        const m = /^HTTP\/1\.1 (\d{3})/.exec(buf);
        if (m) {
          resolve(Number(m[1]));
          s.end();
        }
      },
      error(_s, e) {
        reject(e);
      },
      close() {
        reject(new Error(`closed without status: ${buf}`));
      },
    },
  });
  sock.write(`GET ${target} HTTP/1.1\r\nHost: bunten.test\r\nConnection: close\r\n\r\n`);
  return promise;
}
