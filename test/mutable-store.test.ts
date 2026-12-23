import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "../src/config.ts";
import { mutableStoreKey } from "../src/core/engine.ts";
import { FsStorage } from "../src/storage/fs.ts";
import { GcsStorage } from "../src/storage/gcs.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import { S3Storage } from "../src/storage/s3.ts";
import type { Storage, StoredObject } from "../src/storage/types.ts";
import { cleanupSpoolDirs, fakeUpstream, makeApp, sleep, sri, type FakeUpstream, type TestApp } from "./helpers.ts";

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

const ON = { BUNTEN_MUTABLE_STORE: "on" };
const GZ = { headers: { "accept-encoding": "gzip" } };
const gzip = (s: string): Uint8Array<ArrayBuffer> => Bun.gzipSync(s);
const bytesOf = async (r: Response): Promise<Uint8Array<ArrayBuffer>> => new Uint8Array(await r.arrayBuffer());
const doc = (v: string) => JSON.stringify({ name: "is-odd", note: v, versions: Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`1.0.${i}`, { name: "is-odd" }])) });
const KEY = "npm/meta/full/is-odd";

interface State {
  doc: string;
  etag: string | null;
  /** Status for HEAD requests instead of the normal answer. */
  headStatus?: number;
  gzip?: boolean;
}

/** Answers like the npm registry: gzip when asked, an ETag, 304 to a matching If-None-Match, and HEAD like GET. */
function registry(state: State) {
  return upstream((req) => {
    if (req.method === "HEAD" && state.headStatus) return new Response(null, { status: state.headStatus });
    if (state.etag !== null && req.headers.get("if-none-match") === state.etag) {
      return new Response(null, { status: 304, headers: { etag: state.etag } });
    }
    const headers: Record<string, string> = { "content-type": "application/json", "last-modified": "Wed, 01 Jan 2025 00:00:00 GMT" };
    if (state.etag !== null) headers.etag = state.etag;
    if (state.gzip !== false && (req.headers.get("accept-encoding") ?? "").includes("gzip")) {
      return new Response(gzip(state.doc), { headers: { ...headers, "content-encoding": "gzip" } });
    }
    return new Response(state.doc, { headers });
  });
}

const methods = (u: FakeUpstream) => u.requests.map((r) => r.method);

/** The write to storage is not awaited by the response. */
async function stored(storage: MemoryStorage, key: string): Promise<boolean> {
  for (let i = 0; i < 200; i++) {
    if (storage.has(key)) return true;
    await sleep(5);
  }
  return false;
}

async function warm(up: FakeUpstream, storage: MemoryStorage, etag: string, encoding: "gzip" | "identity" = "gzip"): Promise<TestApp> {
  const first = makeApp(up.url, { env: ON, storage });
  const r = await first.get("/npm/is-odd", GZ);
  expect(r.headers.get("x-bunten-cache")).toBe("MISS");
  await r.arrayBuffer();
  expect(await stored(storage, mutableStoreKey("npm", KEY, etag, encoding))).toBe(true);
  return first;
}

describe("the storage key of a mutable body", () => {
  test("is a safe key under mutable/<ecosystem>/ and differs by route key, ETag and encoding", () => {
    const k = mutableStoreKey("npm", KEY, 'W/"a"', "gzip");
    expect(k).toMatch(/^mutable\/npm\/[0-9a-f]{64}$/);
    expect(mutableStoreKey("npm", KEY, 'W/"a"', "gzip")).toBe(k);
    expect(mutableStoreKey("npm", KEY, 'W/"b"', "gzip")).not.toBe(k);
    expect(mutableStoreKey("npm", KEY, 'W/"a"', "identity")).not.toBe(k);
    expect(mutableStoreKey("npm", "npm/meta/abbreviated/is-odd", 'W/"a"', "gzip")).not.toBe(k);
    // The parts cannot run into each other, whatever the ETag holds.
    expect(mutableStoreKey("npm", "a", 'gzip","x', "gzip")).not.toBe(mutableStoreKey("npm", 'a","gzip', "x", "gzip"));
    expect(mutableStoreKey("npm", "a", "gzip\nx", "gzip")).not.toBe(mutableStoreKey("npm", "a\ngzip", "x", "gzip"));
  });
});

describe("a mutable body is shared through object storage", () => {
  test("a fetched body is stored, and a second process takes it from storage after a HEAD", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    await warm(up, storage, 'W/"v1"');
    // The first process had no copy: HEAD, nothing stored yet, then GET.
    expect(methods(up)).toEqual(["HEAD", "GET"]);

    const second = makeApp(up.url, { env: ON, storage });
    const r = await second.get("/npm/is-odd", GZ);
    expect(r.status).toBe(200);
    expect(r.headers.get("x-bunten-cache")).toBe("STORED");
    expect(r.headers.get("content-encoding")).toBe("gzip");
    expect(r.headers.get("content-type")).toBe("application/json");
    expect(r.headers.get("last-modified")).toBe("Wed, 01 Jan 2025 00:00:00 GMT");
    expect(r.headers.get("etag")).toBe('W/"v1"');
    expect(await bytesOf(r)).toEqual(gzip(state.doc));
    // The body did not come from upstream again.
    expect(methods(up)).toEqual(["HEAD", "GET", "HEAD"]);
    expect(up.requests[2]!.headers.get("accept-encoding")).toBe("gzip");
    expect(second.app.metrics.cache.get({ ecosystem: "npm", class: "mutable", result: "stored" })).toBe(1);
    expect(storage.writes).toBe(1);

    // From then on it is an ordinary copy in the LRU.
    const again = await second.get("/npm/is-odd");
    expect(again.headers.get("x-bunten-cache")).toBe("HIT");
    expect(await again.text()).toBe(state.doc);
    expect(up.requests.length).toBe(3);
  });

  test("an expired copy is revalidated with If-None-Match, not with HEAD", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    const first = await warm(up, storage, 'W/"v1"');
    first.clock.now += 6 * 60_000;
    const r = await first.get("/npm/is-odd", GZ);
    expect(r.headers.get("x-bunten-cache")).toBe("REVALIDATED");
    expect(methods(up)).toEqual(["HEAD", "GET", "GET"]);
    expect(up.requests[2]!.headers.get("if-none-match")).toBe('W/"v1"');
  });

  test("a new version upstream is fetched and stored under its own key; the old object stays", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    await warm(up, storage, 'W/"v1"');
    state.doc = doc("two");
    state.etag = 'W/"v2"';

    const second = makeApp(up.url, { env: ON, storage });
    const r = await second.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r.text()).toBe(state.doc);
    expect(await stored(storage, mutableStoreKey("npm", KEY, 'W/"v2"', "gzip"))).toBe(true);
    expect(storage.has(mutableStoreKey("npm", KEY, 'W/"v1"', "gzip"))).toBe(true);

    const third = makeApp(up.url, { env: ON, storage });
    const r3 = await third.get("/npm/is-odd");
    expect(r3.headers.get("x-bunten-cache")).toBe("STORED");
    expect(await r3.text()).toBe(state.doc);
  });

  test("an expired copy that upstream replaced is stored under the new ETag", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    const first = await warm(up, storage, 'W/"v1"');
    state.doc = doc("two");
    state.etag = 'W/"v2"';
    first.clock.now += 6 * 60_000;
    const r = await first.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r.text()).toBe(state.doc);
    expect(await stored(storage, mutableStoreKey("npm", KEY, 'W/"v2"', "gzip"))).toBe(true);
  });

  test("a body that upstream does not compress is stored and served as it is", async () => {
    const state = { doc: doc("plain"), etag: '"p1"', gzip: false };
    const up = registry(state);
    const storage = new MemoryStorage();
    await warm(up, storage, '"p1"', "identity");
    const second = makeApp(up.url, { env: ON, storage });
    const r = await second.get("/npm/is-odd", GZ);
    expect(r.headers.get("x-bunten-cache")).toBe("STORED");
    expect(r.headers.get("content-encoding")).toBeNull();
    expect(await r.text()).toBe(state.doc);
  });

  test("the two forms of an npm document are stored apart", async () => {
    const up = upstream((req) => {
      const short = (req.headers.get("accept") ?? "").includes("install-v1");
      return new Response(gzip(short ? "{\"short\":true}" : "{\"full\":true}"), {
        headers: { "content-type": "application/json", "content-encoding": "gzip", etag: '"same"' },
      });
    });
    const storage = new MemoryStorage();
    const first = makeApp(up.url, { env: ON, storage });
    const SHORT = { headers: { accept: "application/vnd.npm.install-v1+json" } };
    await (await first.get("/npm/is-odd", SHORT)).arrayBuffer();
    await (await first.get("/npm/is-odd")).arrayBuffer();
    expect(await stored(storage, mutableStoreKey("npm", "npm/meta/abbreviated/is-odd", '"same"', "gzip"))).toBe(true);
    expect(await stored(storage, mutableStoreKey("npm", KEY, '"same"', "gzip"))).toBe(true);
    const second = makeApp(up.url, { env: ON, storage });
    expect(await (await second.get("/npm/is-odd", SHORT)).text()).toBe("{\"short\":true}");
    expect(await (await second.get("/npm/is-odd")).text()).toBe("{\"full\":true}");
    expect(methods(up).slice(4)).toEqual(["HEAD", "HEAD"]);
  });
});

describe("when the store cannot answer, the document is fetched as before", () => {
  test("upstream sends no ETag: nothing is stored", async () => {
    const state = { doc: doc("one"), etag: null };
    const up = registry(state);
    const storage = new MemoryStorage();
    const first = makeApp(up.url, { env: ON, storage });
    const r = await first.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    await r.arrayBuffer();
    await sleep(30);
    expect(storage.writes).toBe(0);
    const second = makeApp(up.url, { env: ON, storage });
    expect((await second.get("/npm/is-odd")).headers.get("x-bunten-cache")).toBe("MISS");
    expect(methods(up)).toEqual(["HEAD", "GET", "HEAD", "GET"]);
  });

  test("upstream does not support HEAD: GET is used, and nothing counts as an upstream error", async () => {
    for (const headStatus of [405, 501, 500, 403]) {
      const state = { doc: doc("one"), etag: 'W/"v1"', headStatus };
      const up = registry(state);
      const storage = new MemoryStorage();
      const first = await warm(up, storage, 'W/"v1"');
      const second = makeApp(up.url, { env: ON, storage });
      const r = await second.get("/npm/is-odd");
      expect(r.headers.get("x-bunten-cache")).toBe("MISS");
      expect(await r.text()).toBe(state.doc);
      expect(methods(up)).toEqual(["HEAD", "GET", "HEAD", "GET"]);
      expect(first.app.metrics.upstreamErrors.get({ ecosystem: "npm" })).toBe(0);
      expect(second.app.metrics.upstreamErrors.get({ ecosystem: "npm" })).toBe(0);
      up.stop();
    }
  });

  test("a document that does not exist is answered by the GET", async () => {
    const up = upstream(() => new Response("no", { status: 404 }));
    const t = makeApp(up.url, { env: ON });
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(404);
    expect(methods(up)).toEqual(["HEAD", "GET"]);
  });

  test("upstream is down: the answer is 502 and the error is counted once", async () => {
    const up = registry({ doc: doc("one"), etag: 'W/"v1"' });
    const url = up.url;
    up.stop();
    const t = makeApp(url, { env: ON });
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(502);
    expect(t.app.metrics.upstreamErrors.get({ ecosystem: "npm" })).toBe(1);
  });

  test("a stored object that is not what the ETag promised is not served", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    const key = mutableStoreKey("npm", KEY, 'W/"v1"', "gzip");
    // Not a gzip stream, and one cut short.
    for (const bad of [new TextEncoder().encode("not gzip"), gzip(state.doc).slice(0, 40)]) {
      const s = new MemoryStorage();
      await s.putIfAbsent(key, new Blob([bad]), "application/json");
      const t = makeApp(up.url, { env: ON, storage: s });
      const r = await t.get("/npm/is-odd");
      expect(r.status).toBe(200);
      expect(r.headers.get("x-bunten-cache")).toBe("MISS");
      expect(await r.text()).toBe(state.doc);
      expect(t.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(1);
    }
    expect(storage.writes).toBe(0);
  });

  test("a stored object larger than a mutable body may be is not read", async () => {
    const state = { doc: "{}", etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    await storage.putIfAbsent(mutableStoreKey("npm", KEY, 'W/"v1"', "gzip"), new Blob([new Uint8Array(4096)]), "application/json");
    const t = makeApp(up.url, { env: { ...ON, BUNTEN_MUTABLE_MAX_FETCH_BYTES: "2KiB", BUNTEN_MUTABLE_MAX_ENTRY_BYTES: "2KiB" }, storage });
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(200);
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r.text()).toBe("{}");
    expect(t.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(1);
  });

  test("storage fails on read or on write: the response is not affected, and the failure is counted", async () => {
    class Failing implements Storage {
      readonly kind = "failing";
      async get(): Promise<StoredObject | null> {
        throw new Error("storage is down");
      }
      async putIfAbsent(): Promise<boolean> {
        throw new Error("storage is down");
      }
    }
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const t = makeApp(up.url, { env: ON, storage: new Failing() });
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(200);
    expect(await r.text()).toBe(state.doc);
    for (let i = 0; i < 200 && t.app.metrics.storageErrors.get({ ecosystem: "npm" }) < 2; i++) await sleep(5);
    // One failed read, one failed write.
    expect(t.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(2);
    expect((await t.get("/npm/is-odd")).headers.get("x-bunten-cache")).toBe("HIT");
  });
});

describe("the store is off unless storage is shared", () => {
  test("with the store off there is no HEAD and nothing is written", async () => {
    const up = registry({ doc: doc("one"), etag: 'W/"v1"' });
    const storage = new MemoryStorage();
    const t = makeApp(up.url, { storage });
    await (await t.get("/npm/is-odd")).arrayBuffer();
    await sleep(30);
    expect(methods(up)).toEqual(["GET"]);
    expect(storage.writes).toBe(0);
  });

  test("BUNTEN_MUTABLE_STORE: auto follows the backend, on and off are explicit, anything else stops startup", () => {
    const base = { BUNTEN_SPOOL_DIR: "/tmp/x" };
    expect(loadConfig({ ...base, BUNTEN_STORAGE: "memory" }).mutableStore).toBe(false);
    expect(loadConfig({ ...base, BUNTEN_STORAGE: "fs" }).mutableStore).toBe(false);
    expect(loadConfig({ ...base, BUNTEN_STORAGE: "s3", BUNTEN_S3_BUCKET: "b" }).mutableStore).toBe(true);
    expect(loadConfig({ ...base, BUNTEN_STORAGE: "gcs", BUNTEN_GCS_BUCKET: "b" }).mutableStore).toBe(true);
    expect(loadConfig({ ...base, BUNTEN_STORAGE: "s3", BUNTEN_S3_BUCKET: "b", BUNTEN_MUTABLE_STORE: "off" }).mutableStore).toBe(false);
    expect(loadConfig({ ...base, BUNTEN_STORAGE: "fs", BUNTEN_MUTABLE_STORE: "on" }).mutableStore).toBe(true);
    expect(() => loadConfig({ ...base, BUNTEN_MUTABLE_STORE: "true" })).toThrow(/BUNTEN_MUTABLE_STORE must be auto, on or off/);
  });

  test("the deny object may not live under mutable/", () => {
    expect(() => loadConfig({ BUNTEN_DENY_OBJECT: "mutable/deny.txt" })).toThrow(/must not be under mutable\//);
    expect(() => loadConfig({ BUNTEN_DENY_OBJECT: "Mutable/deny.txt" })).toThrow(/must not be under Mutable\//);
    expect(loadConfig({ BUNTEN_DENY_OBJECT: "policy/deny.txt" }).policy.denyObject).toBe("policy/deny.txt");
  });
});

describe("a tarball fill reads its digest from a stored document", () => {
  test("a new process verifies a tarball without fetching the package document again", async () => {
    const tarball = new TextEncoder().encode("tarball bytes");
    const meta = JSON.stringify({
      name: "is-odd",
      versions: { "1.0.0": { dist: { tarball: "https://registry.npmjs.org/is-odd/-/is-odd-1.0.0.tgz", integrity: sri("sha512", tarball) } } },
    });
    const up = upstream((req, path) => {
      if (path.endsWith(".tgz")) return new Response(tarball);
      return new Response(gzip(meta), { headers: { "content-type": "application/json", "content-encoding": "gzip", etag: 'W/"m1"' } });
    });
    const storage = new MemoryStorage();
    const first = makeApp(up.url, { env: ON, storage });
    await (await first.get("/npm/is-odd", { headers: { accept: "application/vnd.npm.install-v1+json" } })).arrayBuffer();
    expect(await stored(storage, mutableStoreKey("npm", "npm/meta/abbreviated/is-odd", 'W/"m1"', "gzip"))).toBe(true);
    const before = up.requests.length;

    const second = makeApp(up.url, { env: ON, storage });
    const r = await second.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(200);
    expect(await bytesOf(r)).toEqual(tarball);
    expect(up.requests.slice(before).map((q) => `${q.method} ${q.path}`)).toEqual(["HEAD /is-odd", "GET /is-odd/-/is-odd-1.0.0.tgz"]);
  });
});

/** A storage that answers every get with one object, as given. */
function fixed(make: () => StoredObject): Storage & { puts: number } {
  return {
    kind: "fixed",
    puts: 0,
    async get() {
      return make();
    },
    async putIfAbsent() {
      this.puts++;
      return true;
    },
  };
}

const streamOf = (...chunks: Uint8Array[]) =>
  new ReadableStream<Uint8Array>({
    start(c) {
      for (const chunk of chunks) c.enqueue(chunk);
      c.close();
    },
  });

describe("a stored body is read within the size storage announced, and within a time", () => {
  const state = { doc: doc("one"), etag: 'W/"v1"' };
  const good = gzip(state.doc);

  test("a body longer than announced is given up at the first byte too many", async () => {
    const up = registry(state);
    let pulled = 0;
    let cancelled = false;
    const storage = fixed(() => ({
      size: good.byteLength,
      body: new ReadableStream<Uint8Array>({
        pull(c) {
          pulled++;
          c.enqueue(pulled === 1 ? good : new Uint8Array(1024));
        },
        cancel() {
          cancelled = true;
        },
      }),
    }));
    const t = makeApp(up.url, { env: ON, storage });
    const r = await t.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r.text()).toBe(state.doc);
    expect(cancelled).toBe(true);
    // The endless stream was not drained.
    expect(pulled).toBeLessThan(5);
    expect(t.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(1);
  });

  test("a body shorter than announced is not used", async () => {
    const up = registry(state);
    const storage = fixed(() => ({ size: good.byteLength, body: streamOf(good.slice(0, good.byteLength - 3)) }));
    const t = makeApp(up.url, { env: ON, storage });
    const r = await t.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r.text()).toBe(state.doc);
    expect(t.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(1);
  });

  test("a body that comes in pieces, or as a Blob, is used", async () => {
    const up = registry(state);
    for (const body of [streamOf(good.slice(0, 7), good.slice(7, 100), good.slice(100)), new Blob([good])]) {
      const t = makeApp(up.url, { env: ON, storage: fixed(() => ({ size: good.byteLength, body })) });
      const r = await t.get("/npm/is-odd");
      expect(r.headers.get("x-bunten-cache")).toBe("STORED");
      expect(await r.text()).toBe(state.doc);
    }
  });

  test("a body that stops arriving, or a lookup that never answers, is given up after the upstream timeout", async () => {
    const up = registry(state);
    let cancelled = false;
    const stalled: Storage = fixed(() => ({
      size: good.byteLength,
      body: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(good.slice(0, 10));
        },
        cancel() {
          cancelled = true;
        },
      }),
    }));
    const silent: Storage = { kind: "silent", get: () => new Promise(() => {}), putIfAbsent: async () => true };
    for (const storage of [stalled, silent]) {
      const t = makeApp(up.url, { env: { ...ON, BUNTEN_UPSTREAM_TIMEOUT: "100ms" }, storage });
      const started = Date.now();
      const r = await t.get("/npm/is-odd");
      expect(r.status).toBe(200);
      expect(r.headers.get("x-bunten-cache")).toBe("MISS");
      expect(await r.text()).toBe(state.doc);
      expect(Date.now() - started).toBeLessThan(2000);
      expect(t.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(1);
      // The mutable slot is free again: the next document is served.
      expect((await t.get("/npm/is-even")).status).toBe(200);
    }
    expect(cancelled).toBe(true);
  });
});

describe("the write to storage", () => {
  test("starts only after the request has its answer", async () => {
    const up = registry({ doc: doc("one"), etag: 'W/"v1"' });
    const storage = new MemoryStorage();
    const t = makeApp(up.url, { env: ON, storage });
    const r = await t.get("/npm/is-odd");
    // The response is here and nothing has been written yet.
    expect(storage.writes).toBe(0);
    await r.arrayBuffer();
    expect(await stored(storage, mutableStoreKey("npm", KEY, 'W/"v1"', "gzip"))).toBe(true);
  });

  test("is skipped when 64 writes are under way, and the document is still served", async () => {
    const up = upstream((req, path) =>
      new Response(gzip(`{"name":"${path}"}`), { headers: { "content-type": "application/json", "content-encoding": "gzip", etag: `"${path}"` } }),
    );
    let started = 0;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => (release = resolve));
    const storage: Storage = {
      kind: "slow",
      get: async () => null,
      async putIfAbsent() {
        started++;
        await gate;
        return true;
      },
    };
    const t = makeApp(up.url, { env: ON, storage });
    for (let i = 0; i < 70; i++) {
      const r = await t.get(`/npm/pkg-${i}`);
      expect(r.status).toBe(200);
      await r.arrayBuffer();
    }
    await sleep(30);
    expect(started).toBe(64);
    release();
    await sleep(30);
    // Room again.
    await (await t.get("/npm/pkg-next")).arrayBuffer();
    await sleep(30);
    expect(started).toBe(65);
  });

  test("a body that is refused for its size is not written", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const size = gzip(state.doc).byteLength;
    const storage = new MemoryStorage();
    const t = makeApp(up.url, {
      env: { ...ON, BUNTEN_MUTABLE_MAX_FETCH_BYTES: `${size - 1}B`, BUNTEN_MUTABLE_MAX_ENTRY_BYTES: `${size - 1}B`, BUNTEN_MUTABLE_FETCH_BUDGET_BYTES: `${2 * (size - 1)}B` },
      storage,
    });
    expect((await t.get("/npm/is-odd")).status).toBe(502);
    await sleep(30);
    expect(storage.writes).toBe(0);
  });
});

describe("storage that does not finish", () => {
  test("writes that never end hold at most half of the mutable fetch budget", async () => {
    // Not compressed, so that the size fetched is the size held.
    const body = new TextEncoder().encode(doc("x"));
    const up = upstream((req, path) => new Response(body, { headers: { "content-type": "application/json", etag: `"${path}"` } }));
    let started = 0;
    const storage: Storage = {
      kind: "stuck",
      get: async () => null,
      putIfAbsent() {
        started++;
        return new Promise(() => {});
      },
    };
    const max = body.byteLength;
    const t = makeApp(up.url, {
      env: { ...ON, BUNTEN_MUTABLE_MAX_FETCH_BYTES: `${max}B`, BUNTEN_MUTABLE_MAX_ENTRY_BYTES: `${max}B`, BUNTEN_MUTABLE_FETCH_BUDGET_BYTES: `${4 * max}B` },
      storage,
    });
    for (let i = 0; i < 8; i++) {
      // Every document is still fetched and served: the stuck writes leave room.
      const r = await t.get(`/npm/pkg-${i}`);
      expect(r.status).toBe(200);
      await r.arrayBuffer();
      await sleep(5);
    }
    // Two bodies are half of the budget.
    expect(started).toBe(2);
  });

  test("lookups that never end are counted, and storage is no longer asked after 16 of them", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    let gets = 0;
    const storage: Storage = {
      kind: "silent",
      get() {
        gets++;
        return new Promise(() => {});
      },
      putIfAbsent: async () => true,
    };
    const t = makeApp(up.url, { env: { ...ON, BUNTEN_UPSTREAM_TIMEOUT: "20ms" }, storage });
    for (let i = 0; i < 16; i++) {
      const r = await t.get(`/npm/pkg-${i}`);
      expect(r.status).toBe(200);
      await r.arrayBuffer();
    }
    expect(gets).toBe(16);
    const before = up.requests.length;
    const r = await t.get("/npm/pkg-after");
    expect(r.status).toBe(200);
    // Not even the HEAD: straight to the GET.
    expect(gets).toBe(16);
    expect(methods(up).slice(before)).toEqual(["GET"]);
  });

  test("a body that is ready but arrives in many pieces is given up when its time is over", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const good = gzip(state.doc);
    let pulled = 0;
    const storage = fixed(() => ({
      size: good.byteLength,
      // One byte at a time, each ready at once, and each pull uses up real time.
      body: new ReadableStream<Uint8Array>({
        pull(c) {
          const until = Date.now() + 5;
          while (Date.now() < until);
          c.enqueue(good.slice(pulled, pulled + 1));
          if (++pulled === good.byteLength) c.close();
        },
      }),
    }));
    const t = makeApp(up.url, { env: { ...ON, BUNTEN_UPSTREAM_TIMEOUT: "40ms" }, storage });
    const r = await t.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(await r.text()).toBe(state.doc);
    expect(pulled).toBeLessThan(good.byteLength);
  });

  test("a stream whose cancel never ends does not hold the request", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = fixed(() => ({
      size: 100,
      body: new ReadableStream<Uint8Array>({
        cancel: () => new Promise<void>(() => {}),
      }),
    }));
    const t = makeApp(up.url, { env: { ...ON, BUNTEN_UPSTREAM_TIMEOUT: "50ms" }, storage });
    const started = Date.now();
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(200);
    expect(await r.text()).toBe(state.doc);
    expect(Date.now() - started).toBeLessThan(2000);
  });
});

describe("the shared store on each backend", () => {
  const state = { doc: doc("one"), etag: 'W/"v1"' };

  async function roundTrip(storage: Storage): Promise<void> {
    const up = registry(state);
    const first = makeApp(up.url, { env: ON, storage });
    const r1 = await first.get("/npm/is-odd", GZ);
    expect(r1.headers.get("x-bunten-cache")).toBe("MISS");
    await r1.arrayBuffer();
    const key = mutableStoreKey("npm", KEY, 'W/"v1"', "gzip");
    let found = false;
    for (let i = 0; i < 200 && !found; i++) {
      const o = await storage.get(key);
      if (o) {
        found = true;
        expect(new Uint8Array(await new Response(o.body).arrayBuffer())).toEqual(gzip(state.doc));
      } else await sleep(5);
    }
    expect(found).toBe(true);

    const second = makeApp(up.url, { env: ON, storage });
    const r2 = await second.get("/npm/is-odd", GZ);
    expect(r2.headers.get("x-bunten-cache")).toBe("STORED");
    expect(await bytesOf(r2)).toEqual(gzip(state.doc));
    const plain = await second.get("/npm/is-odd");
    expect(await plain.text()).toBe(state.doc);
    expect(methods(up)).toEqual(["HEAD", "GET", "HEAD"]);
    expect(first.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(0);
    expect(second.app.metrics.storageErrors.get({ ecosystem: "npm" })).toBe(0);
  }

  test("fs", async () => {
    const dir = await mkdtemp(join(tmpdir(), "bunten-mutable-store-"));
    try {
      await roundTrip(new FsStorage(dir));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  test("s3 (a fake endpoint): a conditional PUT under mutable/, then a GET", async () => {
    const objects = new Map<string, Uint8Array>();
    const s3 = upstream(async (req, path) => {
      const key = decodeURIComponent(path.replace(/^\/bucket\//, ""));
      if (req.method === "PUT") {
        if (req.headers.get("if-none-match") === "*" && objects.has(key)) return new Response("", { status: 412 });
        objects.set(key, new Uint8Array(await req.arrayBuffer()));
        return new Response("", { status: 200, headers: { etag: '"x"' } });
      }
      const o = objects.get(key);
      if (!o) return new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
      return new Response(req.method === "HEAD" ? null : o, {
        headers: { "content-length": String(o.byteLength), etag: '"x"', "last-modified": new Date().toUTCString() },
      });
    });
    await roundTrip(new S3Storage({ bucket: "bucket", prefix: "cache/", endpoint: s3.url, region: "us-east-1", accessKeyId: "test", secretAccessKey: "test" }));
    expect([...objects.keys()]).toEqual([`cache/${mutableStoreKey("npm", KEY, 'W/"v1"', "gzip")}`]);
    const put = s3.requests.find((q) => q.method === "PUT")!;
    expect(put.headers.get("if-none-match")).toBe("*");
    expect(put.headers.get("content-type")).toBe("application/json");
    expect(put.headers.get("content-length")).toBe(String(gzip(state.doc).byteLength));
  });

  test("gcs (a fake XML API endpoint): a PUT with a generation precondition under mutable/, then a GET", async () => {
    const objects = new Map<string, Uint8Array>();
    const gcs = upstream(async (req, path) => {
      if (req.headers.get("authorization") !== "Bearer tok") return new Response("", { status: 401 });
      const key = decodeURIComponent(path.replace(/^\/my-bucket\//, ""));
      if (req.method === "PUT") {
        const body = new Uint8Array(await req.arrayBuffer());
        if (req.headers.get("x-goog-if-generation-match") === "0" && objects.has(key)) return new Response("", { status: 412 });
        objects.set(key, body);
        return new Response("", { status: 200 });
      }
      const o = objects.get(key);
      if (!o) return new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
      return new Response(o, { headers: { "content-length": String(o.byteLength) } });
    });
    const credentials = { describe: async () => "test", token: async () => "tok", invalidate: () => {} };
    await roundTrip(new GcsStorage({ bucket: "my-bucket", prefix: "cache/", endpoint: gcs.url, credentials }));
    expect([...objects.keys()]).toEqual([`cache/${mutableStoreKey("npm", KEY, 'W/"v1"', "gzip")}`]);
    const put = gcs.requests.find((q) => q.method === "PUT")!;
    expect(put.headers.get("x-goog-if-generation-match")).toBe("0");
    expect(put.headers.get("content-length")).toBe(String(gzip(state.doc).byteLength));
  });
});

describe("the policy still decides when a document comes from storage", () => {
  test("a denied package is refused before upstream or storage is asked", async () => {
    const state = { doc: doc("one"), etag: 'W/"v1"' };
    const up = registry(state);
    const storage = new MemoryStorage();
    await warm(up, storage, 'W/"v1"');
    const before = up.requests.length;
    const t = makeApp(up.url, { env: { ...ON, BUNTEN_DENY: "npm:is-odd" }, storage });
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(403);
    expect(up.requests.length).toBe(before);
  });
});
