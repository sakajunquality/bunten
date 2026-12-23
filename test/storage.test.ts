import { afterAll, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, readdir, rm, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { prepareSpoolDir, SPOOL_LEFTOVER_MIN_AGE_MS } from "../src/core/spool.ts";
import { FsStorage } from "../src/storage/fs.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import { S3Storage } from "../src/storage/s3.ts";
import type { Storage } from "../src/storage/types.ts";
import { cleanupSpoolDirs, fakeUpstream, makeApp } from "./helpers.ts";

const dirs: string[] = [];
afterAll(async () => {
  cleanupSpoolDirs();
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});
async function tempDir(): Promise<string> {
  const d = await mkdtemp(join(tmpdir(), "bunten-test-"));
  dirs.push(d);
  return d;
}

const bytes = (s: string) => new Blob([s]);
const read = async (st: Storage, key: string) => {
  const o = await st.get(key);
  return o ? new Response(o.body).text() : null;
};

describe.each([
  ["memory", async () => new MemoryStorage() as Storage],
  ["fs", async () => new FsStorage(await tempDir()) as Storage],
])("%s storage", (_name, make) => {
  test("put-if-absent is write-once", async () => {
    const st = await make();
    expect(await st.get("npm/tarballs/a/a-1.0.0.tgz")).toBeNull();
    expect(await st.putIfAbsent("npm/tarballs/a/a-1.0.0.tgz", bytes("first"), "application/octet-stream")).toBe(true);
    expect(await st.putIfAbsent("npm/tarballs/a/a-1.0.0.tgz", bytes("second"), "application/octet-stream")).toBe(false);
    expect(await read(st, "npm/tarballs/a/a-1.0.0.tgz")).toBe("first");
    expect((await st.get("npm/tarballs/a/a-1.0.0.tgz"))!.size).toBe(5);
  });

  test("keys differing only in case do not collide", async () => {
    const st = await make();
    await st.putIfAbsent("npm/tarballs/JSONStream/JSONStream-1.0.0.tgz", bytes("upper"), "x");
    await st.putIfAbsent("npm/tarballs/jsonstream/jsonstream-1.0.0.tgz", bytes("lower"), "x");
    expect(await read(st, "npm/tarballs/JSONStream/JSONStream-1.0.0.tgz")).toBe("upper");
    expect(await read(st, "npm/tarballs/jsonstream/jsonstream-1.0.0.tgz")).toBe("lower");
  });

  test.each(["../escape", "a/../../b", "/abs", "a//b", "a/./b", "a\\b", "a b", ""])("rejects unsafe key %j", async (key) => {
    const st = await make();
    await expect(st.putIfAbsent(key, bytes("x"), "x")).rejects.toThrow();
  });
});

test("fs storage leaves no temp files behind, even on lost races", async () => {
  const dir = await tempDir();
  const st = new FsStorage(dir);
  const results = await Promise.all(Array.from({ length: 10 }, (_, i) => st.putIfAbsent("go/m/@v/v1.0.0.zip", bytes(`w${i}`), "x")));
  expect(results.filter(Boolean).length).toBe(1);
  expect(await readdir(join(dir, "go/m/@v"))).toEqual(["v1.0.0.zip"]);
});

test("fs storage removes the temp file when the write fails midway", async () => {
  const dir = await tempDir();
  const st = new FsStorage(dir);
  // A Blob-like whose stream fails after the first chunk (stands in for ENOSPC / I/O errors).
  const failing = {
    size: 10,
    type: "",
    stream: () =>
      new ReadableStream<Uint8Array>({
        pull(c) {
          if (!(this as { sent?: boolean }).sent) {
            (this as { sent?: boolean }).sent = true;
            c.enqueue(new Uint8Array([1, 2, 3]));
          } else {
            c.error(new Error("ENOSPC: no space left on device"));
          }
        },
      }),
  } as unknown as Blob;
  await expect(st.putIfAbsent("go/m/@v/v1.0.0.zip", failing, "x")).rejects.toThrow("ENOSPC");
  expect(await readdir(join(dir, "go/m/@v"))).toEqual([]);
  expect(await st.get("go/m/@v/v1.0.0.zip")).toBeNull();
});

test("fs storage accepts a Bun.file (spool file) as input", async () => {
  const dir = await tempDir();
  const src = join(dir, "spool.part");
  await Bun.write(src, "spooled bytes");
  const st = new FsStorage(join(dir, "store"));
  expect(await st.putIfAbsent("go/m/@v/v1.0.0.zip", Bun.file(src), "x")).toBe(true);
  expect(await read(st, "go/m/@v/v1.0.0.zip")).toBe("spooled bytes");
});

describe("s3 storage (against a fake S3 endpoint)", () => {
  test("conditional PUT sends If-None-Match: * and maps 412 to false; get streams", async () => {
    const objects = new Map<string, Uint8Array>();
    const s3 = fakeUpstream(async (req, path) => {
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
    try {
      const st = new S3Storage({
        bucket: "bucket",
        prefix: "cache/",
        endpoint: s3.url,
        region: "us-east-1",
        accessKeyId: "test",
        secretAccessKey: "test",
      });
      expect(await st.get("go/m/@v/v1.0.0.zip")).toBeNull();
      expect(await st.putIfAbsent("go/m/@v/v1.0.0.zip", bytes("one"), "application/zip")).toBe(true);
      expect(await st.putIfAbsent("go/m/@v/v1.0.0.zip", bytes("two"), "application/zip")).toBe(false);
      const puts = s3.requests.filter((r) => r.method === "PUT");
      expect(puts.length).toBe(2);
      for (const p of puts) {
        expect(p.headers.get("if-none-match")).toBe("*");
        expect(decodeURIComponent(p.path)).toBe("/bucket/cache/go/m/@v/v1.0.0.zip");
        expect(p.headers.get("content-type")).toBe("application/zip");
        expect(p.headers.get("content-length")).toBe("3");
        expect(p.headers.get("transfer-encoding")).toBeNull();
      }
      // A Bun.file body (as used for spool files) is sent with Content-Length too.
      const dir = await tempDir();
      await Bun.write(join(dir, "spool.part"), "spooled-file");
      expect(await st.putIfAbsent("go/m/@v/v2.0.0.zip", Bun.file(join(dir, "spool.part")), "application/zip")).toBe(true);
      const filePut = s3.requests.filter((r) => r.method === "PUT").at(-1)!;
      expect(filePut.headers.get("content-length")).toBe("12");
      expect(filePut.headers.get("transfer-encoding")).toBeNull();
      expect(await read(st, "go/m/@v/v2.0.0.zip")).toBe("spooled-file");

      const o = await st.get("go/m/@v/v1.0.0.zip");
      expect(o!.size).toBe(3);
      expect(o!.body).toBeInstanceOf(ReadableStream);
      expect(await new Response(o!.body).text()).toBe("one");
      expect(decodeURIComponent(st.presignGet("go/m/@v/v1.0.0.zip", 60))).toContain("/bucket/cache/go/m/@v/v1.0.0.zip");
    } finally {
      s3.stop();
    }
  });
});

describe("s3 storage: a miss is decided by one request", () => {
  function fakeS3(head: (n: number) => Response) {
    let heads = 0;
    const s3 = fakeUpstream(async (req) => (req.method === "HEAD" ? head(++heads) : new Response("unexpected", { status: 500 })));
    const st = new S3Storage({ bucket: "bucket", endpoint: s3.url, region: "us-east-1", accessKeyId: "test", secretAccessKey: "test" });
    return { s3, st };
  }

  test("an object stored right after the 404 does not turn the miss into an error", async () => {
    // The object is missing for the first request and there for every later
    // one: another pod, or a fill in this process, stored it in between.
    const { s3, st } = fakeS3((n) =>
      n === 1 ? new Response(null, { status: 404 }) : new Response(null, { headers: { "content-length": "3", etag: '"x"' } }),
    );
    try {
      expect(await st.get("go/m/@v/v1.0.0.zip")).toBeNull();
      expect(s3.requests.length).toBe(1);
      // The next lookup finds it.
      expect((await st.get("go/m/@v/v1.0.0.zip"))!.size).toBe(3);
    } finally {
      s3.stop();
    }
  });

  test("a failure that is not a 404 is an error, not a miss", async () => {
    const { s3, st } = fakeS3(() => new Response(null, { status: 403 }));
    try {
      await expect(st.get("go/m/@v/v1.0.0.zip")).rejects.toThrow();
    } finally {
      s3.stop();
    }
  });
});

describe("redirect serve mode", () => {
  test("immutable hits redirect to a presigned URL when the backend supports it", async () => {
    const zip = bytes("zip");
    const up = fakeUpstream(() => new Response(zip));
    class PresignMemory extends MemoryStorage {
      presignGet(key: string, ttl: number) {
        return `https://objects.example/${key}?ttl=${ttl}`;
      }
    }
    try {
      const t = makeApp(up.url, { storage: new PresignMemory(), env: { BUNTEN_SERVE_MODE: "redirect", BUNTEN_PRESIGN_TTL: "60s" } });
      const path = "/go/m.io/x/@v/v1.0.0.zip";
      // A miss is also served from storage after the fill, so it redirects too.
      expect((await t.get(path)).status).toBe(302);
      const r = await t.get(path);
      expect(r.status).toBe(302);
      expect(r.headers.get("location")).toBe("https://objects.example/go/m.io/x/@v/v1.0.0.zip?ttl=60");
    } finally {
      up.stop();
    }
  });
});

describe("spool dir startup cleanup", () => {
  test("removes only old regular files named like spool files", async () => {
    const dir = await mkdtemp(join(tmpdir(), "bunten-spool-clean-"));
    try {
      const old = "11111111-2222-3333-4444-555555555555.part";
      const fresh = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.part";
      const dirLike = "99999999-8888-7777-6666-555555555555.part";
      await Bun.write(join(dir, old), "x");
      await Bun.write(join(dir, fresh), "x");
      await Bun.write(join(dir, "cache-object.tgz"), "keep");
      await mkdir(join(dir, "subdir"));
      await Bun.write(join(dir, "subdir", "file"), "keep");
      await mkdir(join(dir, dirLike));
      const past = new Date(Date.now() - 2 * SPOOL_LEFTOVER_MIN_AGE_MS);
      await utimes(join(dir, old), past, past);
      await utimes(join(dir, dirLike), past, past);

      expect(await prepareSpoolDir(dir)).toBe(1);
      expect((await readdir(dir)).sort()).toEqual([dirLike, fresh, "cache-object.tgz", "subdir"].sort());
      expect(await readdir(join(dir, "subdir"))).toEqual(["file"]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
