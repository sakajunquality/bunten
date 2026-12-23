import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { acceptsGzip } from "../src/core/engine.ts";
import { cleanupSpoolDirs, fakeUpstream, makeApp, sri, type FakeUpstream } from "./helpers.ts";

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

const JSON_TYPE = { "content-type": "application/json" };
const text = (s: string) => new TextEncoder().encode(s);
const gzip = (s: string): Uint8Array<ArrayBuffer> => Bun.gzipSync(s);
const bytesOf = async (r: Response): Promise<Uint8Array<ArrayBuffer>> => new Uint8Array(await r.arrayBuffer());
const gunzipText = (b: Uint8Array<ArrayBuffer>) => new TextDecoder().decode(Bun.gunzipSync(b));

/** A package document large enough that gzip makes a real difference. */
const DOC = JSON.stringify({ name: "is-odd", versions: Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`1.0.${i}`, { name: "is-odd" }])) });

/** An upstream that answers like the npm registry: gzip when asked, with an ETag, and 304 to a matching If-None-Match. */
function gzipUpstream(state: { doc: string; etag: string | null }) {
  return upstream((req) => {
    if (state.etag !== null && req.headers.get("if-none-match") === state.etag) {
      return new Response(null, { status: 304, headers: { etag: state.etag } });
    }
    const headers: Record<string, string> = { ...JSON_TYPE };
    if (state.etag !== null) headers.etag = state.etag;
    if ((req.headers.get("accept-encoding") ?? "").includes("gzip")) {
      return new Response(gzip(state.doc), { headers: { ...headers, "content-encoding": "gzip" } });
    }
    return new Response(state.doc, { headers });
  });
}

describe("mutable responses are fetched and kept as gzip", () => {
  test("upstream is asked for gzip; a client that accepts gzip gets upstream's bytes", async () => {
    const up = gzipUpstream({ doc: DOC, etag: 'W/"v1"' });
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd", { headers: { "accept-encoding": "gzip, deflate, br" } });
    expect(up.requests[0]!.headers.get("accept-encoding")).toBe("gzip");
    expect(r.status).toBe(200);
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(r.headers.get("content-encoding")).toBe("gzip");
    expect(r.headers.get("vary")).toBe("accept-encoding");
    expect(r.headers.get("content-type")).toBe("application/json");
    const body = await bytesOf(r);
    expect(body).toEqual(gzip(DOC));
    expect(r.headers.get("content-length")).toBe(String(body.byteLength));
    expect(body.byteLength).toBeLessThan(DOC.length / 5);
    expect(gunzipText(body)).toBe(DOC);
    expect(t.app.metrics.bytesServed.get({ ecosystem: "npm", class: "mutable" })).toBe(body.byteLength);
  });

  test("a client that does not accept gzip gets the decoded document from the same copy", async () => {
    const up = gzipUpstream({ doc: DOC, etag: 'W/"v1"' });
    const t = makeApp(up.url);
    await (await t.get("/npm/is-odd", { headers: { "accept-encoding": "gzip" } })).arrayBuffer();
    const served = t.app.metrics.bytesServed.get({ ecosystem: "npm", class: "mutable" });

    const plain: Record<string, string>[] = [{}, { "accept-encoding": "identity" }, { "accept-encoding": "gzip;q=0, identity" }, { "accept-encoding": "br" }];
    for (const headers of plain) {
      const r = await t.get("/npm/is-odd", { headers });
      expect(r.headers.get("x-bunten-cache")).toBe("HIT");
      expect(r.headers.get("content-encoding")).toBeNull();
      expect(r.headers.get("vary")).toBe("accept-encoding");
      // The length is not known before the body is decoded.
      expect(r.headers.get("content-length")).toBeNull();
      expect(await r.text()).toBe(DOC);
    }
    // One upstream fetch served both forms.
    expect(up.requests.length).toBe(1);
    // Decoded bytes are counted as they go out.
    expect(t.app.metrics.bytesServed.get({ ecosystem: "npm", class: "mutable" })).toBe(served + 4 * DOC.length);
  });

  test("HEAD and If-None-Match work for both forms", async () => {
    const up = gzipUpstream({ doc: DOC, etag: 'W/"v1"' });
    const t = makeApp(up.url);
    const head = await t.get("/npm/is-odd", { method: "HEAD", headers: { "accept-encoding": "gzip" } });
    expect(head.status).toBe(200);
    expect(head.headers.get("content-encoding")).toBe("gzip");
    expect(head.headers.get("content-length")).toBe(String(gzip(DOC).byteLength));
    expect(await head.text()).toBe("");

    const plainHead = await t.get("/npm/is-odd", { method: "HEAD" });
    expect(plainHead.status).toBe(200);
    expect(plainHead.headers.get("content-encoding")).toBeNull();
    expect(plainHead.headers.get("content-length")).toBeNull();
    expect(await plainHead.text()).toBe("");

    for (const enc of ["gzip", "identity"]) {
      const r = await t.get("/npm/is-odd", { headers: { "accept-encoding": enc, "if-none-match": 'W/"v1"' } });
      expect(r.status).toBe(304);
      expect(await r.text()).toBe("");
    }
    expect(up.requests.length).toBe(1);
  });

  test("an upstream that does not compress is served as before", async () => {
    const up = upstream(() => new Response(DOC, { headers: JSON_TYPE }));
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd", { headers: { "accept-encoding": "gzip" } });
    expect(r.headers.get("content-encoding")).toBeNull();
    expect(r.headers.get("vary")).toBeNull();
    expect(r.headers.get("content-length")).toBe(String(DOC.length));
    expect(await r.text()).toBe(DOC);
  });

  test("an encoding that was not asked for is an upstream error and is not cached", async () => {
    let enc = "br";
    const up = upstream(() => new Response(gzip(DOC), { headers: { ...JSON_TYPE, "content-encoding": enc } }));
    const t = makeApp(up.url);
    for (enc of ["br", "zstd", "gzip, gzip", "deflate"]) {
      const r = await t.get("/npm/is-odd", { headers: { "accept-encoding": "gzip" } });
      expect(r.status).toBe(502);
      expect(await r.text()).toContain("content-encoding that was not asked for");
    }
    expect(t.app.metrics.upstreamErrors.get({ ecosystem: "npm" })).toBe(4);
    enc = "x-gzip";
    const ok = await t.get("/npm/is-odd", { headers: { "accept-encoding": "gzip" } });
    expect(ok.status).toBe(200);
    expect(ok.headers.get("content-encoding")).toBe("gzip");
    expect(gunzipText(await bytesOf(ok))).toBe(DOC);
  });

  test("a body marked gzip that is not gzip is refused, not handed on as gzip", async () => {
    const up = upstream(() => new Response(DOC, { headers: { ...JSON_TYPE, "content-encoding": "gzip" } }));
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd", { headers: { "accept-encoding": "gzip" } });
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("marked gzip but is not gzip");
    // Nothing was cached: the next request asks upstream again.
    await t.get("/npm/is-odd");
    expect(up.requests.length).toBe(2);
  });

  test("the size limits count the bytes as stored", async () => {
    const doc = JSON.stringify({ name: "big", pad: "x".repeat(200_000) });
    expect(gzip(doc).byteLength).toBeLessThan(4096);
    const up = gzipUpstream({ doc, etag: null });
    // The decoded document is larger than both limits; its gzip form fits.
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_MAX_ENTRY_BYTES: "4KiB", BUNTEN_MUTABLE_MAX_FETCH_BYTES: "8KiB" } });
    expect((await t.get("/npm/big", { headers: { "accept-encoding": "gzip" } })).status).toBe(200);
    const again = await t.get("/npm/big");
    expect(again.headers.get("x-bunten-cache")).toBe("HIT");
    expect(await again.text()).toBe(doc);
    expect(up.requests.length).toBe(1);
  });

  test("immutable objects are still fetched as identity", async () => {
    const up = upstream(() => new Response("PK zip"));
    const t = makeApp(up.url);
    expect((await t.get("/go/golang.org/x/text/@v/v0.14.0.zip", { headers: { "accept-encoding": "gzip" } })).status).toBe(200);
    expect(up.requests[0]!.headers.get("accept-encoding")).toBe("identity");
  });
});

describe("an expired mutable copy is revalidated", () => {
  test("304 keeps the copy and makes it fresh again; a change is fetched", async () => {
    const state = { doc: DOC, etag: 'W/"v1"' as string | null };
    const up = gzipUpstream(state);
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_TTL: "5m" } });
    const labels = { ecosystem: "npm", class: "mutable" };

    expect((await t.get("/npm/is-odd")).headers.get("x-bunten-cache")).toBe("MISS");
    // The first request has nothing to revalidate.
    expect(up.requests[0]!.headers.get("if-none-match")).toBeNull();

    t.clock.now += 6 * 60_000;
    const r2 = await t.get("/npm/is-odd");
    expect(r2.status).toBe(200);
    expect(r2.headers.get("x-bunten-cache")).toBe("REVALIDATED");
    expect(r2.headers.get("etag")).toBe('W/"v1"');
    expect(await r2.text()).toBe(DOC);
    expect(up.requests.length).toBe(2);
    expect(up.requests[1]!.headers.get("if-none-match")).toBe('W/"v1"');
    expect(up.requests[1]!.headers.get("accept-encoding")).toBe("gzip");
    expect(t.app.metrics.cache.get({ ...labels, result: "revalidated" })).toBe(1);

    // The copy is fresh for another TTL, counted from the 304.
    t.clock.now += 4 * 60_000;
    expect((await t.get("/npm/is-odd")).headers.get("x-bunten-cache")).toBe("HIT");
    expect(up.requests.length).toBe(2);

    // Upstream changed: the conditional request brings the new document.
    state.doc = JSON.stringify({ name: "is-odd", changed: true });
    state.etag = 'W/"v2"';
    t.clock.now += 6 * 60_000;
    const r4 = await t.get("/npm/is-odd");
    expect(r4.headers.get("x-bunten-cache")).toBe("MISS");
    expect(r4.headers.get("etag")).toBe('W/"v2"');
    expect(await r4.text()).toBe(state.doc);
    expect(up.requests[2]!.headers.get("if-none-match")).toBe('W/"v1"');

    // The next revalidation uses the new ETag.
    t.clock.now += 6 * 60_000;
    expect((await t.get("/npm/is-odd")).headers.get("x-bunten-cache")).toBe("REVALIDATED");
    expect(up.requests[3]!.headers.get("if-none-match")).toBe('W/"v2"');
    expect(t.app.metrics.cache.get({ ...labels, result: "miss" })).toBe(2);
  });

  test("a copy that came without an ETag is fetched again in full", async () => {
    const up = gzipUpstream({ doc: DOC, etag: null });
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_TTL: "5m" } });
    await t.get("/npm/is-odd");
    t.clock.now += 6 * 60_000;
    expect((await t.get("/npm/is-odd")).headers.get("x-bunten-cache")).toBe("MISS");
    expect(up.requests[1]!.headers.get("if-none-match")).toBeNull();
  });

  test("a 304 to a request that carried no validator is an error", async () => {
    const up = upstream(() => new Response(null, { status: 304 }));
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("upstream status 304");
  });

  test("upstream failing at revalidation serves the stale copy", async () => {
    let fail = false;
    const state = { doc: DOC, etag: 'W/"v1"' };
    const inner = gzipUpstream(state);
    const up = upstream((req, path) => (fail ? new Response("down", { status: 503 }) : fetch(inner.url + path, { headers: req.headers, decompress: false })));
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_TTL: "5m" } });
    await t.get("/npm/is-odd");
    fail = true;
    t.clock.now += 6 * 60_000;
    const r = await t.get("/npm/is-odd");
    expect(r.headers.get("x-bunten-cache")).toBe("STALE");
    expect(await r.text()).toBe(DOC);
  });
});

describe("npm verification reads gzip metadata", () => {
  const tarball = text("the real tarball");

  function registry(state: { versions: string[]; etag: string }, opts: { doc?: (versions: Record<string, unknown>) => string | Uint8Array } = {}) {
    return upstream((req, path) => {
      if (path.startsWith("/is-odd/-/")) return new Response(tarball);
      if (path !== "/is-odd") return new Response("not found", { status: 404 });
      if (req.headers.get("if-none-match") === state.etag) return new Response(null, { status: 304 });
      const versions: Record<string, unknown> = {};
      for (const v of state.versions) {
        versions[v] = { dist: { tarball: `https://registry.npmjs.org/is-odd/-/is-odd-${v}.tgz`, integrity: sri("sha512", tarball) } };
      }
      const doc = opts.doc ? opts.doc(versions) : JSON.stringify({ name: "is-odd", versions });
      return new Response(typeof doc === "string" ? gzip(doc) : doc, { headers: { ...JSON_TYPE, "content-encoding": "gzip", etag: state.etag } });
    });
  }

  test("a tarball is verified against metadata that arrived as gzip", async () => {
    const up = registry({ versions: ["1.0.0"], etag: 'W/"a"' });
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(200);
    expect(await bytesOf(r)).toEqual(tarball);
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-1.0.0.tgz")).toBe(true);
    const meta = up.requests.find((x) => x.path === "/is-odd")!;
    expect(meta.headers.get("accept-encoding")).toBe("gzip");
    // The tarball itself is fetched as identity.
    expect(up.requests.find((x) => x.path.startsWith("/is-odd/-/"))!.headers.get("accept-encoding")).toBe("identity");
  });

  test("a version published after the copy was cached is found by the conditional refresh", async () => {
    const state = { versions: ["1.0.0"], etag: 'W/"a"' };
    const up = registry(state);
    const t = makeApp(up.url);
    expect((await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz")).status).toBe(200);
    state.versions = ["1.0.0", "2.0.0"];
    state.etag = 'W/"b"';
    expect((await t.get("/npm/is-odd/-/is-odd-2.0.0.tgz")).status).toBe(200);
    const metas = up.requests.filter((x) => x.path === "/is-odd");
    expect(metas.length).toBe(2);
    expect(metas[1]!.headers.get("if-none-match")).toBe('W/"a"');
  });

  test("a refresh that upstream answers with 304 leaves the version unknown", async () => {
    const up = registry({ versions: ["1.0.0"], etag: 'W/"a"' });
    const t = makeApp(up.url);
    expect((await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz")).status).toBe(200);
    const r = await t.get("/npm/is-odd/-/is-odd-9.9.9.tgz");
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("no version in metadata");
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-9.9.9.tgz")).toBe(false);
  });

  test("metadata that decodes to more than BUNTEN_MUTABLE_MAX_FETCH_BYTES is not read", async () => {
    // 2 MiB of padding compresses to a few KiB: small on the wire, large once decoded.
    const up = registry({ versions: ["1.0.0"], etag: 'W/"a"' }, { doc: (versions) => JSON.stringify({ name: "is-odd", pad: "x".repeat(2 * 1024 * 1024), versions }) });
    const t = makeApp(up.url, { env: { BUNTEN_MUTABLE_MAX_FETCH_BYTES: "1MiB" } });
    const r = await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(502);
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-1.0.0.tgz")).toBe(false);
    expect(t.spoolFiles()).toEqual([]);
    // No tarball was downloaded for it.
    expect(up.requests.some((x) => x.path.startsWith("/is-odd/-/"))).toBe(false);
  });

  test("metadata whose gzip stream is damaged is not read", async () => {
    const up = registry({ versions: ["1.0.0"], etag: 'W/"a"' }, {
      doc: (versions) => {
        const gz = gzip(JSON.stringify({ name: "is-odd", versions }));
        return gz.subarray(0, gz.byteLength - 12);
      },
    });
    const t = makeApp(up.url);
    const r = await t.get("/npm/is-odd/-/is-odd-1.0.0.tgz");
    expect(r.status).toBe(502);
    expect(t.storage.has("npm/tarballs/is-odd/is-odd-1.0.0.tgz")).toBe(false);
  });
});

describe("acceptsGzip", () => {
  test("reads Accept-Encoding", () => {
    for (const v of ["gzip", "GZIP", "gzip, deflate, br", "deflate, gzip;q=0.5", "x-gzip", "*", "identity;q=0, *;q=0.1", "br;q=1.0, gzip;q=0.8, *;q=0.1"]) {
      expect(acceptsGzip(v)).toBe(true);
    }
    for (const v of [null, "", "identity", "br", "gzip;q=0", "gzip; q=0.0", "*;q=0", "br, *;q=0", "gzipped", "gzip;q=0, *"]) {
      expect(acceptsGzip(v)).toBe(false);
    }
  });
});
