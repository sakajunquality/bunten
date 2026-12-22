import { afterAll, afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { classifyGithub, parseRepo, repoIndex } from "../src/adapters/github.ts";
import { loadConfig } from "../src/config.ts";
import { redirectAllowed } from "../src/core/engine.ts";
import { FsStorage } from "../src/storage/fs.ts";
import { cleanupSpoolDirs, fakeUpstream, makeApp, type FakeUpstream } from "./helpers.ts";

afterAll(cleanupSpoolDirs);

const tempDirs: string[] = [];
afterAll(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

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

const ASSET = "/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip";
const KEY = "github/oven-sh/bun/bun-v1.5.0/bun-linux-x64.zip";
const bytes = new TextEncoder().encode("PK fake release asset");
const hostOf = (u: FakeUpstream) => new URL(u.url).host;

function githubApp(github: FakeUpstream, redirectHosts: FakeUpstream[], env: Record<string, string> = {}) {
  return makeApp(github.url, {
    env: {
      BUNTEN_ADAPTERS: "npm,go,github",
      BUNTEN_GITHUB_REPOS: "oven-sh/bun",
      BUNTEN_GITHUB_REDIRECT_HOSTS: redirectHosts.map(hostOf).join(","),
      ...env,
    },
  });
}

describe("github classification", () => {
  const repos = repoIndex(["oven-sh/bun", "BurntSushi/ripgrep"]);

  test.each([
    [ASSET, KEY, ASSET],
    [
      "/oven-sh/bun/releases/download/bun-v1.5.0/SHASUMS256.txt.asc",
      "github/oven-sh/bun/bun-v1.5.0/SHASUMS256.txt.asc",
      "/oven-sh/bun/releases/download/bun-v1.5.0/SHASUMS256.txt.asc",
    ],
    // Owner and repository are case-insensitive on GitHub: one key for every
    // spelling, and the configured spelling goes upstream.
    ["/Oven-SH/BUN/releases/download/bun-v1.5.0/bun-linux-x64.zip", KEY, ASSET],
    [
      "/burntsushi/ripgrep/releases/download/15.1.0/ripgrep-15.1.0-x86_64-unknown-linux-musl.tar.gz",
      "github/burntsushi/ripgrep/15.1.0/ripgrep-15.1.0-x86_64-unknown-linux-musl.tar.gz",
      "/BurntSushi/ripgrep/releases/download/15.1.0/ripgrep-15.1.0-x86_64-unknown-linux-musl.tar.gz",
    ],
    // Tag and asset names keep their case.
    [
      "/oven-sh/bun/releases/download/V1.0+build/Bun_1.0+build.ZIP",
      "github/oven-sh/bun/V1.0+build/Bun_1.0+build.ZIP",
      "/oven-sh/bun/releases/download/V1.0+build/Bun_1.0+build.ZIP",
    ],
  ])("%s -> immutable %s", (path, key, upstreamPath) => {
    const r = classifyGithub(path, repos);
    expect(r.class).toBe("immutable");
    if (r.class !== "immutable") return;
    expect(r.key).toBe(key);
    expect(r.upstream.path).toBe(upstreamPath);
    expect(r.contentType).toBe("application/octet-stream");
    expect(r.expectedDigest).toBeUndefined();
  });

  test.each([
    "/",
    "/oven-sh/bun",
    // Not in the allowlist.
    "/oven-sh/bun-types/releases/download/v1/a.zip",
    "/other/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip",
    // Moves with each release.
    "/oven-sh/bun/releases/latest/download/bun-linux-x64.zip",
    "/oven-sh/bun/releases/latest",
    // Other parts of github.com.
    "/oven-sh/bun/archive/refs/tags/bun-v1.5.0.tar.gz",
    "/oven-sh/bun/releases/tag/bun-v1.5.0",
    "/oven-sh/bun/raw/main/README.md",
    "/oven-sh/bun/releases/download/bun-v1.5.0",
    "/oven-sh/bun/releases/download/bun-v1.5.0/a/b.zip",
    "/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip/",
    // Tags that need percent-encoding are not supported.
    "/oven-sh/bun/releases/download/%40scope%2Fpkg%401.0.0/a.zip",
    "/oven-sh/bun/releases/download/@scope/a.zip",
    "/oven-sh/bun/releases/download/-v1/a.zip",
    // Traversal and odd characters.
    "/oven-sh/bun/releases/download/../a.zip",
    "/oven-sh/bun/releases/download/v1/..",
    "/oven-sh/../releases/download/v1/a.zip",
    "/oven-sh/bun/releases/download/v1/a b.zip",
    "/oven-sh/bun/releases/download/v1/a%2Fb.zip",
    "/oven-sh/bun/releases/download/v1/a?.zip",
    "/oven_sh/bun/releases/download/v1/a.zip",
    "/-oven/bun/releases/download/v1/a.zip",
  ])("%s -> deny", (path) => {
    expect(classifyGithub(path, repos).class).toBe("deny");
  });

  test("tag and asset names are capped at 100 characters", () => {
    const path = (tag: string, asset: string) => `/oven-sh/bun/releases/download/${tag}/${asset}`;
    expect(classifyGithub(path("v".repeat(100), "a".repeat(100)), repos).class).toBe("immutable");
    expect(classifyGithub(path("v".repeat(101), "a.zip"), repos).class).toBe("deny");
    expect(classifyGithub(path("v1", "a".repeat(101)), repos).class).toBe("deny");
  });

  test("with an empty allowlist every path is denied", () => {
    expect(classifyGithub(ASSET, repoIndex([])).class).toBe("deny");
  });

  test.each(["oven-sh/bun", "BurntSushi/ripgrep", "a/b.c_d-e"])("parseRepo accepts %s", (entry) => {
    expect(parseRepo(entry)).toBe(entry);
  });

  test.each(["oven-sh", "oven-sh/*", "*/bun", "oven-sh/bun/extra", "oven-sh/", "/bun", "oven-sh/..", "oven sh/bun", "-a/b", ""])(
    "parseRepo rejects %p",
    (entry) => {
      expect(parseRepo(entry)).toBeNull();
    },
  );
});

describe("github configuration", () => {
  test("the adapter is off by default", () => {
    const c = loadConfig({});
    expect(c.github.enabled).toBe(false);
    expect(c.github.upstream).toBe("https://github.com");
    expect(c.github.redirectHosts).toEqual(["release-assets.githubusercontent.com"]);
    expect(c.github.negativeTtlMs).toBe(60_000);
  });

  test("enabling it without an allowlist fails at startup", () => {
    expect(() => loadConfig({ BUNTEN_ADAPTERS: "npm,github" })).toThrow(/BUNTEN_GITHUB_REPOS/);
  });

  test("the allowlist is trimmed and deduplicated without regard to case", () => {
    const c = loadConfig({ BUNTEN_ADAPTERS: "github", BUNTEN_GITHUB_REPOS: " oven-sh/bun , Oven-SH/Bun,BurntSushi/ripgrep," });
    expect(c.github.enabled).toBe(true);
    expect(c.github.repos).toEqual(["oven-sh/bun", "BurntSushi/ripgrep"]);
  });

  test.each(["oven-sh/*", "oven-sh", "https://github.com/oven-sh/bun"])("allowlist entry %p is rejected", (entry) => {
    expect(() => loadConfig({ BUNTEN_GITHUB_REPOS: entry })).toThrow(/BUNTEN_GITHUB_REPOS/);
  });

  test("an unknown adapter name fails at startup", () => {
    expect(() => loadConfig({ BUNTEN_ADAPTERS: "npm,go,githbu", BUNTEN_GITHUB_REPOS: "oven-sh/bun" })).toThrow(/unknown adapter "githbu"/);
    expect(loadConfig({ BUNTEN_ADAPTERS: " go , npm " }).go.enabled).toBe(true);
  });

  test("redirect hosts are lowercased and may carry a port", () => {
    const c = loadConfig({ BUNTEN_GITHUB_REDIRECT_HOSTS: "Assets.Example.com, 127.0.0.1:9000" });
    expect(c.github.redirectHosts).toEqual(["assets.example.com", "127.0.0.1:9000"]);
  });

  // A redirect target is compared by `URL.host`, so entries take that form.
  test("redirect hosts are stored the way URL.host spells them", () => {
    const c = loadConfig({
      BUNTEN_GITHUB_REDIRECT_HOSTS: "assets.example.com:443,ASSETS.example.com,[0:0:0:0:0:0:0:1]:8443,[::1]:443,assets.example.com:8443",
    });
    expect(c.github.redirectHosts).toEqual(["assets.example.com", "[::1]:8443", "[::1]", "assets.example.com:8443"]);
    for (const h of c.github.redirectHosts) expect(new URL(`https://${h}/x`).host).toBe(h);
  });

  test.each(["https://assets.example.com", "assets.example.com/path", "user@assets.example.com", "*.example.com", "a b", "host:port", "host:99999", "[::1"])(
    "redirect host %p is rejected",
    (entry) => {
      expect(() => loadConfig({ BUNTEN_GITHUB_REDIRECT_HOSTS: entry })).toThrow(/BUNTEN_GITHUB_REDIRECT_HOSTS/);
    },
  );
});

describe("redirectAllowed", () => {
  const base = new URL("https://github.com");
  const hosts = ["release-assets.githubusercontent.com"];
  const allowed = (target: string, b = base) => redirectAllowed(new URL(target), b, hosts);

  test("an allowlisted host and the upstream's own host are allowed", () => {
    expect(allowed("https://release-assets.githubusercontent.com/x?sig=1")).toBe(true);
    expect(allowed("https://github.com/new-owner/bun/releases/download/v1/a.zip")).toBe(true);
  });

  test("any other host is refused", () => {
    expect(allowed("https://example.com/x")).toBe(false);
    expect(allowed("https://release-assets.githubusercontent.com.example.com/x")).toBe(false);
    expect(allowed("https://release-assets.githubusercontent.com:8443/x")).toBe(false);
    expect(allowed("https://169.254.169.254/latest/meta-data/")).toBe(false);
  });

  test("an https upstream is never redirected to another scheme", () => {
    expect(allowed("http://release-assets.githubusercontent.com/x")).toBe(false);
    expect(allowed("http://github.com/x")).toBe(false);
    expect(allowed("file:///etc/passwd")).toBe(false);
  });

  test("an http upstream may be redirected to http or https", () => {
    const local = new URL("http://127.0.0.1:9000");
    expect(redirectAllowed(new URL("http://127.0.0.1:9000/x"), local, [])).toBe(true);
    expect(redirectAllowed(new URL("https://release-assets.githubusercontent.com/x"), local, hosts)).toBe(true);
    expect(redirectAllowed(new URL("http://127.0.0.1:9001/x"), local, [])).toBe(false);
  });

  test("a target with credentials is refused", () => {
    expect(allowed("https://user:pw@release-assets.githubusercontent.com/x")).toBe(false);
    expect(allowed("https://user@github.com/x")).toBe(false);
  });
});

describe("github release assets", () => {
  test("the download follows the redirect to an allowed host, and a hit never goes upstream", async () => {
    let assetUrl = "";
    const assets = upstream((req) => {
      assetUrl = req.url;
      return new Response(bytes, { headers: { "content-type": "application/zip" } });
    });
    const github = upstream((_req, path) =>
      path === ASSET
        ? new Response(null, { status: 302, headers: { location: `${assets.url}/blob/123?sig=abc&sp=r` } })
        : new Response("Not Found", { status: 404 }),
    );
    const t = githubApp(github, [assets]);

    const r1 = await t.get(`/github${ASSET}`, { headers: { authorization: "Bearer secret", cookie: "a=b" } });
    expect(r1.status).toBe(200);
    expect(r1.headers.get("x-bunten-cache")).toBe("MISS");
    expect(r1.headers.get("content-type")).toBe("application/octet-stream");
    expect(new Uint8Array(await r1.arrayBuffer())).toEqual(bytes);
    // The signed query string of the redirect target is kept.
    expect(assetUrl).toBe(`${assets.url}/blob/123?sig=abc&sp=r`);
    for (const req of [...github.requests, ...assets.requests]) {
      expect(req.headers.get("authorization")).toBeNull();
      expect(req.headers.get("cookie")).toBeNull();
    }

    const r2 = await t.get(`/github${ASSET}`);
    expect(r2.headers.get("x-bunten-cache")).toBe("HIT");
    expect(new Uint8Array(await r2.arrayBuffer())).toEqual(bytes);
    // Another spelling of the same repository is the same object.
    const r3 = await t.get("/github/Oven-SH/BUN/releases/download/bun-v1.5.0/bun-linux-x64.zip");
    expect(r3.headers.get("x-bunten-cache")).toBe("HIT");

    expect(github.requests.length).toBe(1);
    expect(assets.requests.length).toBe(1);
    expect(t.spoolFiles()).toEqual([]);
  });

  test("an asset replaced upstream is still served from the first copy", async () => {
    let body = "first upload";
    const github = upstream(() => new Response(body));
    const t = githubApp(github, []);

    expect(await (await t.get(`/github${ASSET}`)).text()).toBe("first upload");
    body = "second upload";
    expect(await (await t.get(`/github${ASSET}`)).text()).toBe("first upload");
    expect(github.requests.length).toBe(1);
  });

  test("a redirect to a host that is not allowed is refused before that host is contacted", async () => {
    const elsewhere = upstream(() => new Response("attacker bytes"));
    const github = upstream(() => new Response(null, { status: 302, headers: { location: `${elsewhere.url}/x?sig=secret` } }));
    const t = githubApp(github, []);

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(502);
    const text = await r.text();
    expect(text).toContain("not allowed");
    expect(text).toContain(hostOf(elsewhere));
    // The rest of the target URL may be a signed link and is not echoed.
    expect(text).not.toContain("secret");
    expect(elsewhere.requests.length).toBe(0);
    expect(await t.storage.get(KEY)).toBeNull();
    expect(t.spoolFiles()).toEqual([]);
  });

  test("a second hop is checked as well", async () => {
    const elsewhere = upstream(() => new Response("attacker bytes"));
    const assets = upstream(() => new Response(null, { status: 307, headers: { location: `${elsewhere.url}/x` } }));
    const github = upstream(() => new Response(null, { status: 302, headers: { location: `${assets.url}/blob` } }));
    const t = githubApp(github, [assets]);

    expect((await t.get(`/github${ASSET}`)).status).toBe(502);
    expect(assets.requests.length).toBe(1);
    expect(elsewhere.requests.length).toBe(0);
    expect(await t.storage.get(KEY)).toBeNull();
  });

  test.each([301, 302, 303, 307, 308])("a %d redirect is followed", async (status) => {
    const assets = upstream(() => new Response(bytes));
    const github = upstream(() => new Response(null, { status, headers: { location: `${assets.url}/blob` } }));
    const t = githubApp(github, [assets]);

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(bytes);
    expect(assets.requests[0]!.method).toBe("GET");
  });

  test("a redirect to credentials on an allowed host is refused", async () => {
    const assets = upstream(() => new Response(bytes));
    const github = upstream(() => new Response(null, { status: 302, headers: { location: `http://user:pw@${hostOf(assets)}/blob` } }));
    const t = githubApp(github, [assets]);

    expect((await t.get(`/github${ASSET}`)).status).toBe(502);
    expect(assets.requests.length).toBe(0);
  });

  test("a redirect with an unparsable Location is a 502", async () => {
    const github = upstream(() => new Response(null, { status: 302, headers: { location: "http://[" } }));
    const t = githubApp(github, []);

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("invalid Location");
  });

  test("a 404 behind the redirect is 404 and is remembered", async () => {
    const assets = upstream(() => new Response("gone", { status: 404 }));
    const github = upstream(() => new Response(null, { status: 302, headers: { location: `${assets.url}/blob` } }));
    const t = githubApp(github, [assets]);

    expect((await t.get(`/github${ASSET}`)).status).toBe(404);
    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(404);
    expect(r.headers.get("x-bunten-cache")).toBe("NEGATIVE");
    expect(assets.requests.length).toBe(1);
    expect(await t.storage.get(KEY)).toBeNull();
  });

  test("a download that stalls past the upstream timeout is a 502 and stores nothing", async () => {
    // Headers and a first chunk arrive, then the body never ends.
    const github = upstream(
      () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(c) {
              c.enqueue(bytes);
            },
          }),
        ),
    );
    const t = githubApp(github, [], { BUNTEN_UPSTREAM_TIMEOUT: "300ms" });

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(502);
    expect(await t.storage.get(KEY)).toBeNull();
    expect(t.spoolFiles()).toEqual([]);
  });

  test("the longest uppercase tag and asset names fit in fs storage", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bunten-github-test-"));
    tempDirs.push(dir);
    const path = `/oven-sh/bun/releases/download/V${"A".repeat(99)}/${"B".repeat(100)}`;
    const github = upstream(() => new Response(bytes));
    const t = makeApp(github.url, {
      storage: new FsStorage(dir),
      env: { BUNTEN_ADAPTERS: "github", BUNTEN_GITHUB_REPOS: "oven-sh/bun" },
    });

    const r1 = await t.get(`/github${path}`);
    expect(r1.status).toBe(200);
    expect(r1.headers.get("x-bunten-cache")).toBe("MISS");
    const r2 = await t.get(`/github${path}`);
    expect(r2.headers.get("x-bunten-cache")).toBe("HIT");
    expect(new Uint8Array(await r2.arrayBuffer())).toEqual(bytes);
    expect(github.requests.length).toBe(1);
  });

  test("a relative redirect on the upstream host is followed", async () => {
    const MOVED = "/new-owner/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip";
    const github = upstream((_req, path) =>
      path === ASSET ? new Response(null, { status: 301, headers: { location: MOVED } }) : new Response(bytes),
    );
    const t = githubApp(github, []);

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(bytes);
    expect(github.requests.map((q) => q.path)).toEqual([ASSET, MOVED]);
  });

  test("a redirect loop ends in 502", async () => {
    const github = upstream((_req, path) => new Response(null, { status: 302, headers: { location: path } }));
    const t = githubApp(github, []);

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("too many upstream redirects");
    expect(github.requests.length).toBe(6);
  });

  test("a redirect without a Location is a 502", async () => {
    const github = upstream(() => new Response(null, { status: 302 }));
    const t = githubApp(github, []);

    const r = await t.get(`/github${ASSET}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("without a Location");
  });

  test("a repository outside the allowlist is denied without an upstream request", async () => {
    const github = upstream(() => new Response(bytes));
    const t = githubApp(github, []);

    const r = await t.get("/github/someone/else/releases/download/v1/a.zip");
    expect(r.status).toBe(404);
    expect(await r.text()).toContain("allowlist");
    expect(github.requests.length).toBe(0);
  });

  test("a missing asset is 404 and is remembered for the negative TTL", async () => {
    const github = upstream(() => new Response("Not Found", { status: 404 }));
    const t = githubApp(github, []);

    const r1 = await t.get(`/github${ASSET}`);
    expect(r1.status).toBe(404);
    expect(r1.headers.get("x-bunten-cache")).toBe("MISS");
    const r2 = await t.get(`/github${ASSET}`);
    expect(r2.status).toBe(404);
    expect(r2.headers.get("x-bunten-cache")).toBe("NEGATIVE");
    expect(github.requests.length).toBe(1);

    t.clock.now += 61_000;
    expect((await t.get(`/github${ASSET}`)).headers.get("x-bunten-cache")).toBe("MISS");
    expect(github.requests.length).toBe(2);
  });

  test("HEAD and other methods", async () => {
    const github = upstream(() => new Response(bytes));
    const t = githubApp(github, []);

    const head = await t.get(`/github${ASSET}`, { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(head.headers.get("content-length")).toBe(String(bytes.byteLength));
    expect((await head.arrayBuffer()).byteLength).toBe(0);
    expect((await t.get(`/github${ASSET}`, { method: "POST" })).status).toBe(405);
  });

  test("without the adapter enabled the prefix does not exist", async () => {
    const github = upstream(() => new Response(bytes));
    const t = makeApp(github.url, { env: { BUNTEN_GITHUB_REPOS: "oven-sh/bun" } });

    expect((await t.get(`/github${ASSET}`)).status).toBe(404);
    expect(github.requests.length).toBe(0);
  });
});

describe("adapters without a redirect allowlist", () => {
  test("npm still follows an upstream redirect to another host", async () => {
    const doc = JSON.stringify({ name: "is-odd", versions: {} });
    const mirror = upstream(() => new Response(doc, { headers: { "content-type": "application/json" } }));
    const registry = upstream(() => new Response(null, { status: 302, headers: { location: `${mirror.url}/is-odd` } }));
    const t = makeApp(registry.url);

    const r = await t.get("/npm/is-odd");
    expect(r.status).toBe(200);
    expect(await r.text()).toBe(doc);
    expect(mirror.requests.length).toBe(1);
  });

  test("go still follows an upstream redirect to another host", async () => {
    const ZIP = "/golang.org/x/text/@v/v0.14.0.zip";
    const mirror = upstream(() => new Response(bytes));
    const proxy = upstream(() => new Response(null, { status: 302, headers: { location: `${mirror.url}/zip` } }));
    const t = makeApp(proxy.url);

    const r = await t.get(`/go${ZIP}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(bytes);
    expect(mirror.requests.length).toBe(1);
  });
});
