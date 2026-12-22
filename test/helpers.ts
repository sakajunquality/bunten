import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig, type Config } from "../src/config.ts";
import { rawPathOf } from "../src/core/path.ts";
import { createApp, type App } from "../src/server.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { Storage } from "../src/storage/types.ts";

export interface RecordedRequest {
  method: string;
  path: string;
  headers: Headers;
}

export interface FakeUpstream {
  url: string;
  requests: RecordedRequest[];
  count(path: string): number;
  stop(): void;
}

/** A fake registry on an ephemeral port. No real network is used in tests. */
export function fakeUpstream(handler: (req: Request, path: string) => Response | Promise<Response>): FakeUpstream {
  const requests: RecordedRequest[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const path = rawPathOf(req.url);
      requests.push({ method: req.method, path, headers: new Headers(req.headers) });
      return handler(req, path);
    },
  });
  return {
    url: `http://127.0.0.1:${server.port}`,
    requests,
    count: (path) => requests.filter((r) => r.path === path).length,
    stop: () => server.stop(true),
  };
}

export function testConfig(upstream: string, env: Record<string, string> = {}): Config {
  return loadConfig({
    BUNTEN_STORAGE: "memory",
    BUNTEN_NPM_UPSTREAM: upstream,
    BUNTEN_GO_UPSTREAM: upstream,
    BUNTEN_GITHUB_UPSTREAM: upstream,
    BUNTEN_UPSTREAM_TIMEOUT: "5s",
    ...env,
  });
}

const spoolDirs: string[] = [];
/** Remove spool dirs created by makeApp (call from afterAll). */
export function cleanupSpoolDirs(): void {
  for (const d of spoolDirs.splice(0)) rmSync(d, { recursive: true, force: true });
}

export interface TestApp {
  app: App;
  storage: MemoryStorage;
  clock: { now: number };
  spoolDir: string;
  /** Files currently in the spool dir (should be empty between requests). */
  spoolFiles(): string[];
  get(path: string, init?: RequestInit): Promise<Response>;
}

export function makeApp(
  upstream: string,
  opts: { env?: Record<string, string>; storage?: Storage; clock?: { now: number } } = {},
): TestApp {
  const storage = (opts.storage as MemoryStorage | undefined) ?? new MemoryStorage();
  const clock = opts.clock ?? { now: 1_700_000_000_000 };
  // Each test app gets its own spool dir (under the OS temp dir; tiny files).
  const spoolDir = mkdtempSync(join(tmpdir(), "bunten-spool-test-"));
  spoolDirs.push(spoolDir);
  const app = createApp(testConfig(upstream, { BUNTEN_SPOOL_DIR: spoolDir, ...opts.env }), { storage, now: () => clock.now });
  return {
    app,
    storage,
    clock,
    spoolDir,
    spoolFiles: () => readdirSync(spoolDir),
    get: (path, init) => app.fetch(new Request(`http://bunten.test${path}`, init)),
  };
}

export function sri(algo: "sha512" | "sha256" | "sha1", data: Uint8Array): string {
  return `${algo}-${new Bun.CryptoHasher(algo).update(data).digest("base64")}`;
}

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
