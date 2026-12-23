/**
 * HTTP front: method filtering, health/metrics endpoints, prefix routing to
 * adapters, the request-path policy check, and request accounting. All caching
 * logic lives in the engine.
 */

import { createGithubAdapter } from "./adapters/github.ts";
import { createGoAdapter } from "./adapters/go.ts";
import { createNpmAdapter } from "./adapters/npm.ts";
import type { Config } from "./config.ts";
import { Engine } from "./core/engine.ts";
import { Metrics } from "./core/metrics.ts";
import { rawPathOf } from "./core/path.ts";
import { Policy } from "./core/policy.ts";
import type { Adapter } from "./core/types.ts";
import type { Storage } from "./storage/types.ts";

export interface App {
  fetch(req: Request): Promise<Response>;
  metrics: Metrics;
  adapters: Adapter[];
  /**
   * Call `policy.start()` before serving: it reads the deny object. Until
   * then, with a deny object configured, policy-covered requests get 503.
   */
  policy: Policy;
}

export interface AppDeps {
  storage: Storage;
  /** Injected for tests. */
  fetch?: typeof fetch;
  now?: () => number;
}

export function createAdapters(config: Config): Adapter[] {
  const adapters: Adapter[] = [];
  if (config.npm.enabled) adapters.push(createNpmAdapter(config.npm));
  if (config.go.enabled) adapters.push(createGoAdapter(config.go));
  if (config.github.enabled) adapters.push(createGithubAdapter(config.github));
  return adapters;
}

export function createApp(config: Config, deps: AppDeps): App {
  const metrics = new Metrics();
  const adapters = createAdapters(config);
  const policy = new Policy(config.policy, { storage: deps.storage, metrics, now: deps.now });
  const engine = new Engine({
    storage: deps.storage,
    metrics,
    policy,
    mutableTtlMs: config.mutableTtlMs,
    mutableCacheBytes: config.mutableCacheBytes,
    mutableMaxEntryBytes: config.mutableMaxEntryBytes,
    maxMutableFetchBytes: config.mutableMaxFetchBytes,
    maxConcurrentMutableFetches: config.maxConcurrentMutableFetches,
    maxMutableFetchQueue: config.mutableFetchQueue,
    mutableFetchBudgetBytes: config.mutableFetchBudgetBytes,
    mutableStore: config.mutableStore,
    maxObjectBytes: config.maxObjectBytes,
    maxConcurrentFills: config.maxConcurrentFills,
    maxFillQueue: config.fillQueue,
    spoolDir: config.spoolDir,
    spoolMaxBytes: config.spoolMaxBytes,
    upstreamTimeoutMs: config.upstreamTimeoutMs,
    serveMode: config.serveMode,
    presignTtlSec: config.presignTtlSec,
    fetch: deps.fetch,
    now: deps.now,
  });

  const plain = (status: number, body: string, extra: Record<string, string> = {}) =>
    new Response(body + "\n", { status, headers: { "content-type": "text/plain; charset=utf-8", ...extra } });

  async function handle(req: Request): Promise<{ res: Response; ecosystem: string; cls: string }> {
    // Read-only: GET and HEAD only, everywhere.
    if (req.method !== "GET" && req.method !== "HEAD") {
      return { res: plain(405, "method not allowed", { allow: "GET, HEAD" }), ecosystem: "none", cls: "deny" };
    }
    const path = rawPathOf(req.url);
    if (path === "/healthz") return { res: plain(200, "ok"), ecosystem: "none", cls: "internal" };
    if (path === "/metrics") {
      return {
        res: new Response(metrics.render(), { headers: { "content-type": "text/plain; version=0.0.4; charset=utf-8" } }),
        ecosystem: "none",
        cls: "internal",
      };
    }

    for (const adapter of adapters) {
      const prefix = `/${adapter.name}`;
      if (path !== prefix && !path.startsWith(prefix + "/")) continue;
      const rest = path.slice(prefix.length) || "/";
      // Authorization / Cookie are never forwarded upstream (the engine builds
      // upstream requests from scratch); such requests are served as anonymous.
      const route = adapter.classify(rest, req.headers);
      if (route.class === "deny") {
        return { res: plain(route.status, `not found: ${route.reason}`), ecosystem: adapter.name, cls: "deny" };
      }
      // The policy is asked before anything is done for the route, so a
      // refusal covers stored objects and conditional requests as well, and
      // nothing is read from storage or sent upstream for a refused name.
      const verdict = policy.check(adapter.name, route.subject, req);
      if (verdict) {
        const extra: Record<string, string> = { "cache-control": "no-store" };
        if (verdict.status === 503) extra["retry-after"] = "1";
        return { res: plain(verdict.status, verdict.message, extra), ecosystem: adapter.name, cls: route.class };
      }
      return { res: await engine.handle(adapter, route, req), ecosystem: adapter.name, cls: route.class };
    }
    return { res: plain(404, "not found"), ecosystem: "none", cls: "deny" };
  }

  return {
    metrics,
    adapters,
    policy,
    async fetch(req) {
      let out: { res: Response; ecosystem: string; cls: string };
      try {
        out = await handle(req);
      } catch (e) {
        console.error("[bunten] unhandled error:", e);
        out = { res: plain(500, "internal error"), ecosystem: "none", cls: "error" };
      }
      metrics.requests.inc({ ecosystem: out.ecosystem, class: out.cls, status: String(out.res.status) });
      return out.res;
    },
  };
}
