/**
 * The cache engine: given an adapter and a classified route, produce a response.
 *
 * - immutable: write-once object storage; a stored object never goes upstream again.
 * - mutable:   per-process byte-bounded LRU with a short TTL, stale-if-error.
 * - passthrough: relayed, never cached.
 *
 * Upstream requests are built only from the adapter's fixed base URL plus the
 * adapter-chosen path and headers. No client header (Authorization, Cookie,
 * Accept-Encoding, ...) is ever forwarded.
 *
 * Redirects: an adapter that sets `redirectHosts` has its upstream redirects
 * followed here one hop at a time, and only to the upstream's own host or a
 * listed host. Other adapters follow whatever redirect their upstream sends.
 *
 * Before an immutable object is looked up, a deny rule for a version of its
 * package is checked on the version the upstream metadata gives the object
 * (the digest resolver names it), whatever the file name says. Only packages
 * that have such rules pay for the lookup.
 *
 * How an immutable miss works (memory per fill is O(chunk), not O(object)):
 *  1. singleflight per key (followers wait for the leader, using no slot);
 *  2. the leader takes a slot of the global fill semaphore (bounded queue,
 *     503 when full);
 *  3. the expected digest, if the route has one, is resolved BEFORE downloading
 *     (unless the deny check above has resolved it); the metadata that gives
 *     the digest also names the version. A minimum release age is checked
 *     when the upstream response arrives, on its Last-Modified header, before
 *     a byte of the body is kept;
 *  4. the upstream body is streamed to a spool file while being hashed, capped
 *     at maxObjectBytes, and all spool files together at spoolMaxBytes;
 *  5. on digest match the spool file is put-if-absent into storage, and the
 *     spool file is always deleted;
 *  6. every waiter is then looked at by the deny list once more (a rule may
 *     have arrived during the fill) and serves the object by reading it back
 *     from storage, so the loser of a cross-pod put race serves the winner's
 *     bytes.
 * The client waits for the full download + verification (no progressive serving).
 *
 * A client that disconnects while its request waits for a slot does not start
 * an upstream fetch, unless another client waits for the same key. A download
 * that has started is finished and stored: the next client benefits from it.
 *
 * Content-encoding: bunten always asks upstream for `Accept-Encoding: identity`
 * and Bun's fetch transparently decodes any encoding upstream applies anyway.
 * So cached bytes are always the identity-encoded upstream body, the cache key
 * is independent of the client's Accept-Encoding, and bunten never forwards
 * upstream's Content-Encoding / Content-Length headers (it sets its own length).
 * Responses to clients are currently uncompressed.
 */

import { randomUUID } from "node:crypto";
import { open, unlink } from "node:fs/promises";
import { join } from "node:path";
import type { Storage, StoredObject } from "../storage/types.ts";
import { BudgetExceededError, ByteBudget, type Reservation } from "./budget.ts";
import { ByteLRU } from "./lru.ts";
import type { CacheResult, Metrics } from "./metrics.ts";
import { type FillPolicy, parseHttpDate, parseReleaseTime } from "./policy.ts";
import { QueueFullError, Semaphore } from "./semaphore.ts";
import { SingleFlight } from "./singleflight.ts";
import { ensureSpoolDir } from "./spool.ts";
import type {
  Adapter,
  CachedResponse,
  DigestAlgorithm,
  DigestResolver,
  ExpectedDigest,
  Release,
  ReleaseTime,
  Route,
  UpstreamRequest,
  VerifyContext,
} from "./types.ts";
import pkg from "../../package.json" with { type: "json" };

export interface EngineOptions {
  storage: Storage;
  metrics: Metrics;
  /** Asked during a fill, once the metadata has named the version. The request-path checks are the server's. */
  policy: FillPolicy;
  mutableTtlMs: number;
  mutableCacheBytes: number;
  mutableMaxEntryBytes: number;
  /** Largest mutable upstream body fetched (mutable bodies are held in memory). */
  maxMutableFetchBytes: number;
  maxConcurrentMutableFetches: number;
  maxMutableFetchQueue: number;
  /** Byte budget for all mutable bodies being fetched at one time. */
  mutableFetchBudgetBytes: number;
  /** Largest immutable upstream body accepted (streamed to the spool dir, not memory). */
  maxObjectBytes: number;
  maxConcurrentFills: number;
  maxFillQueue: number;
  spoolDir: string;
  /** Byte budget for all spool files that exist at one time. */
  spoolMaxBytes: number;
  upstreamTimeoutMs: number;
  serveMode: "stream" | "redirect";
  presignTtlSec: number;
  /** Injected for tests. */
  fetch?: typeof fetch;
  now?: () => number;
}

type UpstreamOpen =
  | { kind: "ok"; res: Response }
  | { kind: "gone"; status: number }
  | { kind: "error"; reason: string };

type MutableResult =
  | { kind: "hit" | "miss"; entry: CachedResponse }
  /** The expired copy. `refused`: no fetch was made, for lack of capacity; otherwise the fetch failed. */
  | { kind: "stale"; entry: CachedResponse; refused: boolean }
  | { kind: "gone"; status: number; negative: boolean }
  | { kind: "error"; reason: string }
  | { kind: "busy" };

type Resolved = Extract<ExpectedDigest, { ok: true }>;

type FillResult =
  /** `release`: the version the fill's metadata gave the object, if it named one. */
  | { kind: "stored"; release?: Release }
  /** The policy refused the fill. Nothing was spooled or stored, and nothing is remembered. */
  | { kind: "refused"; reason: string }
  | { kind: "gone"; status: number }
  | { kind: "error"; reason: string }
  | { kind: "busy" };

type Labels = { ecosystem: string; class: string };
type ResponseBody = Blob | ReadableStream<Uint8Array> | Uint8Array;

/** Upstream response headers kept for mutable responses. */
const MUTABLE_HEADERS = ["content-type", "last-modified", "cache-control"];
const USER_AGENT = `bunten/${pkg.version} (+pull-through cache)`;
const NEGATIVE_CACHE_BYTES = 4 * 1024 * 1024;
const RETRY_AFTER_SEC = "1";
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 5;

export class Engine {
  private readonly lru: ByteLRU<CachedResponse>;
  private readonly negative = new ByteLRU<{ status: number; until: number }>(NEGATIVE_CACHE_BYTES);
  private readonly immutableFlights = new SingleFlight<FillResult>();
  private readonly mutableFlights = new SingleFlight<MutableResult>();
  private readonly fillSlots: Semaphore;
  private readonly mutableSlots: Semaphore;
  private readonly spoolBudget: ByteBudget;
  private readonly mutableBudget: ByteBudget;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;

  constructor(private readonly opts: EngineOptions) {
    this.lru = new ByteLRU(opts.mutableCacheBytes);
    this.fillSlots = new Semaphore(opts.maxConcurrentFills, opts.maxFillQueue);
    this.mutableSlots = new Semaphore(opts.maxConcurrentMutableFetches, opts.maxMutableFetchQueue);
    this.spoolBudget = new ByteBudget(opts.spoolMaxBytes);
    this.mutableBudget = new ByteBudget(opts.mutableFetchBudgetBytes);
    this.fetchImpl = opts.fetch ?? fetch;
    this.now = opts.now ?? Date.now;
    ensureSpoolDir(opts.spoolDir);
  }

  async handle(adapter: Adapter, route: Exclude<Route, { class: "deny" }>, req: Request): Promise<Response> {
    const labels = { ecosystem: adapter.name, class: route.class };
    switch (route.class) {
      case "immutable":
        return this.handleImmutable(adapter, route, req, labels);
      case "mutable":
        return this.handleMutable(adapter, route, req, labels);
      case "passthrough":
        return this.handlePassthrough(adapter, route.upstream, req, labels);
    }
  }

  // ---------------------------------------------------------------- immutable

  private async handleImmutable(
    adapter: Adapter,
    route: Extract<Route, { class: "immutable" }>,
    req: Request,
    labels: Labels,
  ): Promise<Response> {
    // The bytes under an immutable key never change, so the ETag can be derived
    // from the key alone: deterministic across pods, no metadata to store.
    const etag = immutableEtag(route.key);
    const headers = {
      "content-type": route.contentType,
      "cache-control": "public, max-age=31536000, immutable",
    };

    // A deny rule for a version is checked on the version the metadata gives
    // the object, whatever its file name says, and before the object is
    // looked up: a stored object is refused like any other. Only a package
    // that has version rules pays for this.
    const { policy } = this.opts;
    const subject = route.subject;
    let resolved: Resolved | undefined;
    if (subject && route.expectedDigest && policy.needsVersion(adapter.name, subject, req)) {
      const d = await this.resolveDigest(adapter, route.expectedDigest);
      if (d !== "busy" && d.ok && d.release) {
        const refusal = policy.checkVersion(adapter.name, subject, d.release, req);
        if (refusal !== null) return policyResponse(403, refusal);
        resolved = d;
      } else {
        const reason = d === "busy" ? "no capacity to fetch the metadata" : d.ok ? "the metadata names no version" : d.reason;
        const refusal = policy.versionUnknown(adapter.name, subject, reason, req);
        if (refusal !== null) {
          if (d !== "busy") return policyResponse(502, `bad gateway: ${refusal}`);
          if (!req.signal.aborted) this.opts.metrics.overloadRejections.inc(labels);
          return busyResponse();
        }
      }
    }

    const stored = await this.opts.storage.get(route.key);
    if (stored) {
      this.count(labels, "hit");
      return this.serveStored(req, route.key, stored, etag, headers, labels, "HIT");
    }

    const neg = this.negativeLookup(route.key);
    if (neg !== null) {
      this.count(labels, "negative");
      return textResponse(neg, "not found upstream (cached)", "NEGATIVE");
    }

    this.count(labels, "miss");
    // Singleflight sits outside the semaphore: followers of the same key wait
    // for the leader without consuming a fill slot.
    const r = await this.immutableFlights.do(route.key, (abandoned) => this.fillWithSlot(adapter, route, abandoned, resolved), req.signal);
    switch (r.kind) {
      case "stored": {
        // A rule may have arrived while the fill was queued or running. Each
        // request that waited is looked at again before it gets the object.
        // The object stays stored; it is refused at request time from now on.
        const refusal = subject ? policy.recheck(adapter.name, subject, r.release, req) : null;
        if (refusal !== null) return policyResponse(403, refusal);
        // Always serve what storage holds: if another pod won the put race,
        // that is the winner's object, not our download.
        const obj = await this.opts.storage.get(route.key);
        if (!obj) return textResponse(502, "bad gateway: object missing from storage after store", "MISS");
        return this.serveStored(req, route.key, obj, etag, headers, labels, "MISS");
      }
      case "refused":
        return textResponse(403, r.reason, "MISS");
      case "gone":
        return textResponse(r.status, "not found upstream", "MISS");
      case "error":
        return textResponse(502, `bad gateway: ${r.reason}`, "MISS");
      case "busy":
        // Counted per request: every client that shares the refused fill gets
        // the 503. A client that left while it waited was not turned away.
        if (!req.signal.aborted) this.opts.metrics.overloadRejections.inc(labels);
        return busyResponse();
    }
  }

  private async fillWithSlot(
    adapter: Adapter,
    route: Extract<Route, { class: "immutable" }>,
    abandoned: () => boolean,
    resolved: Resolved | undefined,
  ): Promise<FillResult> {
    let release: () => void;
    try {
      release = await this.fillSlots.acquire();
    } catch (e) {
      if (e instanceof QueueFullError) return { kind: "busy" };
      throw e;
    }
    try {
      // Every client that asked for this key went away while it waited for the
      // slot: do not download for nobody. (A client that joins in this instant
      // gets the 503 and retries.)
      if (abandoned()) return { kind: "busy" };
      return await this.fillImmutable(adapter, route, resolved);
    } finally {
      release();
    }
  }

  /**
   * The expected digest of a route, with the version the metadata gives the
   * object. "busy": the metadata could not be fetched for lack of capacity,
   * which is an overload (503, retry), not a failed verification.
   */
  private async resolveDigest(adapter: Adapter, resolver: DigestResolver): Promise<ExpectedDigest | "busy"> {
    try {
      return await resolver(this.verifyContext(adapter));
    } catch (e) {
      if (e instanceof OverloadedError) return "busy";
      throw e;
    }
  }

  /** `resolved`: the expected digest, if the caller has looked it up already for the deny list. */
  private async fillImmutable(
    adapter: Adapter,
    route: Extract<Route, { class: "immutable" }>,
    resolved: Resolved | undefined,
  ): Promise<FillResult> {
    // Resolve the expected digest before downloading anything (fail early).
    let expected: Resolved | null = null;
    if (route.expectedDigest) {
      const d = resolved ?? (await this.resolveDigest(adapter, route.expectedDigest));
      if (d === "busy") return { kind: "busy" };
      if (!d.ok) return this.verificationFailed(adapter, route.key, d.reason);
      expected = d;
    }
    // The version the metadata gives this object. The minimum release age and
    // the look at the deny list after the fill are about this version.
    const release = expected?.release;

    const up = await this.openForFill(adapter, route, release);
    if (up.kind !== "ok") return up;

    const spoolPath = join(this.opts.spoolDir, `${randomUUID()}.part`);
    // Held until the spool file is deleted.
    const hold = this.spoolBudget.open();
    const file = { created: false };
    try {
      let digest: string | null;
      try {
        digest = await this.spool(up.res, spoolPath, expected?.algorithm ?? null, hold, file);
      } catch (e) {
        if (e instanceof BudgetExceededError) return { kind: "busy" };
        this.opts.metrics.upstreamErrors.inc({ ecosystem: adapter.name });
        return { kind: "error", reason: errMsg(e) };
      }
      if (expected && (digest === null || !expected.digests.includes(digest))) {
        return this.verificationFailed(adapter, route.key, `${expected.algorithm} integrity mismatch`);
      }
      try {
        // The boolean is intentionally unused: either way the caller serves
        // whatever storage now holds under the key.
        await this.opts.storage.putIfAbsent(route.key, Bun.file(spoolPath), route.contentType);
      } catch (e) {
        this.opts.metrics.storageErrors.inc({ ecosystem: adapter.name });
        console.error(`[bunten] storage write failed for ${route.key}:`, e);
        return { kind: "error", reason: "storage write failed" };
      }
      return { kind: "stored", release };
    } finally {
      // The bytes stay reserved if a file that was created could not be
      // deleted: they are still on disk.
      const deleted =
        !file.created ||
        (await unlink(spoolPath).then(
          () => true,
          (e) => (e as NodeJS.ErrnoException).code === "ENOENT",
        ));
      if (deleted) hold.release();
      else console.error(`[bunten] could not delete spool file ${spoolPath}; its size stays counted in the spool budget`);
    }
  }

  /**
   * Open the upstream object for a fill, or say why the fill ends here. This
   * is where a minimum release age is checked: on the response's
   * Last-Modified header, before a byte of the body is kept. Where redirects
   * were followed, it is the header of the last response.
   */
  private async openForFill(
    adapter: Adapter,
    route: Extract<Route, { class: "immutable" }>,
    release: Release | undefined,
  ): Promise<Extract<UpstreamOpen, { kind: "ok" }> | FillResult> {
    const open = async () => {
      const up = await this.openUpstream(adapter, route.upstream);
      if (up.kind === "gone") this.negativeStore(adapter, route.key, up.status);
      return up;
    };
    const up = await open();
    const { policy } = this.opts;
    const subject = route.subject;
    if (up.kind !== "ok" || !release || !subject || !policy.needsReleaseTime(adapter.name, subject, release)) return up;

    const stored = parseHttpDate(up.res.headers.get("last-modified"));
    if (stored !== null) {
      const refusal = policy.checkAge(adapter.name, subject, release, stored);
      if (refusal === null) return up;
      await up.res.body?.cancel().catch(() => {});
      return { kind: "refused", reason: refusal };
    }

    // The response does not say when the object was stored: ask the metadata.
    // The response is given up first. Its body must not pile up in memory
    // while a large metadata document is fetched.
    await up.res.body?.cancel().catch(() => {});
    let published: number | null = null;
    if (route.releaseTime) {
      let t: ReleaseTime;
      try {
        t = await route.releaseTime(this.verifyContext(adapter), release.version);
      } catch (e) {
        if (!(e instanceof OverloadedError)) throw e;
        // As for the digest: no capacity to fetch the metadata is an overload.
        // Audit mode does not refuse for it: the fill goes on.
        return policy.ageUnavailable(adapter.name, subject, release, "no capacity to fetch the package metadata") ? { kind: "busy" } : open();
      }
      if (!t.ok) {
        return policy.ageUnavailable(adapter.name, subject, release, t.reason)
          ? { kind: "error", reason: `release time unavailable: ${t.reason}` }
          : open();
      }
      published = parseReleaseTime(t.publishedAt);
    }
    const refusal = policy.checkAge(adapter.name, subject, release, published);
    if (refusal !== null) return { kind: "refused", reason: refusal };
    return open();
  }

  /**
   * Stream a response body to `path`, hashing it incrementally and enforcing
   * maxObjectBytes. Returns the lowercase hex digest (or null if no algorithm).
   *
   * The bytes are reserved in the spool budget through `hold`: all at once when
   * upstream announces the length, otherwise chunk by chunk. A body that does
   * not fit throws BudgetExceededError. `file.created` is set once the file exists.
   */
  private async spool(
    res: Response,
    path: string,
    algorithm: DigestAlgorithm | null,
    hold: Reservation,
    file: { created: boolean },
  ): Promise<string | null> {
    const max = this.opts.maxObjectBytes;
    const declared = declaredLength(res);
    if (declared !== null && declared > max) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`upstream body too large (${declared} > ${max} bytes)`);
    }
    if (declared !== null && !hold.grow(declared)) {
      await res.body?.cancel().catch(() => {});
      throw new BudgetExceededError("the spool");
    }
    const hasher = algorithm ? new Bun.CryptoHasher(algorithm) : null;
    let fh;
    try {
      fh = await open(path, "wx");
    } catch (e) {
      await res.body?.cancel().catch(() => {});
      throw e;
    }
    file.created = true;
    try {
      if (res.body) {
        const reader = res.body.getReader();
        let total = 0;
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.byteLength;
            if (total > max) throw new Error(`upstream body too large (> ${max} bytes)`);
            if (declared !== null) {
              // Only the announced length is reserved.
              if (total > declared) throw new Error("upstream body longer than its Content-Length");
            } else if (!hold.grow(value.byteLength)) {
              throw new BudgetExceededError("the spool");
            }
            hasher?.update(value);
            let off = 0;
            while (off < value.byteLength) {
              const { bytesWritten } = await fh.write(value, off, value.byteLength - off);
              off += bytesWritten;
            }
          }
        } catch (e) {
          await reader.cancel().catch(() => {});
          throw e;
        }
        // A cleanly ended but short body must not be stored: for routes
        // without a digest (Go) nothing else would catch the truncation.
        if (declared !== null && total !== declared) {
          throw new Error(`upstream body truncated (${total} of ${declared} bytes)`);
        }
      }
    } finally {
      await fh.close();
    }
    return hasher ? hasher.digest("hex") : null;
  }

  private verificationFailed(adapter: Adapter, key: string, reason: string): FillResult {
    this.opts.metrics.integrityFailures.inc({ ecosystem: adapter.name });
    console.warn(`[bunten] verification failed for ${key}: ${reason}`);
    return { kind: "error", reason: `verification failed: ${reason}` };
  }

  private serveStored(
    req: Request,
    key: string,
    stored: StoredObject,
    etag: string,
    headers: Record<string, string>,
    labels: Labels,
    cache: "HIT" | "MISS",
  ): Response {
    const presign = this.opts.storage.presignGet?.bind(this.opts.storage);
    if (this.opts.serveMode === "redirect" && presign && !etagMatches(req.headers.get("if-none-match"), etag)) {
      cancelBody(stored.body);
      return new Response(null, {
        status: 302,
        headers: {
          location: presign(key, this.opts.presignTtlSec),
          "cache-control": "private, max-age=0",
          "x-bunten-cache": cache,
        },
      });
    }
    return this.respond(req, { status: 200, body: stored.body, size: stored.size, etag, headers, cache }, labels);
  }

  // ------------------------------------------------------------------ mutable

  private async handleMutable(
    adapter: Adapter,
    route: Extract<Route, { class: "mutable" }>,
    req: Request,
    labels: Labels,
  ): Promise<Response> {
    const r = await this.getMutable(adapter, route.key, route.upstream, false, req.signal);
    switch (r.kind) {
      case "hit":
      case "miss":
      case "stale": {
        this.count(labels, r.kind);
        const e = r.entry;
        return this.respond(
          req,
          { status: e.status, body: e.body, size: e.body.byteLength, etag: e.etag, headers: e.headers, cache: r.kind.toUpperCase() },
          labels,
        );
      }
      case "gone":
        this.count(labels, r.negative ? "negative" : "miss");
        return textResponse(r.status, "not found upstream", r.negative ? "NEGATIVE" : "MISS");
      case "error":
        this.count(labels, "miss");
        return textResponse(502, `bad gateway: ${r.reason}`, "MISS");
      case "busy":
        this.count(labels, "miss");
        // A client that left while it waited was not turned away for lack of capacity.
        if (!req.signal.aborted) this.opts.metrics.overloadRejections.inc(labels);
        return busyResponse();
    }
  }

  /** `signal` is the client's, or absent when the fetch is part of a fill. */
  private async getMutable(
    adapter: Adapter,
    key: string,
    upstream: UpstreamRequest,
    forceRefresh: boolean,
    signal?: AbortSignal,
  ): Promise<MutableResult> {
    const cached = this.lru.get(key);
    if (cached && !forceRefresh && this.now() - cached.fetchedAt < this.opts.mutableTtlMs) {
      return { kind: "hit", entry: cached };
    }
    if (!cached) {
      const neg = this.negativeLookup(key);
      if (neg !== null) return { kind: "gone", status: neg, negative: true };
    }

    return this.mutableFlights.do(
      key,
      async (abandoned) => {
        let release: () => void;
        try {
          release = await this.mutableSlots.acquire();
        } catch (e) {
          if (!(e instanceof QueueFullError)) throw e;
          return this.staleOrBusy(key);
        }
        try {
          // Every client went away while waiting for the slot: fetch nothing.
          if (abandoned()) return this.staleOrBusy(key);
          return await this.fetchMutable(adapter, key, upstream);
        } finally {
          release();
        }
      },
      signal,
    );
  }

  private staleOrBusy(key: string): MutableResult {
    const stale = this.lru.get(key);
    return stale ? { kind: "stale", entry: stale, refused: true } : { kind: "busy" };
  }

  private async fetchMutable(adapter: Adapter, key: string, upstream: UpstreamRequest): Promise<MutableResult> {
    const up = await this.openUpstream(adapter, upstream);
    if (up.kind === "gone") {
      // An authoritative "not found" replaces any stale copy.
      this.lru.delete(key);
      this.negativeStore(adapter, key, up.status);
      return { kind: "gone", status: up.status, negative: false };
    }
    let failure: string;
    if (up.kind === "ok") {
      // Covers the body while it is fetched. Afterwards it is either in the
      // LRU, which has its own budget, or lives only as long as its responses.
      const hold = this.mutableBudget.open();
      try {
        const body = await readCapped(up.res, this.opts.maxMutableFetchBytes, hold);
        const entry: CachedResponse = {
          status: 200,
          body,
          headers: pickHeaders(up.res.headers, MUTABLE_HEADERS),
          etag: up.res.headers.get("etag") ?? contentEtag(body),
          fetchedAt: this.now(),
        };
        if (body.byteLength <= this.opts.mutableMaxEntryBytes) {
          this.lru.set(key, entry, body.byteLength + key.length + 256);
        }
        return { kind: "miss", entry };
      } catch (e) {
        // Too much is being fetched at once: answer like a full queue.
        if (e instanceof BudgetExceededError) return this.staleOrBusy(key);
        this.opts.metrics.upstreamErrors.inc({ ecosystem: adapter.name });
        failure = errMsg(e);
      } finally {
        hold.release();
      }
    } else {
      failure = up.reason;
    }
    // stale-if-error: serve the expired in-memory copy if we still have one.
    // Seam: a persistent stale fallback (e.g. mutable responses also written
    // to object storage, overwritable) would be consulted here.
    const stale = this.lru.get(key);
    if (stale) return { kind: "stale", entry: stale, refused: false };
    return { kind: "error", reason: failure };
  }

  private verifyContext(adapter: Adapter): VerifyContext {
    return {
      fetchMutable: async (key, upstream, o) => {
        const forceRefresh = o?.forceRefresh ?? false;
        const r = await this.getMutable(adapter, key, upstream, forceRefresh);
        // No capacity to fetch is not "no metadata". Nor is a refresh that was
        // asked for and not made: the copy that comes back is the one the
        // caller already found wanting.
        if (r.kind === "busy" || (forceRefresh && r.kind === "stale" && r.refused)) throw new OverloadedError();
        return "entry" in r ? r.entry : null;
      },
    };
  }

  // -------------------------------------------------------------- passthrough

  private async handlePassthrough(adapter: Adapter, upstream: UpstreamRequest, req: Request, labels: Labels): Promise<Response> {
    try {
      const res = await this.fetchImpl(adapter.upstream + upstream.path, {
        method: req.method === "HEAD" ? "HEAD" : "GET",
        headers: this.upstreamHeaders(upstream),
        signal: AbortSignal.timeout(this.opts.upstreamTimeoutMs),
      });
      const headers = pickHeaders(res.headers, [...MUTABLE_HEADERS, "etag"]);
      headers["x-bunten-cache"] = "PASS";
      return new Response(req.method === "HEAD" ? null : res.body, { status: res.status, headers });
    } catch (e) {
      this.opts.metrics.upstreamErrors.inc({ ecosystem: labels.ecosystem });
      return textResponse(502, `bad gateway: ${errMsg(e)}`, "PASS");
    }
  }

  // ----------------------------------------------------------------- upstream

  private upstreamHeaders(up: UpstreamRequest): Record<string, string> {
    return { "user-agent": USER_AGENT, ...up.headers, "accept-encoding": "identity" };
  }

  /** GET from upstream; returns the unread 200 response, or gone/error. */
  private async openUpstream(adapter: Adapter, up: UpstreamRequest): Promise<UpstreamOpen> {
    const fail = (reason: string): UpstreamOpen => {
      this.opts.metrics.upstreamErrors.inc({ ecosystem: adapter.name });
      return { kind: "error", reason };
    };
    let res: Response;
    try {
      res = await this.fetchUpstream(adapter, up);
    } catch (e) {
      return fail(`upstream fetch failed: ${errMsg(e)}`);
    }
    if (res.status === 404 || res.status === 410) {
      await res.body?.cancel().catch(() => {});
      return { kind: "gone", status: res.status };
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return fail(`upstream status ${res.status}`);
    }
    return { kind: "ok", res };
  }

  /**
   * Send the GET. An adapter with `redirectHosts` gets its redirects followed
   * here, one hop at a time, so that each target can be checked before it is
   * contacted. The same headers go to every hop; they carry no credentials.
   */
  private async fetchUpstream(adapter: Adapter, up: UpstreamRequest): Promise<Response> {
    const init = {
      method: "GET",
      headers: this.upstreamHeaders(up),
      // One deadline for the whole chain.
      signal: AbortSignal.timeout(this.opts.upstreamTimeoutMs),
    };
    const start = adapter.upstream + up.path;
    if (!adapter.redirectHosts) return this.fetchImpl(start, { ...init, redirect: "follow" });

    const base = new URL(adapter.upstream);
    let url = start;
    for (let hop = 0; ; hop++) {
      const res = await this.fetchImpl(url, { ...init, redirect: "manual" });
      if (!REDIRECT_STATUSES.has(res.status)) return res;
      await res.body?.cancel().catch(() => {});
      if (hop === MAX_REDIRECTS) throw new Error("too many upstream redirects");
      const location = res.headers.get("location");
      if (!location) throw new Error("upstream redirect without a Location header");
      let next: URL;
      try {
        next = new URL(location, url);
      } catch {
        throw new Error("upstream redirect with an invalid Location header");
      }
      // The message names only the host: the rest of the URL may be a signed link.
      if (!redirectAllowed(next, base, adapter.redirectHosts)) {
        throw new Error(`upstream redirected to a target that is not allowed (${next.protocol}//${next.host})`);
      }
      url = next.href;
    }
  }

  // ------------------------------------------------------------------ helpers

  private negativeLookup(key: string): number | null {
    const n = this.negative.get(key);
    if (!n) return null;
    if (this.now() >= n.until) {
      this.negative.delete(key);
      return null;
    }
    return n.status;
  }

  private negativeStore(adapter: Adapter, key: string, status: number): void {
    if (adapter.negativeTtlMs > 0) {
      this.negative.set(key, { status, until: this.now() + adapter.negativeTtlMs }, key.length + 64);
    }
  }

  private count(labels: Labels, result: CacheResult): void {
    this.opts.metrics.cache.inc({ ...labels, result });
  }

  private respond(
    req: Request,
    o: {
      status: number;
      body: ResponseBody;
      size: number;
      etag: string;
      headers: Record<string, string>;
      cache: string;
    },
    labels: Labels,
  ): Response {
    const h = new Headers(o.headers);
    h.set("etag", o.etag);
    h.set("x-bunten-cache", o.cache);
    if (etagMatches(req.headers.get("if-none-match"), o.etag)) {
      cancelBody(o.body);
      h.delete("content-type");
      return new Response(null, { status: 304, headers: h });
    }
    h.set("content-length", String(o.size));
    if (req.method === "HEAD") {
      cancelBody(o.body);
      return new Response(null, { status: o.status, headers: h });
    }
    this.opts.metrics.bytesServed.inc(labels, o.size);
    return new Response(o.body, { status: o.status, headers: h });
  }
}

// -------------------------------------------------------------------- utilities

/** A fetch made for a fill was refused for lack of capacity (a queue or a budget). */
class OverloadedError extends Error {}

export function etagMatches(ifNoneMatch: string | null, etag: string): boolean {
  if (!ifNoneMatch) return false;
  const norm = (t: string) => t.trim().replace(/^W\//, "");
  const target = norm(etag);
  return ifNoneMatch.split(",").some((t) => {
    const s = t.trim();
    return s === "*" || norm(s) === target;
  });
}

/**
 * Whether an upstream redirect may be followed to `next`. The target must be
 * the upstream's own host or one of `hosts`, must carry no credentials, and
 * must use https unless the upstream itself is configured with another scheme.
 */
export function redirectAllowed(next: URL, base: URL, hosts: readonly string[]): boolean {
  if (next.username !== "" || next.password !== "") return false;
  if (next.protocol !== "https:" && next.protocol !== base.protocol) return false;
  return next.host === base.host || hosts.includes(next.host);
}

function immutableEtag(key: string): string {
  return `"bt-${new Bun.CryptoHasher("sha256").update(key).digest("hex").slice(0, 40)}"`;
}

function contentEtag(body: Uint8Array): string {
  return `"bc-${new Bun.CryptoHasher("sha256").update(body).digest("hex").slice(0, 40)}"`;
}

function pickHeaders(h: Headers, names: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const n of names) {
    const v = h.get(n);
    if (v !== null) out[n] = v;
  }
  return out;
}

function cancelBody(body: ResponseBody): void {
  if (body instanceof ReadableStream) body.cancel().catch(() => {});
}

function textResponse(status: number, msg: string, cache: string): Response {
  return new Response(`${msg}\n`, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", "x-bunten-cache": cache, "cache-control": "no-store" },
  });
}

/** An answer of the policy, given in place of an object. It says nothing about the cache. */
function policyResponse(status: number, msg: string): Response {
  return new Response(`${msg}\n`, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
}

function busyResponse(): Response {
  return new Response("service busy: upstream fetch capacity is in use, retry later\n", {
    status: 503,
    headers: { "content-type": "text/plain; charset=utf-8", "retry-after": RETRY_AFTER_SEC, "cache-control": "no-store" },
  });
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * The decoded body length announced by upstream, or null if unknown.
 * Bun's fetch decodes Content-Encoding transparently but keeps the original
 * (encoded) Content-Length header, so it is only trusted for identity bodies.
 */
function declaredLength(res: Response): number | null {
  const enc = res.headers.get("content-encoding");
  if (enc && enc.trim().toLowerCase() !== "identity") return null;
  const v = res.headers.get("content-length");
  return v !== null && /^\d+$/.test(v) ? Number(v) : null;
}

/**
 * Read a (mutable) response body fully into memory, failing above `max` bytes.
 * With a trustworthy Content-Length the body is read into one preallocated buffer.
 * The bytes are reserved through `hold` before they are allocated or kept; a
 * body that does not fit in the budget throws BudgetExceededError. A body
 * without a trustworthy length is reserved twice, because its chunks and the
 * joined copy exist together at the end.
 */
async function readCapped(res: Response, max: number, hold: Reservation): Promise<Uint8Array> {
  const declared = declaredLength(res);
  if (declared !== null && declared > max) {
    await res.body?.cancel().catch(() => {});
    throw new Error(`upstream body too large (${declared} > ${max} bytes)`);
  }
  if (declared !== null && !hold.grow(declared)) {
    await res.body?.cancel().catch(() => {});
    throw new BudgetExceededError("the mutable fetch budget");
  }
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  try {
    if (declared !== null) {
      const buf = new Uint8Array(declared);
      let off = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (off + value.byteLength > declared) throw new Error("upstream body longer than its Content-Length");
        buf.set(value, off);
        off += value.byteLength;
      }
      if (off !== declared) throw new Error("upstream body shorter than its Content-Length");
      return buf;
    }
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) throw new Error(`upstream body too large (> ${max} bytes)`);
      if (!hold.grow(2 * value.byteLength)) throw new BudgetExceededError("the mutable fetch budget");
      chunks.push(value);
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  }
}
