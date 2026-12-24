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
 *     the digest also names the version. Where the policy asks for it, the
 *     version's provenance attestation is fetched and verified next, before
 *     the object is asked for. A minimum release age is checked when the
 *     upstream response arrives, on its Last-Modified header, before a byte
 *     of the body is kept;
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
 * Content-encoding. Immutable objects are fetched with `Accept-Encoding:
 * identity` (Bun's fetch decodes whatever upstream applies anyway), stored and
 * served as they are. Mutable responses are fetched with `Accept-Encoding:
 * gzip` and kept exactly as they arrive, compressed: a package document is
 * several megabytes of JSON and a tenth of that as gzip, on the wire from
 * upstream and in the LRU. A gzip body is decoded once when it arrives, to see
 * that it is whole and how large it is decoded; the decoded size has the same
 * cap as a fetched body. A client that accepts gzip gets the stored bytes; for
 * any other client they are decoded as a stream, a bounded number of such
 * streams at a time. The cache key does not depend on the client's
 * Accept-Encoding.
 *
 * Revalidation. An expired mutable copy that came with an ETag is not fetched
 * again: upstream is asked with If-None-Match, and a 304 for that ETag keeps
 * the copy.
 *
 * Shared mutable copies (`mutableStore`). The LRU is per process, so a new
 * process would fetch every document again. With the store on, a mutable body
 * that came with an ETag is also written to object storage, under a key made
 * from the route key, the ETag and the encoding. Storage stays write-once:
 * another version of the document has another ETag and so another key. A
 * process that holds no copy asks upstream with HEAD which ETag is current,
 * and takes the body from storage if it is there. Upstream alone says what is
 * current; storage only saves the transfer of the body.
 */

import { randomUUID } from "node:crypto";
import { open, unlink } from "node:fs/promises";
import { join } from "node:path";
import { MUTABLE_STORE_PREFIX, type Storage, type StoredObject } from "../storage/types.ts";
import { BudgetExceededError, ByteBudget, type Reservation } from "./budget.ts";
import { ByteLRU } from "./lru.ts";
import type { CacheResult, Metrics } from "./metrics.ts";
import { type FillPolicy, parseHttpDate, parseReleaseTime } from "./policy.ts";
import { QueueFullError, Semaphore } from "./semaphore.ts";
import { SingleFlight } from "./singleflight.ts";
import { ensureSpoolDir } from "./spool.ts";
import type {
  Adapter,
  Attestations,
  CachedResponse,
  DigestAlgorithm,
  DigestResolver,
  ExpectedDigest,
  MutableDocument,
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
  /** Also keep mutable bodies in object storage, shared by every process that uses it. */
  mutableStore: boolean;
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
  /** 304 to a request that carried a validator. `headers` are those of the 304. */
  | { kind: "unchanged"; headers: Headers }
  | { kind: "gone"; status: number }
  | { kind: "error"; reason: string };

type MutableResult =
  /** `stored`: upstream named the current ETag and the body came from object storage. */
  | { kind: "hit" | "miss" | "revalidated" | "stored"; entry: CachedResponse }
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
/** Of those, the ones a 304 may bring up to date. */
const REVALIDATED_HEADERS = ["last-modified", "cache-control"];
/**
 * Sent with every mutable response: what is served depends on the client's
 * Accept-Encoding, and for npm documents on its Accept. A cache between a
 * client and bunten must not hand one form to a client that asked for another.
 */
const MUTABLE_VARY = "accept, accept-encoding";
/**
 * Bodies being decoded for clients that do not accept gzip, at one time. Each
 * costs CPU and a decoder for as long as its client reads. The clients bunten
 * is made for all accept gzip, so this path is for the odd manual request.
 */
const MAX_CLIENT_DECODES = 8;
/** A gzip body goes into the decoder in slices of this size, so that output is produced as it is taken. */
const GUNZIP_SLICE_BYTES = 16 * 1024;
const USER_AGENT = `bunten/${pkg.version} (+pull-through cache)`;
const NEGATIVE_CACHE_BYTES = 4 * 1024 * 1024;
const RETRY_AFTER_SEC = "1";
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 5;
/** Writes of mutable bodies to storage that may be under way at one time. More are skipped. */
const MAX_PENDING_STORES = 64;
/**
 * Lookups in storage that were given up for their time and have still not
 * ended (storage takes no signal to stop one). With this many, storage is not
 * asked for mutable bodies until some have ended. Lookups that are under way
 * at that moment can still be given up, so the number that have not ended is
 * at most this plus the mutable fetches that run at one time.
 */
const MAX_ABANDONED_LOOKUPS = 16;

export class Engine {
  private readonly lru: ByteLRU<CachedResponse>;
  private readonly negative = new ByteLRU<{ status: number; until: number }>(NEGATIVE_CACHE_BYTES);
  private readonly immutableFlights = new SingleFlight<FillResult>();
  private readonly mutableFlights = new SingleFlight<MutableResult>();
  private readonly fillSlots: Semaphore;
  private readonly mutableSlots: Semaphore;
  private readonly spoolBudget: ByteBudget;
  private readonly mutableBudget: ByteBudget;
  /** Streams that are decoding a gzip body for a client right now. */
  private clientDecodes = 0;
  private pendingStores = 0;
  private pendingStoreBytes = 0;
  private abandonedLookups = 0;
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
      // The lookup found the object, whatever the policy says next.
      this.count(labels, "hit");
      // A rule may have arrived while storage was read.
      const late = subject ? policy.recheck(adapter.name, subject, resolved?.release, req) : null;
      if (late !== null) {
        cancelBody(stored.body);
        return policyResponse(403, late);
      }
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
        // Always serve what storage holds: if another pod won the put race,
        // that is the winner's object, not our download.
        const obj = await this.opts.storage.get(route.key);
        // A rule may have arrived while the fill was queued or running, or
        // while the object was read back. Each request that waited is looked
        // at again, last thing before it gets the object. The object stays
        // stored; it is refused at request time from now on.
        const refusal = subject ? policy.recheck(adapter.name, subject, r.release, req) : null;
        if (refusal !== null) {
          if (obj) cancelBody(obj.body);
          return policyResponse(403, refusal);
        }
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

    // Provenance is verified before the object is asked for: no upstream
    // response is held open while the attestations are fetched.
    if (expected) {
      const stop = await this.checkProvenance(adapter, route, expected);
      if (stop !== null) return stop;
    }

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
   * Verify the provenance of the version a fill is for, where the policy asks
   * for it. Returns why the fill ends here, or null if it goes on. The
   * attestations are fetched only when the metadata names some: a version
   * that must have provenance and has none is refused without a request.
   */
  private async checkProvenance(
    adapter: Adapter,
    route: Extract<Route, { class: "immutable" }>,
    expected: Resolved,
  ): Promise<FillResult | null> {
    const { policy } = this.opts;
    const subject = route.subject;
    const release = expected.release;
    if (!release || !subject || !policy.needsProvenance(adapter.name, subject, release)) return null;

    let document: unknown;
    if (release.provenance && route.attestations) {
      let a: Attestations;
      try {
        a = await route.attestations(this.verifyContext(adapter), release.version);
      } catch (e) {
        if (!(e instanceof OverloadedError)) throw e;
        // As for the digest: no capacity to fetch is an overload. Audit mode does not refuse for it.
        return policy.provenanceUnavailable(adapter.name, subject, release, "no capacity to fetch the attestations") ? { kind: "busy" } : null;
      }
      if (!a.ok) {
        return policy.provenanceUnavailable(adapter.name, subject, release, a.reason)
          ? { kind: "error", reason: `provenance unavailable: ${a.reason}` }
          : null;
      }
      // A document that is no object at all is still a document: it fails the check, it is not "none".
      document = a.document ?? null;
    }
    const refusal = policy.checkProvenance(adapter.name, subject, release, expected, document);
    return refusal === null ? null : { kind: "refused", reason: refusal };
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
    const open = async (): Promise<Extract<UpstreamOpen, { kind: "ok" | "gone" | "error" }>> => {
      const up = await this.openUpstream(adapter, route.upstream);
      if (up.kind === "gone") this.negativeStore(adapter, route.key, up.status);
      // No validator is sent for an immutable object, so a 304 is not accepted.
      if (up.kind === "unchanged") return { kind: "error", reason: "upstream answered 304 to an unconditional request" };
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
    // Asked now, at the moment of the decision below: by the time the second
    // response is here, a time at the very limit may have crossed it.
    const passed = policy.oldEnough(published);
    const refusal = policy.checkAge(adapter.name, subject, release, published);
    if (refusal !== null) return { kind: "refused", reason: refusal };
    const again = await open();
    // The response that is kept may say when the object was stored after all
    // (another server answered, or the file was replaced in between). The
    // header is the first source, so it decides here too. It is asked only
    // when the metadata's time passed: otherwise that decision is made, and
    // in audit mode counted, already.
    if (again.kind !== "ok" || !passed) return again;
    const storedNow = parseHttpDate(again.res.headers.get("last-modified"));
    if (storedNow === null) return again;
    const late = policy.checkAge(adapter.name, subject, release, storedNow);
    if (late === null) return again;
    await again.res.body?.cancel().catch(() => {});
    return { kind: "refused", reason: late };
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
      case "revalidated":
      case "stored":
      case "stale": {
        this.count(labels, r.kind);
        const e = r.entry;
        const cache = r.kind.toUpperCase();
        const headers = { ...e.headers, vary: MUTABLE_VARY };
        if (e.encoding !== "gzip" || e.decodedSize === undefined) {
          return this.respond(req, { status: e.status, body: e.body, size: e.body.byteLength, etag: e.etag, headers, cache }, labels);
        }
        if (acceptsGzip(req.headers.get("accept-encoding"))) {
          return this.respond(
            req,
            { status: e.status, body: e.body, size: e.body.byteLength, etag: e.etag, headers: { ...headers, "content-encoding": "gzip" }, cache },
            labels,
          );
        }
        // The decoded form is another representation of the same document: it
        // gets the weak form of the ETag. It is decoded as it is sent, a slice
        // at a time, and only when a body is really sent (not for HEAD or 304).
        return this.respond(
          req,
          {
            status: e.status,
            body: () => this.decodeForClient(e.body, req.signal),
            size: e.decodedSize,
            etag: weakEtag(e.etag),
            headers,
            cache,
          },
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
    // A forced refresh asks upstream whatever is remembered, a "not found" included.
    if (!cached && !forceRefresh) {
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
          return this.staleOrBusy(key, cached);
        }
        try {
          // Every client went away while waiting for the slot: fetch nothing.
          if (abandoned()) return this.staleOrBusy(key, cached);
          // `cached` is the copy this request found. It may be evicted while
          // the request waits for the slot, and is still the one to fall back to.
          return await this.fetchMutable(adapter, key, upstream, cached);
        } finally {
          release();
        }
      },
      signal,
    );
  }

  /** `seen`: a copy the caller holds, served if the cache has none any more. */
  private staleOrBusy(key: string, seen?: CachedResponse): MutableResult {
    const stale = this.lru.get(key) ?? seen;
    return stale ? { kind: "stale", entry: stale, refused: true } : { kind: "busy" };
  }

  private async fetchMutable(adapter: Adapter, key: string, upstream: UpstreamRequest, seen?: CachedResponse): Promise<MutableResult> {
    // The copy we hold, fresh or expired: the one in the cache now, or else
    // the one the request found when it came in. With upstream's ETag it
    // turns the fetch into a question: a 304 carries no body.
    const prior = this.lru.get(key) ?? seen;
    // No copy here: another process may have stored the body upstream now has.
    if (!prior && this.opts.mutableStore) {
      const shared = await this.fromStore(adapter, key, upstream);
      if (shared) return shared;
    }
    let up = await this.openUpstream(adapter, upstream, { gzip: true, validator: prior?.validator });
    if (up.kind === "unchanged") {
      // A 304 confirms the copy only if it is for the ETag that was sent. One
      // that names no ETag is taken at its word.
      const confirmed = up.headers.get("etag");
      if (prior?.validator && (confirmed === null || etagMatches(confirmed, prior.validator))) {
        const entry: CachedResponse = {
          ...prior,
          headers: { ...prior.headers, ...pickHeaders(up.headers, REVALIDATED_HEADERS) },
          fetchedAt: this.now(),
        };
        this.lru.set(key, entry, lruCost(key, entry));
        this.negative.delete(key);
        return { kind: "revalidated", entry };
      }
      // A 304 about something else says nothing about our copy: fetch in full.
      up = await this.openUpstream(adapter, upstream, { gzip: true });
    }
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
        const encoding = bodyEncoding(up.res);
        const body = await readCapped(up.res, this.opts.maxMutableFetchBytes, hold);
        // A gzip body is decoded once here, and the output thrown away. That
        // shows it is one whole gzip stream, so that no client is handed a
        // damaged one, and it gives the decoded size, which has the same cap
        // as a fetched body: a small gzip body can decode to a very large one.
        const decodedSize = encoding === "gzip" ? await gunzipSize(body, this.opts.maxMutableFetchBytes) : undefined;
        const validator = up.res.headers.get("etag");
        const entry: CachedResponse = {
          status: 200,
          body,
          ...(decodedSize !== undefined ? { encoding: "gzip" as const, decodedSize } : {}),
          headers: pickHeaders(up.res.headers, MUTABLE_HEADERS),
          etag: validator ?? contentEtag(body),
          ...(validator !== null ? { validator } : {}),
          fetchedAt: this.now(),
        };
        if (body.byteLength <= this.opts.mutableMaxEntryBytes) {
          this.lru.set(key, entry, lruCost(key, entry));
        }
        // The resource exists: a "not found" remembered from before (a forced
        // refresh looks past it) must not come back when this copy is gone.
        this.negative.delete(key);
        // Without upstream's ETag no other process could ask for this body.
        if (this.opts.mutableStore && validator !== null && encoding !== null) {
          this.toStore(adapter, key, validator, encoding, body, entry.headers["content-type"]);
        }
        return { kind: "miss", entry };
      } catch (e) {
        // Too much is being fetched at once: answer like a full queue.
        if (e instanceof BudgetExceededError) return this.staleOrBusy(key, prior);
        this.opts.metrics.upstreamErrors.inc({ ecosystem: adapter.name });
        failure = errMsg(e);
      } finally {
        hold.release();
      }
    } else if (up.kind === "unchanged") {
      // Cannot happen: the second request carried no validator.
      failure = "upstream answered 304 to an unconditional request";
    } else {
      failure = up.reason;
    }
    // stale-if-error: serve the expired in-memory copy if we still have one.
    // The copy the request started from counts, even if it has been evicted
    // in the meantime.
    // Storage is not asked here: a stored body is read only for the ETag
    // upstream has just named, and upstream did not answer.
    const stale = this.lru.get(key) ?? prior;
    if (stale) return { kind: "stale", entry: stale, refused: false };
    return { kind: "error", reason: failure };
  }

  /**
   * Look for the current body in object storage. Upstream is asked with HEAD
   * for the ETag it has now; the body under that ETag's key, if any, is the
   * one a GET would bring. Returns null when the answer has to come from a
   * full fetch instead: upstream did not answer the HEAD with 200 and an ETag
   * (a registry need not support HEAD), nothing is stored for that ETag, or
   * what is stored cannot be used. A "not found" is left to the GET as well.
   */
  private async fromStore(adapter: Adapter, key: string, upstream: UpstreamRequest): Promise<MutableResult | null> {
    // Storage is not answering: do not add to the lookups it still holds.
    if (this.abandonedLookups >= MAX_ABANDONED_LOOKUPS) return null;
    let res: Response;
    try {
      res = await this.fetchUpstream(adapter, upstream, { gzip: true, head: true });
    } catch {
      // The GET that follows reports and counts a failing upstream.
      return null;
    }
    await res.body?.cancel().catch(() => {});
    if (res.status !== 200) return null;
    const validator = res.headers.get("etag");
    const encoding = bodyEncoding(res);
    if (validator === null || encoding === null) return null;

    const storeKey = mutableStoreKey(adapter.name, key, validator, encoding);
    const unusable = (e: unknown): null => {
      this.opts.metrics.storageErrors.inc({ ecosystem: adapter.name });
      console.error(`[bunten] stored copy of ${key} (${storeKey}) cannot be used: ${errMsg(e)}`);
      return null;
    };
    // One deadline for the lookup and the body: this runs in a mutable slot,
    // and storage that stops answering must not keep the slot.
    // Real time, like the timeout of an upstream fetch, not the engine's clock.
    const deadline = Date.now() + this.opts.upstreamTimeoutMs;
    let obj: StoredObject | null;
    let waiting = true;
    let abandoned = false;
    // Asked again: lookups may have been given up while the HEAD was under way.
    if (this.abandonedLookups >= MAX_ABANDONED_LOOKUPS) return null;
    const pending = this.opts.storage.get(storeKey);
    // If the deadline wins, the lookup goes on without us: it is counted
    // until it ends, and an object that still arrives is let go.
    pending.then(
      (late) => {
        if (abandoned) this.abandonedLookups--;
        if (late && !waiting) cancelBody(late.body);
      },
      () => {
        if (abandoned) this.abandonedLookups--;
      },
    );
    try {
      obj = await before(pending, deadline - Date.now(), "storage did not answer in time");
      waiting = false;
    } catch (e) {
      if (waiting && e instanceof DeadlineError) {
        abandoned = true;
        this.abandonedLookups++;
      }
      waiting = false;
      return unusable(e);
    }
    if (!obj) return null;

    const hold = this.mutableBudget.open();
    try {
      if (obj.size > this.opts.maxMutableFetchBytes) {
        cancelBody(obj.body);
        return unusable(new Error(`it has ${obj.size} bytes, more than a mutable body may have`));
      }
      if (!hold.grow(obj.size)) {
        cancelBody(obj.body);
        return this.staleOrBusy(key);
      }
      const body = await readExactly(obj, deadline - Date.now());
      // The same check as for a body from upstream: whole, and not larger decoded than allowed.
      const decodedSize = encoding === "gzip" ? await gunzipSize(body, this.opts.maxMutableFetchBytes) : undefined;
      const entry: CachedResponse = {
        status: 200,
        body,
        ...(decodedSize !== undefined ? { encoding: "gzip" as const, decodedSize } : {}),
        headers: pickHeaders(res.headers, MUTABLE_HEADERS),
        etag: validator,
        validator,
        fetchedAt: this.now(),
      };
      if (body.byteLength <= this.opts.mutableMaxEntryBytes) {
        this.lru.set(key, entry, lruCost(key, entry));
      }
      this.negative.delete(key);
      return { kind: "stored", entry };
    } catch (e) {
      // A copy that cannot be used stays where it is (storage is write-once),
      // and the document is fetched in full until upstream's ETag changes.
      return unusable(e);
    } finally {
      hold.release();
    }
  }

  /**
   * Write a mutable body to object storage for other processes, without
   * making the response wait: the write starts in a later turn of the event
   * loop, after the caller has gone on with the response. The copy that is
   * written is taken from the mutable fetch budget, from now until the write
   * has ended. All writes together may hold half of that budget, so writes
   * that storage does not finish leave the other half to fetches. Nothing
   * depends on the write: with no room, or too many writes under way, it is
   * skipped, and a failure is logged and counted.
   */
  private toStore(adapter: Adapter, key: string, validator: string, encoding: "gzip" | "identity", body: Uint8Array, contentType?: string): void {
    if (this.pendingStores >= MAX_PENDING_STORES) return;
    const size = body.byteLength;
    if (this.pendingStoreBytes + size > this.opts.mutableFetchBudgetBytes / 2) return;
    const hold = this.mutableBudget.open();
    if (!hold.grow(size)) return;
    this.pendingStores++;
    this.pendingStoreBytes += size;
    const storeKey = mutableStoreKey(adapter.name, key, validator, encoding);
    // Not a microtask: that would run, and copy the body into the Blob,
    // before the request that waits for this fetch goes on.
    setTimeout(() => {
      Promise.resolve()
        .then(() => this.opts.storage.putIfAbsent(storeKey, new Blob([body]), contentType ?? "application/octet-stream"))
        .catch((e) => {
          this.opts.metrics.storageErrors.inc({ ecosystem: adapter.name });
          console.error(`[bunten] could not store a copy of ${key} (${storeKey}): ${errMsg(e)}`);
        })
        .finally(() => {
          hold.release();
          this.pendingStores--;
          this.pendingStoreBytes -= size;
        });
    }, 0);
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
        return "entry" in r ? this.document(key, r.entry) : null;
      },
    };
  }

  /**
   * A mutable copy as a resolver reads it. Nothing is decoded until the
   * resolver asks for the body. A gzip copy is then decoded into a buffer of
   * its known decoded size, which is taken from the mutable fetch budget until
   * the resolver releases the document: no room for it is "no capacity". What
   * the resolver makes of the bytes (a string, parsed objects) is not counted.
   */
  private document(key: string, entry: CachedResponse): MutableDocument {
    const size = entry.decodedSize;
    let hold: Reservation | null = null;
    const release = () => {
      hold?.release();
      hold = null;
    };
    return {
      copy: entry,
      read: async () => {
        if (entry.encoding !== "gzip" || size === undefined) return entry.body;
        release();
        const mine = this.mutableBudget.open();
        if (!mine.grow(size)) throw new OverloadedError();
        hold = mine;
        try {
          return await gunzipInto(entry.body, size);
        } catch (e) {
          // The body decoded when it was fetched, so this is not expected.
          release();
          console.error(`[bunten] cannot decode ${key}: ${errMsg(e)}`);
          return null;
        }
      },
      release,
    };
  }

  /**
   * A stream that decodes a gzip body for one client. Throws QueueFullError
   * when MAX_CLIENT_DECODES are running. The slot is given back when the
   * stream ends, fails, is cancelled, or its client goes away.
   */
  private decodeForClient(gz: Uint8Array, client: AbortSignal): ReadableStream<Uint8Array> {
    if (this.clientDecodes >= MAX_CLIENT_DECODES) throw new QueueFullError();
    this.clientDecodes++;
    const reader = gunzipStream(gz).getReader();
    let ended = false;
    const end = () => {
      if (ended) return;
      ended = true;
      this.clientDecodes--;
      client.removeEventListener("abort", gone);
    };
    const gone = () => {
      end();
      reader.cancel().catch(() => {});
    };
    client.addEventListener("abort", gone, { once: true });
    if (client.aborted) gone();
    return new ReadableStream<Uint8Array>({
      async pull(controller) {
        try {
          const { done, value } = await reader.read();
          if (done) {
            end();
            controller.close();
          } else {
            controller.enqueue(value);
          }
        } catch (e) {
          end();
          controller.error(e);
        }
      },
      cancel(reason) {
        end();
        return reader.cancel(reason).catch(() => {});
      },
    });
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

  private upstreamHeaders(up: UpstreamRequest, how: UpstreamHow = {}): Record<string, string> {
    return {
      "user-agent": USER_AGENT,
      ...up.headers,
      "accept-encoding": how.gzip ? "gzip" : "identity",
      ...(how.validator ? { "if-none-match": how.validator } : {}),
    };
  }

  /** GET from upstream; returns the unread 200 response, or unchanged/gone/error. */
  private async openUpstream(adapter: Adapter, up: UpstreamRequest, how: UpstreamHow = {}): Promise<UpstreamOpen> {
    const fail = (reason: string): UpstreamOpen => {
      this.opts.metrics.upstreamErrors.inc({ ecosystem: adapter.name });
      return { kind: "error", reason };
    };
    let res: Response;
    try {
      res = await this.fetchUpstream(adapter, up, how);
    } catch (e) {
      return fail(`upstream fetch failed: ${errMsg(e)}`);
    }
    if (res.status === 304 && how.validator) {
      await res.body?.cancel().catch(() => {});
      return { kind: "unchanged", headers: res.headers };
    }
    if (res.status === 404 || res.status === 410) {
      await res.body?.cancel().catch(() => {});
      return { kind: "gone", status: res.status };
    }
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return fail(`upstream status ${res.status}`);
    }
    if (how.gzip && bodyEncoding(res) === null) {
      await res.body?.cancel().catch(() => {});
      return fail("upstream sent a content-encoding that was not asked for");
    }
    return { kind: "ok", res };
  }

  /**
   * Send the GET, or the HEAD. An adapter with `redirectHosts` gets its redirects followed
   * here, one hop at a time, so that each target can be checked before it is
   * contacted. The same headers go to every hop; they carry no credentials.
   */
  private async fetchUpstream(adapter: Adapter, up: UpstreamRequest, how: UpstreamHow = {}): Promise<Response> {
    const init = {
      method: how.head ? "HEAD" : "GET",
      headers: this.upstreamHeaders(up, how),
      // A gzip body is kept as it arrives, so Bun must not decode it.
      ...(how.gzip ? { decompress: false } : {}),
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
      /** A function makes the body only when one is sent. It may throw QueueFullError. */
      body: ResponseBody | (() => ReadableStream<Uint8Array>);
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
      if (typeof o.body !== "function") cancelBody(o.body);
      h.delete("content-type");
      return new Response(null, { status: 304, headers: h });
    }
    h.set("content-length", String(o.size));
    if (req.method === "HEAD") {
      if (typeof o.body !== "function") cancelBody(o.body);
      return new Response(null, { status: o.status, headers: h });
    }
    let body: ResponseBody;
    if (typeof o.body === "function") {
      try {
        body = o.body();
      } catch (e) {
        if (!(e instanceof QueueFullError)) throw e;
        this.opts.metrics.overloadRejections.inc(labels);
        return busyResponse();
      }
    } else {
      body = o.body;
    }
    this.opts.metrics.bytesServed.inc(labels, o.size);
    return new Response(body, { status: o.status, headers: h });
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

/** How a request to upstream is made. Without `gzip` the body is asked for as identity. */
interface UpstreamHow {
  /** Ask for gzip and take the body undecoded. */
  gzip?: boolean;
  /** An ETag to send as If-None-Match; upstream may then answer 304. */
  validator?: string;
  /** Send HEAD: the headers a GET would bring, and no body. */
  head?: boolean;
}

/**
 * The storage key of a mutable body. It names one version of one document in
 * one encoding, so the bytes under it never change: another version has
 * another ETag. The key is a hash because an ETag is not safe key text and a
 * route key can be long. What is hashed is the JSON text of the three parts,
 * so that no two different triples give the same input, whatever upstream
 * puts in its ETag.
 */
export function mutableStoreKey(ecosystem: string, key: string, etag: string, encoding: "gzip" | "identity"): string {
  const hash = new Bun.CryptoHasher("sha256").update(JSON.stringify([key, encoding, etag])).digest("hex");
  return `${MUTABLE_STORE_PREFIX}/${ecosystem}/${hash}`;
}

/**
 * The encoding of a body that was fetched undecoded: "gzip", "identity" when
 * there is none, or null for anything else (which was not asked for).
 */
function bodyEncoding(res: Response): "gzip" | "identity" | null {
  const enc = (res.headers.get("content-encoding") ?? "").trim().toLowerCase();
  if (enc === "" || enc === "identity") return "identity";
  return enc === "gzip" || enc === "x-gzip" ? "gzip" : null;
}

/** Whether a client's Accept-Encoding allows a gzip body. No header means identity only. */
export function acceptsGzip(acceptEncoding: string | null): boolean {
  if (!acceptEncoding) return false;
  let star: boolean | null = null;
  for (const part of acceptEncoding.split(",")) {
    const [name, ...params] = part.split(";").map((s) => s.trim().toLowerCase());
    const q = params.find((p) => p.startsWith("q="));
    const ok = q === undefined || Number(q.slice(2)) > 0;
    if (name === "gzip" || name === "x-gzip") return ok;
    if (name === "*") star = ok;
  }
  return star === true;
}

/** The weak form of an entity tag: `"x"` becomes `W/"x"`, a weak one stays. */
function weakEtag(etag: string): string {
  return etag.startsWith("W/") ? etag : `W/${etag}`;
}

/**
 * The bytes as a stream of slices, without copying them. A slice is handed
 * out when the consumer asks for one, so a decoder behind it produces output
 * only as fast as that output is taken.
 */
function slicesOf(bytes: Uint8Array, size: number): ReadableStream<Uint8Array> {
  let off = 0;
  return new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        if (off >= bytes.byteLength) {
          controller.close();
          return;
        }
        controller.enqueue(bytes.subarray(off, off + size));
        off += size;
      },
    },
    { highWaterMark: 0 },
  );
}

/** Decode a gzip body as a stream. A body that is not one whole gzip stream makes the stream fail. */
function gunzipStream(gz: Uint8Array): ReadableStream<Uint8Array> {
  // The cast: DecompressionStream is typed to take any BufferSource and to give
  // back a stream of unspecified chunks; it takes and gives Uint8Array here.
  const gunzip = new DecompressionStream("gzip") as unknown as ReadableWritablePair<Uint8Array, Uint8Array>;
  return slicesOf(gz, GUNZIP_SLICE_BYTES).pipeThrough(gunzip);
}

/**
 * The decoded size of a gzip body, found by decoding it and keeping nothing.
 * Throws if the body is not one whole gzip stream (damaged, cut off, or
 * followed by more data) or decodes to more than `max` bytes.
 */
async function gunzipSize(gz: Uint8Array, max: number): Promise<number> {
  const reader = gunzipStream(gz).getReader();
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return total;
      total += value.byteLength;
      if (total > max) throw new Error(`upstream body decodes to more than ${max} bytes`);
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    if (e instanceof Error && e.message.startsWith("upstream body decodes")) throw e;
    throw new Error(`upstream gzip body cannot be decoded: ${errMsg(e)}`);
  }
}

/** Decode a gzip body whose decoded size is known into one buffer of that size. */
async function gunzipInto(gz: Uint8Array, size: number): Promise<Uint8Array> {
  const out = new Uint8Array(size);
  const reader = gunzipStream(gz).getReader();
  let off = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (off + value.byteLength > size) throw new Error("the body decodes to more than its measured size");
      out.set(value, off);
      off += value.byteLength;
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  }
  if (off !== size) throw new Error("the body decodes to less than its measured size");
  return out;
}

class DeadlineError extends Error {}

/** `p`, or a rejection with a DeadlineError saying `what` if it has not settled after `ms`. */
function before<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new DeadlineError(what)), Math.max(0, ms));
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

/**
 * Read a stored body into one buffer of the size storage announced, which the
 * caller has reserved. A body that is longer or shorter is an error, found as
 * soon as it shows, and so is one that has not ended after `ms`: nothing more
 * than the announced size is ever held.
 */
async function readExactly(obj: StoredObject, ms: number): Promise<Uint8Array> {
  const stream = obj.body instanceof Blob ? obj.body.stream() : obj.body;
  const reader = (stream as ReadableStream<Uint8Array>).getReader();
  const buf = new Uint8Array(obj.size);
  const deadline = Date.now() + Math.max(0, ms);
  let off = 0;
  try {
    for (;;) {
      // Looked at here too: a read that is ready settles before a timer of 0 ms fires.
      if (Date.now() >= deadline) throw new DeadlineError("storage did not send the body in time");
      const { done, value } = await before(reader.read(), deadline - Date.now(), "storage did not send the body in time");
      if (done) break;
      if (off + value.byteLength > obj.size) throw new Error(`it has more bytes than the ${obj.size} storage said`);
      buf.set(value, off);
      off += value.byteLength;
    }
  } catch (e) {
    // Not awaited: a stream that never finishes its cancel must not hold the caller.
    void reader.cancel().catch(() => {});
    throw e;
  }
  if (off !== obj.size) throw new Error(`it has ${off} bytes, storage said ${obj.size}`);
  return buf;
}

/** What a mutable copy costs in the LRU: its body as stored, plus a little for the rest. */
function lruCost(key: string, entry: CachedResponse): number {
  return entry.body.byteLength + key.length + 256;
}

/**
 * The body length announced by upstream, or null if unknown. For a body that
 * Bun decodes, Content-Length is the encoded length and says nothing about
 * what arrives, so it is trusted only for an identity body. A body fetched
 * undecoded (`raw`) arrives with exactly that many bytes.
 */
function declaredLength(res: Response, raw = false): number | null {
  const enc = res.headers.get("content-encoding");
  if (!raw && enc && enc.trim().toLowerCase() !== "identity") return null;
  const v = res.headers.get("content-length");
  return v !== null && /^\d+$/.test(v) ? Number(v) : null;
}

/**
 * Read a (mutable) response body fully into memory, failing above `max` bytes.
 * With a trustworthy Content-Length the body is read into one preallocated buffer.
 * The bytes are reserved through `hold` before they are allocated or kept; a
 * body that does not fit in the budget throws BudgetExceededError. A body
 * without a trustworthy length is reserved twice, because its chunks and the
 * joined copy exist together at the end. The response was fetched undecoded.
 */
async function readCapped(res: Response, max: number, hold: Reservation): Promise<Uint8Array> {
  const declared = declaredLength(res, true);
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
