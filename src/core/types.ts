/**
 * Core types shared by the cache engine and ecosystem adapters.
 *
 * An adapter is a small, declarative piece of code that turns a request path
 * (already stripped of the ecosystem prefix, e.g. "/npm") into a {@link Route}.
 * The engine owns everything else: storage, caching, singleflight, conditional
 * requests, metrics.
 */

/** The four request classes. Anything an adapter does not recognise is `deny`. */
export type CacheClass = "immutable" | "mutable" | "passthrough" | "deny";

/** What to ask the upstream for. The upstream *host* is never taken from the request. */
export interface UpstreamRequest {
  /** Path (starting with "/") appended to the adapter's fixed upstream base URL. */
  path: string;
  /** Extra request headers chosen by the adapter (e.g. a normalized `Accept`). */
  headers?: Record<string, string>;
}

/** A cached upstream response for a mutable resource (kept in memory). */
export interface CachedResponse {
  status: number;
  /** The body as upstream sent it: gzip-compressed when `encoding` says so. */
  body: Uint8Array;
  /** Content-Encoding of `body`. Absent for a body that is not encoded. */
  encoding?: "gzip";
  /** Size of the decoded body, measured when a gzip body was fetched. Absent for a body that is not encoded. */
  decodedSize?: number;
  /** Selected upstream headers forwarded to clients (content-type, last-modified, cache-control). */
  headers: Record<string, string>;
  /** ETag served to clients (upstream's, or a content hash if upstream sent none). */
  etag: string;
  /** Upstream's own ETag, sent back as If-None-Match to ask whether this copy is still current. */
  validator?: string;
  /** Epoch millis when this copy was fetched from upstream, or last confirmed by it. */
  fetchedAt: number;
}

/**
 * A mutable resource as a resolver reads it: the decoded body. The bytes may
 * be a copy made for this reader and counted against a budget, so the reader
 * calls `release()` when it has finished with them (parsed and looked up).
 */
export interface MutableDocument {
  body: Uint8Array;
  release(): void;
}

/** Hooks an ingest-digest resolver may use (e.g. to look up package metadata). */
export interface VerifyContext {
  /**
   * Fetch a mutable resource through the normal mutable cache.
   * `forceRefresh` skips a fresh in-memory copy and goes to upstream.
   * Returns null if the resource cannot be obtained. The caller releases
   * the document it gets.
   */
  fetchMutable(
    key: string,
    upstream: UpstreamRequest,
    opts?: { forceRefresh?: boolean },
  ): Promise<MutableDocument | null>;
}

export type DigestAlgorithm = "sha512" | "sha384" | "sha256" | "sha1";

/**
 * The digest an immutable object must have. `digests` are lowercase hex; the
 * object is accepted if its digest equals any of them (SRI may list several).
 */
export type ExpectedDigest =
  | { ok: true; algorithm: DigestAlgorithm; digests: string[] }
  | { ok: false; reason: string };

/**
 * Resolves the expected digest of an immutable object. Runs on a miss BEFORE
 * the download starts (so bad requests fail early); the engine then hashes the
 * body incrementally while spooling it and refuses to store it on mismatch.
 */
export type DigestResolver = (ctx: VerifyContext) => Promise<ExpectedDigest>;

export type Route =
  | {
      class: "immutable";
      /** Storage key. Must be built only from validated path segments. */
      key: string;
      upstream: UpstreamRequest;
      /** Content-Type served to clients (fixed per file kind; storage stays a dumb byte store). */
      contentType: string;
      /** Optional ingest verification; routes without it are stored unverified. */
      expectedDigest?: DigestResolver;
    }
  | {
      class: "mutable";
      /** In-memory cache key, including any normalized variant. */
      key: string;
      upstream: UpstreamRequest;
    }
  | { class: "passthrough"; upstream: UpstreamRequest }
  | { class: "deny"; status: 404 | 405; reason: string };

export interface Adapter {
  /** Ecosystem name; also the URL prefix ("/<name>/...") and metrics label. */
  readonly name: string;
  /** Fixed upstream base URL, without trailing slash. */
  readonly upstream: string;
  /** How long upstream 404/410 answers are remembered (0 disables negative caching). */
  readonly negativeTtlMs: number;
  /**
   * Hosts ("host" or "host:port") an upstream redirect may lead to, besides the
   * upstream's own. When set, the engine follows redirects itself and fails the
   * request on any other target. When unset, redirects are followed without a
   * host check.
   */
  readonly redirectHosts?: readonly string[];
  /**
   * Classify a request path. `path` is the raw (not percent-decoded) path after
   * the prefix, always starting with "/". Must return `deny` for anything unknown.
   */
  classify(path: string, headers: Headers): Route;
}
