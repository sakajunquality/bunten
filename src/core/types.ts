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
 * Who a route is about: a package and, when the request names one, a version.
 * The policy layer (deny list, private names, minimum release age) decides on
 * this, so it is built from the same validated components as the key and never
 * from raw client input.
 */
export interface Subject {
  /** npm package name, unescaped Go module path, or GitHub "owner/repo" in lowercase. */
  name: string;
  /** npm version or dist-tag, unescaped Go version, or GitHub release tag. */
  version?: string;
}

/** What the upstream metadata says about the version an object belongs to. */
export interface Release {
  /** The version whose metadata entry matched the request. It comes from upstream, not from the request. */
  version: string;
  /** The metadata says that the registry holds a provenance attestation for the version. */
  provenance?: boolean;
}

/** The publish time of a version as the upstream metadata gives it, unchecked; undefined if it gives none. */
export type ReleaseTime = { ok: true; publishedAt: unknown } | { ok: false; reason: string };

/**
 * Looks up the publish time of a version in the upstream metadata. The engine
 * asks only when it needs the time and the object's own response did not give
 * one (no usable Last-Modified).
 */
export type ReleaseTimeResolver = (ctx: VerifyContext, version: string) => Promise<ReleaseTime>;

/**
 * The attestations upstream holds for a version: the parsed document, not
 * verified and not trusted. The policy verifies it.
 */
export type Attestations = { ok: true; document: unknown } | { ok: false; reason: string };

/**
 * Fetches the attestations of a version. The engine asks only when the policy
 * needs them, before the object itself is asked for.
 */
export type AttestationResolver = (ctx: VerifyContext, version: string) => Promise<Attestations>;

/** A mutable resource as a resolver reads it. */
export interface MutableDocument {
  /**
   * The cached copy the document is read from: the same object for as long as
   * that copy is unchanged. A resolver may remember by it what it found in the
   * document, and then need not read it again.
   */
  copy: object;
  /**
   * The decoded body, or null if it cannot be decoded. The bytes may be a copy
   * made for this reader and counted against a budget until `release()`. If
   * there is no room for them, this rejects, and the request is answered as
   * an overload.
   */
  read(): Promise<Uint8Array | null>;
  /** Give the bytes back. Call it once they have been read (parsed), whatever came of it. */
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
  | {
      ok: true;
      algorithm: DigestAlgorithm;
      digests: string[];
      /** The version the digest belongs to, for the fill-time policy checks. */
      release?: Release;
    }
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
      /** Who the route is about. A route without a subject is outside every policy. */
      subject?: Subject;
      /** Where the publish time of the object's version can be looked up, if anywhere. */
      releaseTime?: ReleaseTimeResolver;
      /** Where the attestations of the object's version can be fetched, if anywhere. */
      attestations?: AttestationResolver;
    }
  | {
      class: "mutable";
      /** In-memory cache key, including any normalized variant. */
      key: string;
      upstream: UpstreamRequest;
      subject?: Subject;
    }
  | { class: "passthrough"; upstream: UpstreamRequest; subject?: Subject }
  | { class: "deny"; status: 404 | 405; reason: string };

/**
 * How policy rules spell the names and versions of one ecosystem. Each adapter
 * exports one, built from the patterns its route table uses, so that a rule is
 * accepted exactly when a request could carry that name or version.
 */
export interface RuleGrammar {
  /** An exact name: npm package, Go module path (unescaped), GitHub "owner/repo". */
  name(s: string): boolean;
  /** The `<prefix>` of a `<prefix>/*` rule. */
  prefix(s: string): boolean;
  version(s: string): boolean;
}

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
