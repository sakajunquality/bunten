/**
 * Object storage for immutable artifacts, and for shared copies of mutable
 * bodies.
 *
 * Storage is a dumb, write-once byte store keyed by validated strings such as
 * "npm/tarballs/@scope/name/name-1.0.0.tgz". It stores no per-object metadata:
 * content types are derived from the route, and ETags from the key (the bytes
 * under a key never change). A mutable body fits in because its key names one
 * version of the document (see `mutableStoreKey` in the engine).
 */

/** The first segment of every storage key of a shared mutable body. */
export const MUTABLE_STORE_PREFIX = "mutable";

export interface StoredObject {
  /** Streamable body. Never an S3File (Bun turns `new Response(S3File)` into a redirect). */
  body: Blob | ReadableStream<Uint8Array>;
  size: number;
}

export interface Storage {
  readonly kind: string;

  /** Returns null if the object does not exist. */
  get(key: string): Promise<StoredObject | null>;

  /**
   * Store `data` under `key` only if nothing is stored there yet.
   * Returns true if this call wrote the object, false if it already existed.
   * An existing object must never be overwritten. `data` is typically a
   * `Bun.file()` of a spool file; backends should stream it, not buffer it.
   */
  putIfAbsent(key: string, data: Blob, contentType: string): Promise<boolean>;

  /**
   * Optional: a time-limited URL clients can GET the object from directly.
   * Used by the "redirect" serve mode.
   */
  presignGet?(key: string, expiresInSec: number): string;

  /**
   * Optional: load the backend's credentials once and say where they come
   * from. Called at startup so that a broken identity setup shows in the log
   * before the first request. Rejects if no credentials can be obtained.
   */
  checkCredentials?(): Promise<string>;
}

/** Defensive key validation shared by backends (adapters should already guarantee this). */
export function assertSafeKey(key: string): void {
  if (
    key.length === 0 ||
    key.length > 1024 ||
    !/^[A-Za-z0-9._~!@+\/-]+$/.test(key) ||
    key.startsWith("/") ||
    key.split("/").some((s) => s === "" || s === "." || s === "..")
  ) {
    throw new Error(`unsafe storage key: ${JSON.stringify(key)}`);
  }
}
