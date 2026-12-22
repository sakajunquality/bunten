import { S3Client } from "bun";
import { assertSafeKey, type Storage, type StoredObject } from "./types.ts";

/** Lifetime of the presigned PUT URL and upper bound on one upload. */
const PUT_TIMEOUT_SEC = 300;

export interface S3StorageOptions {
  bucket: string;
  /** Key prefix inside the bucket, e.g. "bunten/". */
  prefix?: string;
  endpoint?: string;
  region?: string;
  /** Credentials default to Bun's S3_* / AWS_* environment variables when omitted. */
  accessKeyId?: string;
  secretAccessKey?: string;
  sessionToken?: string;
  virtualHostedStyle?: boolean;
  /** Override fetch (tests). */
  fetch?: typeof fetch;
}

/**
 * S3 (and S3-compatible) storage using Bun's built-in S3 client.
 *
 * Conditional write: Bun's `S3Client.write()` does not let callers set request
 * headers, so it cannot send `If-None-Match: *`. Instead we let Bun's client
 * sign a short-lived presigned PUT URL and send the PUT ourselves with
 * `If-None-Match: *` (S3 conditional writes, GA since Aug 2024). S3 answers
 * 412 if the object exists (-> false) and 409 on a concurrent conditional
 * write race (-> also false; the other writer wins). Stores that ignore
 * `If-None-Match` on PUT would silently overwrite; see README.
 */
export class S3Storage implements Storage {
  readonly kind = "s3";
  private readonly client: S3Client;
  private readonly prefix: string;
  private readonly fetchImpl: typeof fetch;

  constructor(opts: S3StorageOptions) {
    this.client = new S3Client({
      bucket: opts.bucket,
      endpoint: opts.endpoint,
      region: opts.region,
      accessKeyId: opts.accessKeyId,
      secretAccessKey: opts.secretAccessKey,
      sessionToken: opts.sessionToken,
      virtualHostedStyle: opts.virtualHostedStyle,
    });
    this.prefix = opts.prefix ?? "";
    this.fetchImpl = opts.fetch ?? fetch;
  }

  private objectKey(key: string): string {
    assertSafeKey(key);
    return this.prefix + key;
  }

  async get(key: string): Promise<StoredObject | null> {
    const file = this.client.file(this.objectKey(key));
    let size: number;
    try {
      size = (await file.stat()).size;
    } catch (e) {
      // stat() throws S3Error on 404 as well as on real failures; disambiguate.
      if (!(await file.exists())) return null;
      throw e;
    }
    // Must return a stream: `new Response(S3File)` would become a 302 redirect.
    return { body: file.stream(), size };
  }

  async putIfAbsent(key: string, data: Blob, contentType: string): Promise<boolean> {
    // Only the host header is signed (X-Amz-SignedHeaders=host), so the
    // unsigned If-None-Match / Content-Type headers below are accepted by S3.
    // (`type` is deliberately not passed: Bun encodes it as response-content-type,
    // a GET-only parameter.)
    const url = this.client.presign(this.objectKey(key), { method: "PUT", expiresIn: PUT_TIMEOUT_SEC });
    const res = await this.fetchImpl(url, {
      method: "PUT",
      // A Blob body (e.g. Bun.file) has a known size, so Bun sends
      // Content-Length rather than chunked encoding (S3 rejects chunked PUTs
      // without aws-chunked signing). Content-Length is also set explicitly.
      body: data,
      headers: { "If-None-Match": "*", "Content-Type": contentType, "Content-Length": String(data.size) },
      // Bound the upload: a stalled PUT would otherwise hold its fill slot and
      // spool file forever. Matches the presigned URL's lifetime.
      signal: AbortSignal.timeout(PUT_TIMEOUT_SEC * 1000),
    });
    if (res.ok) return true;
    if (res.status === 412 || res.status === 409) return false;
    const text = await res.text().catch(() => "");
    throw new Error(`S3 conditional PUT failed: ${res.status} ${text.slice(0, 200)}`);
  }

  presignGet(key: string, expiresInSec: number): string {
    return this.client.presign(this.objectKey(key), { method: "GET", expiresIn: expiresInSec });
  }
}
