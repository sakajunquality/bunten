import { S3Client } from "bun";
import type { AwsCredentials } from "../credentials/aws.ts";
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
  /**
   * Temporary credentials from a provider (web identity, EKS Pod Identity, the
   * instance metadata service). Takes the place of the static keys above.
   */
  credentials?: { name: string; get(): Promise<AwsCredentials> };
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
 *
 * Temporary credentials: with a provider, the client is rebuilt whenever the
 * provider hands out new credentials. A presigned URL stops working when the
 * credentials that signed it expire, even if its own lifetime is longer.
 */
export class S3Storage implements Storage {
  readonly kind = "s3";
  /** The client for static keys or Bun's environment variables; null with a provider. */
  private readonly staticClient: S3Client | null;
  /** The client built from the provider's current credentials. */
  private current: { credentials: AwsCredentials; client: S3Client } | null = null;
  private readonly prefix: string;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly opts: S3StorageOptions) {
    this.staticClient = opts.credentials
      ? null
      : this.newClient({ accessKeyId: opts.accessKeyId, secretAccessKey: opts.secretAccessKey, sessionToken: opts.sessionToken });
    this.prefix = opts.prefix ?? "";
    this.fetchImpl = opts.fetch ?? fetch;
  }

  private newClient(keys: { accessKeyId?: string; secretAccessKey?: string; sessionToken?: string }): S3Client {
    return new S3Client({
      bucket: this.opts.bucket,
      endpoint: this.opts.endpoint,
      region: this.opts.region,
      virtualHostedStyle: this.opts.virtualHostedStyle,
      ...keys,
    });
  }

  private async client(): Promise<S3Client> {
    if (this.staticClient) return this.staticClient;
    // The provider returns the same object until it reloads.
    const credentials = await this.opts.credentials!.get();
    if (this.current?.credentials !== credentials) {
      this.current = { credentials, client: this.newClient(credentials) };
    }
    return this.current.client;
  }

  async checkCredentials(): Promise<string> {
    if (!this.opts.credentials) return this.opts.accessKeyId ? "static keys" : "environment";
    await this.client();
    return this.opts.credentials.name;
  }

  private objectKey(key: string): string {
    assertSafeKey(key);
    return this.prefix + key;
  }

  async get(key: string): Promise<StoredObject | null> {
    const file = (await this.client()).file(this.objectKey(key));
    let size: number;
    try {
      size = (await file.stat()).size;
    } catch (e) {
      // stat() throws on a 404 as on a real failure; Bun marks the 404 with
      // the code NoSuchKey. The answer must come from this one request: asking
      // again (exists()) could find an object that another pod, or a fill in
      // this process, stored in between, and the miss would turn into an error.
      if ((e as { code?: unknown } | null)?.code === "NoSuchKey") return null;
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
    const url = (await this.client()).presign(this.objectKey(key), { method: "PUT", expiresIn: PUT_TIMEOUT_SEC });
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
    // Synchronous by contract. With a provider this uses the credentials of the
    // latest get(), which the engine always calls right before presigning.
    const client = this.staticClient ?? this.current?.client;
    if (!client) throw new Error("S3 credentials are not loaded yet");
    return client.presign(this.objectKey(key), { method: "GET", expiresIn: expiresInSec });
  }
}
