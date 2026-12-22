import type { Config } from "../config.ts";
import { selectAwsSource } from "../credentials/aws.ts";
import { selectGcpSource } from "../credentials/gcp.ts";
import { defaultDeps, refreshing, type CredentialDeps } from "../credentials/refresh.ts";
import { FsStorage } from "./fs.ts";
import { GcsStorage } from "./gcs.ts";
import { MemoryStorage } from "./memory.ts";
import { S3Storage } from "./s3.ts";
import type { Storage } from "./types.ts";

export type { Storage, StoredObject } from "./types.ts";

/** AWS hands out new instance credentials at least five minutes before the old ones expire. */
const AWS_REFRESH_BEFORE_MS = 5 * 60_000;
/** The margin Google's own libraries use. */
const GCP_REFRESH_BEFORE_MS = 225_000;

export function createStorage(cfg: Config["storage"], deps: CredentialDeps = defaultDeps()): Storage {
  switch (cfg.kind) {
    case "memory":
      return new MemoryStorage();
    case "fs":
      return new FsStorage(cfg.fsRoot);
    case "s3":
      if (!cfg.s3.bucket) throw new Error("BUNTEN_S3_BUCKET is required when BUNTEN_STORAGE=s3");
      return new S3Storage({
        bucket: cfg.s3.bucket,
        prefix: cfg.s3.prefix,
        endpoint: cfg.s3.endpoint,
        region: cfg.s3.region,
        virtualHostedStyle: cfg.s3.virtualHostedStyle,
        credentials: awsCredentials(cfg.s3.region, deps),
      });
    case "gcs":
      if (!cfg.gcs.bucket) throw new Error("BUNTEN_GCS_BUCKET is required when BUNTEN_STORAGE=gcs");
      return new GcsStorage({
        bucket: cfg.gcs.bucket,
        prefix: cfg.gcs.prefix,
        endpoint: cfg.gcs.endpoint,
        credentials: gcpCredentials(deps),
      });
  }
}

/** A refreshing provider, or undefined when Bun's S3 client reads static keys itself. */
function awsCredentials(region: string | undefined, deps: CredentialDeps) {
  const source = selectAwsSource(deps, { region });
  if (!source) return undefined;
  const cache = refreshing(() => source.load(), { label: `AWS credentials (${source.name})`, refreshBeforeMs: AWS_REFRESH_BEFORE_MS, now: deps.now });
  return { name: source.name, get: () => cache.get() };
}

function gcpCredentials(deps: CredentialDeps) {
  // Choosing the source reads the credential file, so it happens on first use.
  let source: ReturnType<typeof selectGcpSource> | null = null;
  const resolve = () => {
    if (source === null) {
      const attempt = selectGcpSource(deps);
      source = attempt;
      // A failed choice (a missing file, say) is tried again on the next call.
      attempt.catch(() => {
        if (source === attempt) source = null;
      });
    }
    return source;
  };
  const cache = refreshing(async () => (await resolve()).load(), {
    label: "Google credentials",
    refreshBeforeMs: GCP_REFRESH_BEFORE_MS,
    now: deps.now,
  });
  return {
    describe: async () => {
      await cache.get();
      return (await resolve()).name;
    },
    token: async () => (await cache.get()).token,
    invalidate: () => cache.invalidate(),
  };
}
