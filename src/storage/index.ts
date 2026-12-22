import type { Config } from "../config.ts";
import { FsStorage } from "./fs.ts";
import { MemoryStorage } from "./memory.ts";
import { S3Storage } from "./s3.ts";
import type { Storage } from "./types.ts";

export type { Storage, StoredObject } from "./types.ts";

export function createStorage(cfg: Config["storage"]): Storage {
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
      });
  }
}
