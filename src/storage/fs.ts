import { link, mkdir, open, unlink } from "node:fs/promises";
import { dirname, join, resolve, sep } from "node:path";
import { assertSafeKey, type Storage, type StoredObject } from "./types.ts";

/**
 * Local filesystem storage (for local development / single-node setups).
 *
 * put-if-absent is atomic: data is written to a unique temp file, then
 * hard-linked to the final name. link(2) fails with EEXIST if the target
 * exists, so an existing object is never overwritten and readers never see a
 * partially written file.
 *
 * Keys are case-sensitive but filesystems may not be (macOS, Windows). To avoid
 * two keys mapping to one file, uppercase letters are escaped as "!" + lowercase
 * and a literal "!" as "!!" (an injective mapping, similar in spirit to Go's
 * module path escaping).
 */
export class FsStorage implements Storage {
  readonly kind = "fs";
  private readonly root: string;

  constructor(root: string) {
    this.root = resolve(root);
  }

  private pathFor(key: string): string {
    assertSafeKey(key);
    const escaped = key.replace(/[A-Z!]/g, (c) => (c === "!" ? "!!" : `!${c.toLowerCase()}`));
    const p = join(this.root, escaped);
    if (!p.startsWith(this.root + sep)) throw new Error(`storage key escapes root: ${key}`);
    return p;
  }

  async get(key: string): Promise<StoredObject | null> {
    const f = Bun.file(this.pathFor(key));
    if (!(await f.exists())) return null;
    return { body: f, size: f.size };
  }

  async putIfAbsent(key: string, data: Blob, _contentType: string): Promise<boolean> {
    const p = this.pathFor(key);
    await mkdir(dirname(p), { recursive: true });
    const tmp = `${p}.tmp-${process.pid}-${crypto.randomUUID()}`;
    // Everything after choosing the temp name is inside try/finally, so a
    // failed or partial write (ENOSPC, aborted stream) never leaks the temp.
    try {
      await writeStream(tmp, data);
      await link(tmp, p);
      return true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw e;
    } finally {
      await unlink(tmp).catch(() => {});
    }
  }
}

/** Stream a Blob into a new file (O_EXCL), handling partial writes. */
async function writeStream(path: string, data: Blob): Promise<void> {
  const fh = await open(path, "wx");
  try {
    for await (const chunk of data.stream()) {
      let off = 0;
      while (off < chunk.byteLength) {
        const { bytesWritten } = await fh.write(chunk, off, chunk.byteLength - off);
        off += bytesWritten;
      }
    }
    await fh.sync();
  } finally {
    await fh.close();
  }
}
