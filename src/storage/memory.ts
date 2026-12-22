import { assertSafeKey, type Storage, type StoredObject } from "./types.ts";

/** In-memory storage. Unbounded; intended for tests. */
export class MemoryStorage implements Storage {
  readonly kind = "memory";
  private readonly objects = new Map<string, { data: Uint8Array; type: string }>();
  /** Number of putIfAbsent calls that actually wrote (useful in tests). */
  writes = 0;

  async get(key: string): Promise<StoredObject | null> {
    assertSafeKey(key);
    const o = this.objects.get(key);
    if (!o) return null;
    return { body: new Blob([o.data], { type: o.type }), size: o.data.byteLength };
  }

  async putIfAbsent(key: string, data: Blob, contentType: string): Promise<boolean> {
    assertSafeKey(key);
    if (this.objects.has(key)) return false;
    const bytes = new Uint8Array(await data.arrayBuffer());
    if (this.objects.has(key)) return false; // re-check after the await
    this.objects.set(key, { data: bytes, type: contentType });
    this.writes++;
    return true;
  }

  has(key: string): boolean {
    return this.objects.has(key);
  }
}
