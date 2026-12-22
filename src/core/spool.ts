/**
 * Spool directory for immutable misses: upstream bodies are streamed to a temp
 * file here (while being hashed), then copied into storage and deleted.
 *
 * Worst-case disk use is maxConcurrentFills × maxObjectBytes.
 */
import { mkdirSync } from "node:fs";
import { lstat, mkdir, readdir, unlink } from "node:fs/promises";
import { join } from "node:path";

/** Spool files are named `<uuid>.part`; startup cleanup touches nothing else. */
const SPOOL_FILE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.part$/;

/**
 * Leftovers younger than this are kept: they may belong to a fill that is
 * still running in another process sharing the directory.
 */
export const SPOOL_LEFTOVER_MIN_AGE_MS = 60 * 60 * 1000;

/** Create the spool dir synchronously if missing (used by the engine). */
export function ensureSpoolDir(dir: string): void {
  mkdirSync(dir, { recursive: true });
}

/**
 * Startup housekeeping: create the spool dir and delete spool files left by a
 * previous process (e.g. after a crash).
 *
 * Deliberately narrow, because the directory is operator-configured and could
 * be pointed at something else by mistake: only regular files (never
 * directories or symlinks) whose name matches the spool pattern and that are
 * older than SPOOL_LEFTOVER_MIN_AGE_MS are removed.
 */
export async function prepareSpoolDir(dir: string, now: number = Date.now()): Promise<number> {
  await mkdir(dir, { recursive: true });
  let removed = 0;
  for (const name of await readdir(dir)) {
    if (!SPOOL_FILE.test(name)) continue;
    const p = join(dir, name);
    try {
      const st = await lstat(p);
      if (!st.isFile() || now - st.mtimeMs < SPOOL_LEFTOVER_MIN_AGE_MS) continue;
      await unlink(p);
      removed++;
    } catch {
      // Raced with another process or not removable: leave it.
    }
  }
  return removed;
}
