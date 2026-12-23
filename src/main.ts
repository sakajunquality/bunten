import { loadConfig } from "./config.ts";
import { prepareSpoolDir } from "./core/spool.ts";
import { createApp } from "./server.ts";
import { createStorage } from "./storage/index.ts";

const config = loadConfig();
for (const w of config.warnings) console.warn(`[bunten] warning: ${w}`);
const leftovers = await prepareSpoolDir(config.spoolDir);
if (leftovers > 0) console.log(`[bunten] removed ${leftovers} leftover file(s) from spool dir ${config.spoolDir}`);
const storage = createStorage(config.storage);
const app = createApp(config, { storage });

const server = Bun.serve({
  hostname: config.host,
  port: config.port,
  // A cold miss on a large artifact keeps the client connection silent while
  // bunten fetches and verifies upstream; don't let Bun drop it (max is 255s).
  idleTimeout: 255,
  fetch: app.fetch,
});

console.log(
  `[bunten] listening on ${server.url} storage=${storage.kind} spool=${config.spoolDir} serve=${config.serveMode} ` +
    `adapters=${app.adapters.map((a) => `${a.name}->${a.upstream}`).join(",")}`,
);

// Load the storage credentials once now, so that a broken identity setup shows
// in the log at startup. bunten keeps running either way: the next request
// tries again, and a credential service can simply be slow to come up.
storage.checkCredentials?.().then(
  (source) => console.log(`[bunten] ${storage.kind} credentials: ${source}`),
  (e) => console.error(`[bunten] ${storage.kind} credentials could not be loaded: ${e instanceof Error ? e.message : String(e)}`),
);

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    console.log(`[bunten] ${sig} received, shutting down`);
    server.stop();
    process.exit(0);
  });
}
