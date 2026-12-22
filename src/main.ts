import { loadConfig } from "./config.ts";
import { prepareSpoolDir } from "./core/spool.ts";
import { createApp } from "./server.ts";
import { createStorage } from "./storage/index.ts";

const config = loadConfig();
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

for (const sig of ["SIGINT", "SIGTERM"] as const) {
  process.on(sig, () => {
    console.log(`[bunten] ${sig} received, shutting down`);
    server.stop();
    process.exit(0);
  });
}
