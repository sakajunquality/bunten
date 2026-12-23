import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/config.ts";

describe("listen port", () => {
  test("default and explicit values", () => {
    expect(loadConfig({}).port).toBe(8080);
    expect(loadConfig({ BUNTEN_PORT: "" }).port).toBe(8080);
    expect(loadConfig({ BUNTEN_PORT: "9090" }).port).toBe(9090);
    expect(loadConfig({ BUNTEN_PORT: "0" }).port).toBe(0);
    expect(loadConfig({ BUNTEN_PORT: "9090" }).warnings).toEqual([]);
    // Forms that worked before the value was checked keep working.
    expect(loadConfig({ BUNTEN_PORT: " 9090 " }).port).toBe(9090);
    expect(loadConfig({ BUNTEN_PORT: "0008080" }).port).toBe(8080);
    expect(loadConfig({ BUNTEN_PORT: "  " }).port).toBe(8080);
    expect(loadConfig({ BUNTEN_PORT: " tcp://172.20.12.34:8080" }).port).toBe(8080);
  });

  test("the variable Kubernetes sets for a Service named bunten is ignored with a warning", () => {
    const c = loadConfig({
      BUNTEN_PORT: "tcp://172.20.12.34:8080",
      BUNTEN_SERVICE_HOST: "172.20.12.34",
      BUNTEN_SERVICE_PORT: "8080",
      BUNTEN_PORT_8080_TCP: "tcp://172.20.12.34:8080",
      BUNTEN_PORT_8080_TCP_PROTO: "tcp",
      BUNTEN_PORT_8080_TCP_PORT: "8080",
      BUNTEN_PORT_8080_TCP_ADDR: "172.20.12.34",
    });
    expect(c.port).toBe(8080);
    expect(c.warnings.length).toBe(1);
    expect(c.warnings[0]).toContain("enableServiceLinks: false");
  });

  test("anything else that is not a port stops startup", () => {
    for (const v of ["http", "80a", "-1", "65536", "0065536", "80 80", "8080.0", "1e3", "0x50"]) {
      expect(() => loadConfig({ BUNTEN_PORT: v })).toThrow(/BUNTEN_PORT must be a port number/);
    }
  });
});
