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
    // Only white space is no value.
    expect(loadConfig({ BUNTEN_PORT: "  " }).port).toBe(8080);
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

    // A Service on another port, another protocol, or with an IPv6 address.
    for (const [url, host, port] of [
      ["tcp://10.0.0.1:80", "10.0.0.1", "80"],
      ["udp://10.0.0.1:8080", "10.0.0.1", "8080"],
      ["sctp://10.0.0.1:8080", "10.0.0.1", "8080"],
      ["tcp://[fd00::1]:8080", "fd00::1", "8080"],
    ] as const) {
      const linked = loadConfig({ BUNTEN_PORT: url, BUNTEN_SERVICE_HOST: host, BUNTEN_SERVICE_PORT: port });
      expect(linked.port).toBe(8080);
      expect(linked.warnings.length).toBe(1);
    }
  });

  test("a URL that is not exactly what Kubernetes sets stops startup", () => {
    const link = { BUNTEN_SERVICE_HOST: "172.20.12.34", BUNTEN_SERVICE_PORT: "8080" };
    // No Service variables beside it: the URL did not come from Kubernetes.
    expect(() => loadConfig({ BUNTEN_PORT: "tcp://172.20.12.34:8080" })).toThrow(/BUNTEN_PORT must be a port number/);
    expect(() => loadConfig({ BUNTEN_PORT: "tcp://172.20.12.34:8080", BUNTEN_SERVICE_HOST: "172.20.12.34" })).toThrow(/BUNTEN_PORT must be a port number/);
    // Not the text Kubernetes writes for these addresses and ports.
    for (const [url, host, port] of [
      ["tcp://fd00::1:9000", "fd00::1", "9000"],
      ["tcp://[10.0.0.1]:8080", "10.0.0.1", "8080"],
      ["tcp://bunten.svc:8080", "bunten.svc", "8080"],
      ["tcp://999.999.999.999:8080", "999.999.999.999", "8080"],
      ["tcp://10.0.0:8080", "10.0.0", "8080"],
      ["tcp://[1:2]:8080", "1:2", "8080"],
      ["tcp://[:::]:8080", ":::", "8080"],
      ["tcp://10.0.0.1:0", "10.0.0.1", "0"],
      ["tcp://10.0.0.1:70000", "10.0.0.1", "70000"],
      ["tcp://10.0.0.1:080", "10.0.0.1", "080"],
    ] as const) {
      expect(() => loadConfig({ BUNTEN_PORT: url, BUNTEN_SERVICE_HOST: host, BUNTEN_SERVICE_PORT: port })).toThrow(/BUNTEN_PORT must be a port number/);
    }
    for (const v of [
      "https://127.0.0.1:9443",
      "http://172.20.12.34:8080",
      "file://bad",
      "tcp://172.20.12.34:9090",
      "tcp://172.20.12.35:8080",
      "tcp://172.20.12.34:8080/",
      "tcp://172.20.12.34",
      "TCP://172.20.12.34:8080",
    ]) {
      expect(() => loadConfig({ BUNTEN_PORT: v, ...link })).toThrow(/BUNTEN_PORT must be a port number/);
    }
  });

  test("anything else that is not a port stops startup", () => {
    for (const v of ["http", "80a", "-1", "65536", "0065536", "80 80", "8080.0", "1e3", "0x50"]) {
      expect(() => loadConfig({ BUNTEN_PORT: v })).toThrow(/BUNTEN_PORT must be a port number/);
    }
  });
});
