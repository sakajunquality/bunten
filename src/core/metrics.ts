/**
 * Minimal Prometheus text-format counters and gauges. No dependencies, no histograms.
 */

type Labels = Record<string, string>;

class Counter {
  private readonly values = new Map<string, number>();

  constructor(
    readonly name: string,
    readonly help: string,
  ) {}

  inc(labels: Labels, by = 1): void {
    const k = labelString(labels);
    this.values.set(k, (this.values.get(k) ?? 0) + by);
  }

  get(labels: Labels): number {
    return this.values.get(labelString(labels)) ?? 0;
  }

  render(): string {
    let out = `# HELP ${this.name} ${this.help}\n# TYPE ${this.name} counter\n`;
    for (const [k, v] of this.values) out += `${this.name}${k} ${v}\n`;
    return out;
  }
}

/** A value that is set, not added to. Renders only the label sets that were set. */
class Gauge {
  private readonly values = new Map<string, number>();

  constructor(
    readonly name: string,
    readonly help: string,
  ) {}

  set(labels: Labels, value: number): void {
    this.values.set(labelString(labels), value);
  }

  get(labels: Labels): number | undefined {
    return this.values.get(labelString(labels));
  }

  render(): string {
    let out = `# HELP ${this.name} ${this.help}\n# TYPE ${this.name} gauge\n`;
    for (const [k, v] of this.values) out += `${this.name}${k} ${v}\n`;
    return out;
  }
}

function labelString(labels: Labels): string {
  const parts = Object.keys(labels)
    .sort()
    .map((k) => `${k}="${String(labels[k]).replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n")}"`);
  return parts.length ? `{${parts.join(",")}}` : "";
}

export type CacheResult = "hit" | "miss" | "revalidated" | "stored" | "stale" | "negative";

export class Metrics {
  readonly requests = new Counter("bunten_requests_total", "Requests by ecosystem, class and response status.");
  readonly cache = new Counter("bunten_cache_results_total", "Cache lookups by ecosystem, class and result.");
  readonly upstreamErrors = new Counter("bunten_upstream_errors_total", "Failed upstream fetches (network errors, timeouts, unexpected statuses).");
  readonly integrityFailures = new Counter("bunten_integrity_failures_total", "Immutable objects rejected by ingest verification.");
  readonly bytesServed = new Counter("bunten_bytes_served_total", "Response body bytes served to clients.");
  readonly storageErrors = new Counter("bunten_storage_errors_total", "Failed storage operations: writes of verified objects, and reads and writes of shared mutable copies.");
  readonly overloadRejections = new Counter("bunten_overload_rejections_total", "Requests answered 503 because a fetch queue or a byte budget (spool, mutable fetches) was full.");
  readonly policyDecisions = new Counter("bunten_policy_decisions_total", "Policy decisions by ecosystem, policy (deny, min_release_age, provenance, private) and mode (enforce, audit).");
  readonly denyReloadFailures = new Counter("bunten_deny_reload_failures_total", "Reloads of the deny object that failed; the last good list stayed in force.");
  readonly denyRules = new Gauge("bunten_deny_rules", "Deny rules in force, by source (config, object).");
  readonly denyLastLoad = new Gauge("bunten_deny_last_load_timestamp_seconds", "Unix time of the last successful read of the deny object.");

  render(): string {
    return [
      this.requests,
      this.cache,
      this.upstreamErrors,
      this.integrityFailures,
      this.bytesServed,
      this.storageErrors,
      this.overloadRejections,
      this.policyDecisions,
      this.denyReloadFailures,
      this.denyRules,
      this.denyLastLoad,
    ]
      .map((c) => c.render())
      .join("");
  }
}
