/**
 * The policy layer: what bunten refuses to serve, whatever upstream says.
 *
 * - Deny list: packages and versions that are answered 403. Rules come from
 *   configuration and from a text object in storage that is read again on a
 *   timer, so a rule added there stops an object that is already cached.
 * - Private names: names that are answered 404 and never looked up upstream.
 * - Minimum release age (npm): a version younger than the limit is not filled.
 *
 * Every decision is made on a route's {@link Subject}, which the adapters build
 * from validated path components, and on rules that were validated when they
 * were read. Nothing here sees raw client input, so rule and subject texts are
 * safe to put into log lines and response bodies.
 *
 * Rule syntax: `<ecosystem>:<name>`, `<ecosystem>:<name>@<version>` or
 * `<ecosystem>:<prefix>/*`. A name and a version are exact; there are no
 * ranges. A prefix rule covers every name that starts with `<prefix>/` and
 * cannot have a version.
 */

import { githubRules } from "../adapters/github.ts";
import { goRules } from "../adapters/go.ts";
import { npmRules } from "../adapters/npm.ts";
import type { Storage, StoredObject } from "../storage/types.ts";
import type { Metrics } from "./metrics.ts";
import type { Release, RuleGrammar, Subject } from "./types.ts";

const GRAMMARS = { npm: npmRules, go: goRules, github: githubRules } satisfies Record<string, RuleGrammar>;
export type Ecosystem = keyof typeof GRAMMARS;

/** No request path is longer than this (see core/path.ts), so no longer rule could ever match. */
const MAX_RULE_LENGTH = 2048;
/** Largest deny object read. A larger one is an error, never a truncated list. */
export const MAX_DENY_OBJECT_BYTES = 16 * 1024 * 1024;
/** Time limit for one read of the deny object, so that a stalled read cannot stop every later reload. */
const DENY_READ_TIMEOUT_MS = 30_000;
/** Policy log lines are capped at LOG_BURST per LOG_WINDOW_MS: a refusal costs a client almost nothing to cause. */
const LOG_BURST = 50;
const LOG_WINDOW_MS = 10_000;

// ------------------------------------------------------------------------ rules

/**
 * How names and versions are compared.
 *
 * Names are compared without regard to case in every ecosystem, and so are
 * npm and Go versions, so that no spelling of a denied name gets past a rule,
 * whatever upstream or a storage backend does with case. A Go module path is
 * case-sensitive, but a host that is not (GitHub) makes the module proxy serve
 * one repository under several spellings. This can block a second package
 * whose name differs only in case, which is the safe side. A GitHub release
 * tag is compared as written: tags that differ in case are different releases.
 */
function foldName(_ecosystem: string, s: string): string {
  return s.toLowerCase();
}

function foldVersion(ecosystem: string, s: string): string {
  return ecosystem === "github" ? s : s.toLowerCase();
}

export interface Rule {
  ecosystem: Ecosystem;
  /** `name`: one package. `prefix`: every name under `<prefix>/`. `version`: one version of one package. */
  kind: "name" | "prefix" | "version";
  /** The rule in canonical form, folded the way it is compared. The matcher looks rules up by this text. */
  text: string;
  /** For a prefix rule, the number of "/"-separated segments in the prefix; otherwise 0. */
  depth: number;
}

/** Why a rule is invalid. `reason` does not repeat the rule's text. */
export class RuleError extends Error {
  constructor(
    text: string,
    readonly reason: string,
  ) {
    super(`invalid rule ${excerpt(text)}: ${reason}`);
  }
}

/** A quoted, shortened copy of operator input for an error message. */
function excerpt(s: string): string {
  return JSON.stringify(s.length > 80 ? `${s.slice(0, 80)}...` : s);
}

/**
 * Parse one rule. Throws {@link RuleError} for anything that is not a rule: an
 * invalid rule is never skipped, because a rule the operator believes is
 * active must be active.
 */
export function parseRule(text: string): Rule {
  const bad = (reason: string) => new RuleError(text, reason);
  if (text.length > MAX_RULE_LENGTH) throw bad("too long");
  const colon = text.indexOf(":");
  const ecosystem = colon === -1 ? "" : text.slice(0, colon);
  if (!Object.hasOwn(GRAMMARS, ecosystem)) {
    throw bad(`it must start with one of ${Object.keys(GRAMMARS).map((e) => `${e}:`).join(", ")}`);
  }
  const eco = ecosystem as Ecosystem;
  const grammar: RuleGrammar = GRAMMARS[eco];
  const rest = text.slice(colon + 1);
  // The first "@" of a scoped npm name is part of the name, so the version
  // starts at the first "@" after the first character.
  const at = rest.indexOf("@", 1);
  const name = at === -1 ? rest : rest.slice(0, at);
  const version = at === -1 ? undefined : rest.slice(at + 1);

  if (name.endsWith("/*")) {
    const prefix = name.slice(0, -2);
    if (version !== undefined) throw bad("a prefix rule cannot have a version");
    if (!grammar.prefix(prefix)) throw bad(`${JSON.stringify(prefix)} is not a ${eco} name prefix`);
    return { ecosystem: eco, kind: "prefix", text: `${eco}:${foldName(eco, prefix)}/*`, depth: prefix.split("/").length };
  }
  if (!grammar.name(name)) throw bad(`${JSON.stringify(name)} is not a ${eco} name`);
  const base = `${eco}:${foldName(eco, name)}`;
  if (version === undefined) return { ecosystem: eco, kind: "name", text: base, depth: 0 };
  if (!grammar.version(version)) throw bad(`${JSON.stringify(version)} is not a ${eco} version`);
  return { ecosystem: eco, kind: "version", text: `${base}@${foldVersion(eco, version)}`, depth: 0 };
}

/**
 * Parse the text of a deny object: one rule per line, "#" starts a comment,
 * blank lines are ignored. Throws on the first invalid line, naming its number.
 */
export function parseRuleLines(text: string): Rule[] {
  const rules: Rule[] = [];
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const hash = line.indexOf("#");
    const entry = (hash === -1 ? line : line.slice(0, hash)).trim();
    if (entry === "") continue;
    try {
      rules.push(parseRule(entry));
    } catch (e) {
      throw new Error(`line ${i + 1}: ${errMsg(e)}`);
    }
  }
  return rules;
}

/**
 * A set of rules with constant-time lookups, whatever the number of rules:
 * every rule is one entry of a hash set, keyed by its canonical text, and a
 * lookup builds the few texts that could cover a subject.
 */
export class RuleSet {
  private readonly rules = new Set<string>();
  /** Segments in the longest prefix rule: no lookup needs to walk further into a name. */
  private maxPrefixDepth = 0;

  static of(rules: Iterable<Rule>): RuleSet {
    const set = new RuleSet();
    for (const r of rules) set.add(r);
    return set;
  }

  add(rule: Rule): void {
    this.rules.add(rule.text);
    if (rule.depth > this.maxPrefixDepth) this.maxPrefixDepth = rule.depth;
  }

  get size(): number {
    return this.rules.size;
  }

  /** The rule that covers the subject: its name, a prefix of its name, or its version. Null if none does. */
  match(ecosystem: string, subject: Subject): string | null {
    if (this.rules.size === 0) return null;
    const name = foldName(ecosystem, subject.name);
    const whole = `${ecosystem}:${name}`;
    if (this.rules.has(whole)) return whole;
    let depth = 0;
    for (let i = name.indexOf("/"); i !== -1 && depth < this.maxPrefixDepth; i = name.indexOf("/", i + 1)) {
      depth++;
      const prefix = `${ecosystem}:${name.slice(0, i)}/*`;
      if (this.rules.has(prefix)) return prefix;
    }
    return subject.version === undefined ? null : this.matchVersion(ecosystem, subject.name, subject.version);
  }

  /** The version rule for exactly this version, or null. Name and prefix rules are not looked at. */
  matchVersion(ecosystem: string, name: string, version: string): string | null {
    const rule = `${ecosystem}:${foldName(ecosystem, name)}@${foldVersion(ecosystem, version)}`;
    return this.rules.has(rule) ? rule : null;
  }
}

// -------------------------------------------------------------------- deny list

export interface DenyListOptions {
  /** Rules from configuration. They never change. */
  fixed: readonly Rule[];
  storage: Storage;
  /** Storage key of the deny object, if one is configured. */
  key?: string;
  metrics: Metrics;
  now: () => number;
  /** Time limit for one read of the object (tests). Looked at anew for each read. */
  readTimeoutMs?: number;
}

/**
 * The deny rules in force: the fixed ones plus those of the deny object.
 *
 * The object is applied whole or not at all. A read that fails, an object over
 * the size cap and an invalid line all leave the last good list in place. So
 * does an object that was there and is gone: a deletion by mistake must not
 * lift every block. Only at startup is a missing object an empty list.
 */
export class DenyList {
  private readonly fixed: RuleSet;
  private fromObject = new RuleSet();
  /** SHA-256 of the object as last applied: an unchanged object is not parsed again. */
  private digest: string | null = null;
  /** The object has existed at some time since this process started. */
  private seen = false;
  /** False until the object has been read once. Without an object, always true. */
  private loaded: boolean;
  private failing = false;
  private inflight: Promise<boolean> | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(private readonly opts: DenyListOptions) {
    this.fixed = RuleSet.of(opts.fixed);
    this.loaded = opts.key === undefined;
    opts.metrics.denyRules.set({ source: "config" }, this.fixed.size);
    if (opts.key !== undefined) opts.metrics.denyRules.set({ source: "object" }, 0);
  }

  /** Whether the list is complete. It is not while a configured object has never been read. */
  get ready(): boolean {
    return this.loaded;
  }

  /** Number of rules from configuration and from the object. */
  get sizes(): { fixed: number; object: number } {
    return { fixed: this.fixed.size, object: this.fromObject.size };
  }

  match(ecosystem: string, subject: Subject): string | null {
    return this.fixed.match(ecosystem, subject) ?? this.fromObject.match(ecosystem, subject);
  }

  matchVersion(ecosystem: string, name: string, version: string): string | null {
    return this.fixed.matchVersion(ecosystem, name, version) ?? this.fromObject.matchVersion(ecosystem, name, version);
  }

  /**
   * The first read, at startup. Rejects if the object cannot be read or holds
   * an invalid line: like any other configuration error, that stops startup.
   */
  async load(): Promise<void> {
    const key = this.opts.key;
    if (key === undefined) return;
    let outcome: "absent" | "changed" | "unchanged";
    try {
      outcome = await this.sync(key);
    } catch (e) {
      throw new Error(`BUNTEN_DENY_OBJECT (${key}): ${errMsg(e)}`);
    }
    if (outcome === "absent") console.log(`[bunten] deny object ${key} does not exist; no rules are loaded from it`);
    else console.log(`[bunten] deny list loaded: ${this.fromObject.size} rule(s) from ${key}`);
  }

  /**
   * Read the object again. Never rejects: on any failure the last good list
   * stays in force and the failure is logged and counted. A call made while a
   * reload is running joins it, so reloads never overlap. Resolves to whether
   * the list is now in step with the object.
   */
  reload(): Promise<boolean> {
    const key = this.opts.key;
    if (key === undefined) return Promise.resolve(true);
    this.inflight ??= this.reloadOnce(key).finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async reloadOnce(key: string): Promise<boolean> {
    try {
      const outcome = await this.sync(key);
      if (outcome === "changed") console.log(`[bunten] deny list reloaded: ${this.fromObject.size} rule(s) from ${key}`);
      else if (this.failing) console.log(`[bunten] deny list reload works again (${key})`);
      this.failing = false;
      return true;
    } catch (e) {
      this.failing = true;
      this.opts.metrics.denyReloadFailures.inc({});
      console.error(
        `[bunten] deny list reload failed (${key}): ${errMsg(e)}; keeping the last list (${this.fromObject.size} rule(s) from the object)`,
      );
      return false;
    }
  }

  /** Reload every `intervalMs`. The timer does not keep the process alive. */
  start(intervalMs: number): void {
    if (this.opts.key === undefined || this.timer !== null) return;
    this.timer = setInterval(() => void this.reload(), intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }

  /** Bring the list in step with the object, or throw and change nothing. */
  private async sync(key: string): Promise<"absent" | "changed" | "unchanged"> {
    const bytes = await this.read(key);
    // Set before the object is parsed: an object that was there, even an
    // invalid one, is not "absent" when it is gone.
    if (bytes !== null) this.seen = true;
    let outcome: "absent" | "changed" | "unchanged";
    if (bytes === null) {
      if (this.seen) throw new Error("the object no longer exists");
      outcome = "absent";
    } else {
      const digest = new Bun.CryptoHasher("sha256").update(bytes).digest("hex");
      outcome = digest === this.digest ? "unchanged" : "changed";
      if (outcome === "changed") {
        let text: string;
        try {
          text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
        } catch {
          throw new Error("the object is not valid UTF-8");
        }
        // Parsed completely before anything is replaced.
        this.fromObject = RuleSet.of(parseRuleLines(text));
        this.digest = digest;
      }
    }
    this.loaded = true;
    this.opts.metrics.denyRules.set({ source: "object" }, this.fromObject.size);
    this.opts.metrics.denyLastLoad.set({}, Math.floor(this.opts.now() / 1000));
    return outcome;
  }

  /** The object's bytes, or null if it does not exist. Throws on a read error, an object over the cap and a read past the time limit. */
  private async read(key: string): Promise<Uint8Array | null> {
    const limit = this.opts.readTimeoutMs ?? DENY_READ_TIMEOUT_MS;
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(), limit);
    timer.unref();
    const late = new Error(`the read took longer than ${limit}ms`);
    const timedOut = new Promise<never>((_, reject) => {
      deadline.signal.addEventListener("abort", () => reject(late), { once: true });
    });
    const work = (async () => {
      const obj = await this.opts.storage.get(key);
      if (obj === null) return null;
      if (deadline.signal.aborted || obj.size > MAX_DENY_OBJECT_BYTES) {
        cancelBody(obj.body);
        throw deadline.signal.aborted ? late : tooLarge();
      }
      const bytes = await readAll(obj.body, deadline.signal, late);
      // A body that ends early without an error would be applied as a shorter list.
      if (bytes.byteLength !== obj.size) throw new Error(`the read gave ${bytes.byteLength} of ${obj.size} bytes`);
      return bytes;
    })();
    // If the time limit wins the race, a later failure of the read has nobody left to report to.
    work.catch(() => {});
    try {
      return await Promise.race([work, timedOut]);
    } finally {
      clearTimeout(timer);
    }
  }
}

function tooLarge(): Error {
  return new Error(`the object is larger than ${MAX_DENY_OBJECT_BYTES} bytes`);
}

function cancelBody(body: StoredObject["body"]): void {
  if (body instanceof ReadableStream) body.cancel().catch(() => {});
}

/** Read a stored object into memory, failing above the size cap whatever size the backend announced. */
async function readAll(body: StoredObject["body"], signal: AbortSignal, late: Error): Promise<Uint8Array> {
  const reader = (body instanceof ReadableStream ? body : (body.stream() as ReadableStream<Uint8Array>)).getReader();
  // Cancelling ends a read that is waiting for bytes.
  const stop = () => void reader.cancel().catch(() => {});
  signal.addEventListener("abort", stop, { once: true });
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_DENY_OBJECT_BYTES) throw tooLarge();
      chunks.push(value);
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  } finally {
    signal.removeEventListener("abort", stop);
  }
  // A cancelled read ends like a complete one: what arrived is not the whole object.
  if (signal.aborted) throw late;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

// ----------------------------------------------------------------------- policy

export type PolicyMode = "enforce" | "audit";

export interface PolicyConfig {
  /** Deny rules from BUNTEN_DENY. */
  deny: Rule[];
  /** Storage key of the deny object, if any. */
  denyObject?: string;
  denyRefreshMs: number;
  denyMode: PolicyMode;
  /** Minimum age of an npm version when its tarball is filled; 0 turns the check off. */
  minReleaseAgeMs: number;
  /** npm rules that skip the age check. */
  minReleaseAgeExclude: Rule[];
  minReleaseAgeMode: PolicyMode;
  /** Name and prefix rules for names that are never looked up upstream. */
  private: Rule[];
}

/** An answer the policy gives in place of the route's. */
export interface Verdict {
  status: 403 | 404 | 503;
  message: string;
}

/** The part of the policy the engine asks while it fills an immutable object. */
export interface FillPolicy {
  /**
   * Called once the metadata has named the version, before upstream is asked
   * for the object. Returns the reason the fill is refused, or null.
   */
  checkFill(ecosystem: string, subject: Subject, release: Release): string | null;
  /**
   * Whether the age of this version has to be checked. False when no minimum
   * age applies or an exclusion covers the version: the caller then spends
   * nothing on finding the publish time.
   */
  needsReleaseTime(ecosystem: string, subject: Subject, release: Release): boolean;
  /**
   * Called when {@link needsReleaseTime} said so and the upstream response has
   * arrived, before a byte of it is kept. `publishedAt` is in epoch millis,
   * null when no source gave a usable time. Returns the reason the fill is
   * refused, or null.
   */
  checkAge(ecosystem: string, subject: Subject, release: Release, publishedAt: number | null): string | null;
}

export interface PolicyDeps {
  storage: Storage;
  metrics: Metrics;
  now?: () => number;
}

export class Policy implements FillPolicy {
  readonly deny: DenyList;
  private readonly privateNames: RuleSet;
  private readonly ageExclusions: RuleSet;
  private readonly metrics: Metrics;
  private readonly now: () => number;
  private readonly log: LogLimiter;

  constructor(
    private readonly cfg: PolicyConfig,
    deps: PolicyDeps,
  ) {
    this.metrics = deps.metrics;
    this.now = deps.now ?? Date.now;
    this.log = new LogLimiter(this.now);
    this.deny = new DenyList({ fixed: cfg.deny, storage: deps.storage, key: cfg.denyObject, metrics: deps.metrics, now: this.now });
    this.privateNames = RuleSet.of(cfg.private);
    this.ageExclusions = RuleSet.of(cfg.minReleaseAgeExclude);
  }

  /**
   * Read the deny object and start reloading it. Call this before serving.
   * Rejects if the object cannot be read or is invalid.
   */
  async start(): Promise<void> {
    await this.deny.load();
    this.deny.start(this.cfg.denyRefreshMs);
  }

  stop(): void {
    this.deny.stop();
  }

  /**
   * The request-path check, made before anything else is done for a route: no
   * storage read, no upstream request. Deny comes first, so a name that is
   * both denied and private is answered 403.
   */
  check(ecosystem: string, subject: Subject | undefined): Verdict | null {
    if (subject === undefined) return null;
    // Fail closed: with a deny object configured and not read yet, the list
    // is incomplete and nothing that a rule could cover is served.
    if (!this.deny.ready) return { status: 503, message: "service unavailable: the deny list is not loaded yet" };

    const text = subjectText(ecosystem, subject);
    const rule = this.deny.match(ecosystem, subject);
    if (rule !== null) {
      const line = `${text} is denied by rule ${rule}`;
      this.decided(ecosystem, "deny", this.cfg.denyMode, line);
      if (this.cfg.denyMode === "enforce") return { status: 403, message: line };
    }
    // 404, not 403: with GOPROXY=<bunten>,direct the go command moves on to the
    // next source only after 404 or 410, and that is what a private module needs.
    if (this.privateNames.match(ecosystem, { name: subject.name }) !== null) {
      this.metrics.policyDecisions.inc({ ecosystem, policy: "private", mode: "enforce" });
      return { status: 404, message: `not found: ${subjectText(ecosystem, { name: subject.name })} is a private name and is not looked up upstream` };
    }
    return null;
  }

  checkFill(ecosystem: string, subject: Subject, release: Release): string | null {
    // The request path has checked the name and the version the file name
    // shows. The metadata's version is the authoritative one: check it when
    // it is another, or when the file name showed none.
    if (subject.version !== undefined && foldVersion(ecosystem, subject.version) === foldVersion(ecosystem, release.version)) return null;
    const rule = this.deny.matchVersion(ecosystem, subject.name, release.version);
    if (rule === null) return null;
    const line = `${subjectText(ecosystem, { name: subject.name, version: release.version })} is denied by rule ${rule}`;
    this.decided(ecosystem, "deny", this.cfg.denyMode, line);
    return this.cfg.denyMode === "enforce" ? line : null;
  }

  needsReleaseTime(ecosystem: string, subject: Subject, release: Release): boolean {
    if (ecosystem !== "npm" || this.cfg.minReleaseAgeMs <= 0) return false;
    // The exclusions are asked first, about the metadata's version: an
    // excluded package costs no look at any publish time.
    return this.ageExclusions.match(ecosystem, { name: subject.name, version: release.version }) === null;
  }

  checkAge(ecosystem: string, subject: Subject, release: Release, publishedAt: number | null): string | null {
    const text = subjectText(ecosystem, { name: subject.name, version: release.version });
    const problem = this.ageProblem(text, publishedAt);
    if (problem === null) return null;
    const line = `${problem}; the minimum release age is ${formatDuration(this.cfg.minReleaseAgeMs)}`;
    this.decided(ecosystem, "min_release_age", this.cfg.minReleaseAgeMode, line);
    return this.cfg.minReleaseAgeMode === "enforce" ? line : null;
  }

  /** Why the version `text` names, published at `at`, is not old enough; null if it is. */
  private ageProblem(text: string, at: number | null): string | null {
    // Fail closed: a version whose age cannot be known is not old enough.
    if (at === null) return `${text}: release time unknown`;
    const age = this.now() - at;
    if (age < 0) return `${text} has a release time in the future`;
    if (age < this.cfg.minReleaseAgeMs) return `${text} was published ${formatAge(age)} ago`;
    return null;
  }

  private decided(ecosystem: string, policy: "deny" | "min_release_age", mode: PolicyMode, line: string): void {
    this.metrics.policyDecisions.inc({ ecosystem, policy, mode });
    this.log.warn(`[bunten] policy ${policy} (${mode}): ${line}`);
  }

  /** What is active, for the startup log: counts and settings, never the rules. */
  describe(): string {
    const parts: string[] = [];
    const { fixed, object } = this.deny.sizes;
    if (fixed > 0 || this.cfg.denyObject !== undefined) {
      const sources = [`${fixed} from config`];
      if (this.cfg.denyObject !== undefined) {
        sources.push(`${object} from ${this.cfg.denyObject}, reloaded every ${formatDuration(this.cfg.denyRefreshMs)}`);
      }
      parts.push(`deny (${this.cfg.denyMode}): ${sources.join(" + ")}`);
    }
    if (this.cfg.minReleaseAgeMs > 0) {
      parts.push(
        `npm minimum release age (${this.cfg.minReleaseAgeMode}): ${formatDuration(this.cfg.minReleaseAgeMs)}, ${this.ageExclusions.size} exclusion(s)`,
      );
    }
    if (this.privateNames.size > 0) parts.push(`private names: ${this.privateNames.size} rule(s)`);
    return parts.length === 0 ? "none" : parts.join("; ");
  }
}

function subjectText(ecosystem: string, subject: Subject): string {
  return `${ecosystem}:${subject.name}${subject.version === undefined ? "" : `@${subject.version}`}`;
}

/** Caps the policy's log lines per time window and says afterwards how many were left out. */
class LogLimiter {
  private windowStart = 0;
  private printed = 0;
  private dropped = 0;

  constructor(private readonly now: () => number) {}

  warn(line: string): void {
    const t = this.now();
    if (t - this.windowStart >= LOG_WINDOW_MS || t < this.windowStart) {
      if (this.dropped > 0) console.warn(`[bunten] policy: ${this.dropped} more decision(s) were not logged`);
      this.windowStart = t;
      this.printed = 0;
      this.dropped = 0;
    }
    if (this.printed < LOG_BURST) {
      this.printed++;
      console.warn(line);
    } else {
      this.dropped++;
    }
  }
}

// -------------------------------------------------------------------- utilities

/** A full ISO 8601 date and time, which is what the npm registry writes. Nothing looser is accepted. */
const ISO_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** Epoch millis of a publish time from metadata, or null if it is missing or not a time. */
export function parseReleaseTime(v: unknown): number | null {
  if (typeof v !== "string" || !ISO_TIME_RE.test(v)) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

const HTTP_DATE_RE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/;
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/**
 * Epoch millis of an HTTP date such as a Last-Modified header, or null if
 * there is none or it is not one. Only the one format that HTTP senders must
 * write is accepted ("Tue, 14 Nov 2023 22:13:20 GMT"); the weekday is not
 * compared with the date.
 */
export function parseHttpDate(v: string | null): number | null {
  const m = v === null ? null : HTTP_DATE_RE.exec(v);
  if (!m) return null;
  const [day, month, year, hour, minute, second] = [Number(m[1]), MONTHS.indexOf(m[2]!), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])];
  if (hour > 23 || minute > 59 || second > 59) return null;
  const t = Date.UTC(year, month, day, hour, minute, second);
  // Date.UTC rolls an impossible day over into the next month: such a date is not accepted.
  const d = new Date(t);
  return d.getUTCFullYear() === year && d.getUTCMonth() === month && d.getUTCDate() === day ? t : null;
}

const DAY = 86_400_000;
const HOUR = 3_600_000;
const MINUTE = 60_000;

/** A duration in the largest unit that divides it: 604800000 -> "7d". */
export function formatDuration(ms: number): string {
  for (const [unit, size] of [["d", DAY], ["h", HOUR], ["m", MINUTE], ["s", 1000]] as const) {
    if (ms >= size && ms % size === 0) return `${ms / size}${unit}`;
  }
  return `${ms}ms`;
}

/** An age in whole units, rounded down: "2 days", "1 hour". */
export function formatAge(ms: number): string {
  for (const [unit, size] of [["day", DAY], ["hour", HOUR], ["minute", MINUTE], ["second", 1000]] as const) {
    if (ms >= size) {
      const n = Math.floor(ms / size);
      return `${n} ${unit}${n === 1 ? "" : "s"}`;
    }
  }
  return "less than a second";
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
