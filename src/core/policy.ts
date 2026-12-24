/**
 * The policy layer: what bunten refuses to serve, whatever upstream says.
 *
 * - Deny list: packages and versions that are answered 403. Rules come from
 *   configuration and from a text object in storage that is read again on a
 *   timer, so a rule added there stops an object that is already cached. It
 *   is looked at when a request arrives and again after a fill, and a version
 *   rule is checked on the version the upstream metadata gives an object.
 * - Private names: names that are answered 404 and never looked up upstream.
 * - Minimum release age (npm): a version younger than the limit is not filled.
 * - Provenance (npm): a version whose provenance attestation does not verify,
 *   or that has none where one is required, is not filled.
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
import { provenanceProblem, type ProvenanceTrust } from "./provenance.ts";
import type { DigestAlgorithm, Release, RuleGrammar, Subject } from "./types.ts";

const GRAMMARS = { npm: npmRules, go: goRules, github: githubRules } satisfies Record<string, RuleGrammar>;
export type Ecosystem = keyof typeof GRAMMARS;

/** No request path is longer than this (see core/path.ts), so no longer rule could ever match. */
const MAX_RULE_LENGTH = 2048;
/** Largest deny object read. A larger one is an error, never a truncated list. */
export const MAX_DENY_OBJECT_BYTES = 16 * 1024 * 1024;
/**
 * Most rules a deny object may hold. The byte cap alone does not bound
 * memory: a rule can be a few bytes in the object, and takes 100 to 220 bytes
 * of heap in the set (the process grows by about twice that).
 */
export const MAX_DENY_RULES = 500_000;
/** A deny object is parsed this many lines at a time, so that a long list does not hold up requests. */
const PARSE_BATCH_LINES = 5000;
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
  /** For a version rule, the canonical text of the package it is about (`<ecosystem>:<name>`); otherwise "". */
  pkg: string;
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
    return { ecosystem: eco, kind: "prefix", text: `${eco}:${foldName(eco, prefix)}/*`, depth: prefix.split("/").length, pkg: "" };
  }
  if (!grammar.name(name)) throw bad(`${JSON.stringify(name)} is not a ${eco} name`);
  const base = `${eco}:${foldName(eco, name)}`;
  if (version === undefined) return { ecosystem: eco, kind: "name", text: base, depth: 0, pkg: "" };
  if (!grammar.version(version)) throw bad(`${JSON.stringify(version)} is not a ${eco} version`);
  return { ecosystem: eco, kind: "version", text: `${base}@${foldVersion(eco, version)}`, depth: 0, pkg: base };
}

/**
 * A set of rules with constant-time lookups, whatever the number of rules:
 * every rule is one entry of a hash set, keyed by its canonical text, and a
 * lookup builds the few texts that could cover a subject.
 */
export class RuleSet {
  private readonly rules = new Set<string>();
  /** The packages that have a version rule, as `<ecosystem>:<name>`. */
  private readonly versioned = new Set<string>();
  /** Segments in the longest prefix rule: no lookup needs to walk further into a name. */
  private maxPrefixDepth = 0;

  static of(rules: Iterable<Rule>): RuleSet {
    const set = new RuleSet();
    for (const r of rules) set.add(r);
    return set;
  }

  /**
   * Parse the bytes of a deny object: UTF-8, one rule per line, "#" starts a
   * comment, blank lines are ignored. Throws on the first invalid line, naming
   * its number, and on more than `maxRules` rules.
   *
   * The object is read line by line straight into the set: no copy of the
   * whole text, no list of lines and no list of rules is built, so the memory
   * taken is that of the set. The work is done in batches with a pause in
   * between; nothing sees the set before it is complete.
   */
  static async fromLines(bytes: Uint8Array, maxRules = Number.POSITIVE_INFINITY): Promise<RuleSet> {
    const set = new RuleSet();
    // The byte order mark some editors write is kept by the decoder and goes away with the other white space.
    const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
    let start = 0;
    for (let n = 1; start < bytes.length; n++) {
      let end = bytes.indexOf(0x0a, start);
      if (end === -1) end = bytes.length;
      if (end > start) {
        let line: string;
        try {
          line = decoder.decode(bytes.subarray(start, end));
        } catch {
          throw new Error(`line ${n}: not valid UTF-8`);
        }
        const hash = line.indexOf("#");
        const entry = (hash === -1 ? line : line.slice(0, hash)).trim();
        if (entry !== "") {
          try {
            set.add(parseRule(entry));
          } catch (e) {
            throw new Error(`line ${n}: ${errMsg(e)}`);
          }
          if (set.size > maxRules) throw new Error(`the object holds more than ${maxRules} rules`);
        }
      }
      start = end + 1;
      if (n % PARSE_BATCH_LINES === 0) await new Promise<void>((resolve) => setImmediate(resolve));
    }
    return set;
  }

  add(rule: Rule): void {
    this.rules.add(rule.text);
    if (rule.kind === "version") this.versioned.add(rule.pkg);
    if (rule.depth > this.maxPrefixDepth) this.maxPrefixDepth = rule.depth;
  }

  /**
   * Whether any version rule names this package. One lookup: a request about
   * a package without version rules pays nothing more for them.
   */
  hasVersionRules(ecosystem: string, name: string): boolean {
    return this.versioned.size > 0 && this.versioned.has(`${ecosystem}:${foldName(ecosystem, name)}`);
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
  /** Why the last reload failed, or null if it worked. A failure that repeats is logged once. */
  private failure: string | null = null;
  private inflight: Promise<boolean> | null = null;
  /** True while a call to the storage backend for the object has not ended, even past its time limit. */
  private reading = false;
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

  hasVersionRules(ecosystem: string, name: string): boolean {
    return this.fixed.hasVersionRules(ecosystem, name) || this.fromObject.hasVersionRules(ecosystem, name);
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
   * stays in force and the failure is counted. It is logged when it is the
   * first or differs from the one before: a failure that repeats every
   * interval is one line, not one line per interval. A call made while a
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
      else if (this.failure !== null) console.log(`[bunten] deny list reload works again (${key})`);
      this.failure = null;
      return true;
    } catch (e) {
      this.opts.metrics.denyReloadFailures.inc({});
      const reason = errMsg(e);
      if (reason !== this.failure) {
        console.error(
          `[bunten] deny list reload failed (${key}): ${reason}; keeping the last list (${this.fromObject.size} rule(s) from the object). ` +
            "This is logged again only when the reason changes; every failed reload is counted",
        );
      }
      this.failure = reason;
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
        // Parsed completely before anything is replaced.
        this.fromObject = await RuleSet.fromLines(bytes, MAX_DENY_RULES);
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
    // A read that passed its time limit was given up, but the call to the
    // backend may still be open. Another one is not put on top of it.
    if (this.reading) throw new Error("the read before this one has not ended");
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
      return readAll(obj.body, obj.size, deadline.signal, late);
    })();
    this.reading = true;
    // If the time limit wins the race, a later failure of the read has nobody left to report to.
    const ended = () => {
      this.reading = false;
    };
    work.then(ended, ended);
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

/**
 * Read a stored object of `size` bytes (at most the size cap) into memory:
 * exactly that many bytes, in one buffer. A body that brings more is given up
 * at once, whatever the backend goes on to send. One that ends early is an
 * error too: it would be applied as a shorter list.
 */
async function readAll(body: StoredObject["body"], size: number, signal: AbortSignal, late: Error): Promise<Uint8Array> {
  const reader = (body instanceof ReadableStream ? body : (body.stream() as ReadableStream<Uint8Array>)).getReader();
  // Cancelling ends a read that is waiting for bytes.
  const stop = () => void reader.cancel().catch(() => {});
  signal.addEventListener("abort", stop, { once: true });
  const out = new Uint8Array(size);
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > size) throw new Error(`the read gave more than the ${size} bytes the backend announced`);
      out.set(value, total);
      total += value.byteLength;
    }
  } catch (e) {
    await reader.cancel().catch(() => {});
    throw e;
  } finally {
    signal.removeEventListener("abort", stop);
  }
  // A cancelled read ends like a complete one: what arrived is not the whole object.
  if (signal.aborted) throw late;
  if (total !== size) throw new Error(`the read gave ${total} of ${size} bytes`);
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
  /**
   * What npm provenance attestations are verified against. Undefined turns the
   * check off.
   */
  provenance?: ProvenanceTrust;
  /** npm name and prefix rules for packages whose versions must have provenance. */
  provenanceRequire: Rule[];
  provenanceMode: PolicyMode;
}

/** An answer the policy gives in place of the route's. */
export interface Verdict {
  status: 403 | 404 | 503;
  message: string;
}

/**
 * The part of the policy the engine asks about an immutable object.
 *
 * `request` stands for one client request (any object that lives as long as
 * the request does). The deny list is looked at up to three times for a
 * request; a decision is counted and logged once.
 */
export interface FillPolicy {
  /**
   * Whether the object's version has to be looked up in the metadata before
   * the object is served, stored or not: true when a deny rule names a version
   * of this package. The file name of an object does not have to show its
   * version, so the rule is checked on the version the metadata gives it.
   */
  needsVersion(ecosystem: string, subject: Subject, request: object): boolean;
  /** The deny list's answer for the version the metadata gives the object: the reason it is refused, or null. */
  checkVersion(ecosystem: string, subject: Subject, release: Release, request: object): string | null;
  /**
   * The metadata did not tell the object's version, for `reason`. Returns why
   * the request is refused (the deny list fails closed), or null where it is
   * not to be refused.
   */
  versionUnknown(ecosystem: string, subject: Subject, reason: string, request: object): string | null;
  /**
   * A second look at the deny list after a fill, before the object goes to a
   * client: a rule may have arrived while the fill was queued or running.
   * `release` is the version the fill's metadata named, if any.
   */
  recheck(ecosystem: string, subject: Subject, release: Release | undefined, request: object): string | null;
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
  /** Whether a version published at `publishedAt` passes the minimum release age. Decides, counts and logs nothing. */
  oldEnough(publishedAt: number | null): boolean;
  /**
   * No publish time could be looked up at all, for `reason` (the metadata
   * could not be fetched). Returns whether the fill has to stop.
   */
  ageUnavailable(ecosystem: string, subject: Subject, release: Release, reason: string): boolean;
  /**
   * Whether the provenance of this version has to be verified before it is
   * filled: true when the check is on and the metadata says the version has a
   * provenance attestation, or a rule requires one. False costs the caller
   * nothing.
   */
  needsProvenance(ecosystem: string, subject: Subject, release: Release): boolean;
  /**
   * Called when {@link needsProvenance} said so, before the object is asked
   * for. `digest` is what the object must hash to. `attestations` is the
   * parsed attestation document of the version, as upstream sent it, or
   * undefined when the metadata names none. Returns the reason the fill is
   * refused, or null.
   */
  checkProvenance(
    ecosystem: string,
    subject: Subject,
    release: Release,
    digest: { algorithm: DigestAlgorithm; digests: readonly string[] },
    attestations: unknown,
  ): string | null;
  /**
   * The attestations the metadata names could not be fetched, for `reason`.
   * Returns whether the fill has to stop.
   */
  provenanceUnavailable(ecosystem: string, subject: Subject, release: Release, reason: string): boolean;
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
  private readonly provenanceRequired: RuleSet;
  private readonly metrics: Metrics;
  private readonly now: () => number;
  private readonly log: LogLimiter;
  /** The requests a deny decision has been counted and logged for: one decision a request, however often the list is looked at. */
  private readonly reported = new WeakSet<object>();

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
    this.provenanceRequired = RuleSet.of(cfg.provenanceRequire);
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
  check(ecosystem: string, subject: Subject | undefined, request: object): Verdict | null {
    if (subject === undefined) return null;
    // Fail closed: with a deny object configured and not read yet, the list
    // is incomplete and nothing that a rule could cover is served.
    if (!this.deny.ready) return { status: 503, message: "service unavailable: the deny list is not loaded yet" };

    const rule = this.deny.match(ecosystem, subject);
    if (rule !== null) {
      const refusal = this.denied(ecosystem, `${subjectText(ecosystem, subject)} is denied by rule ${rule}`, request);
      if (refusal !== null) return { status: 403, message: refusal };
    }
    // 404, not 403: with GOPROXY=<bunten>,direct the go command moves on to the
    // next source only after 404 or 410, and that is what a private module needs.
    if (this.privateNames.match(ecosystem, { name: subject.name }) !== null) {
      this.metrics.policyDecisions.inc({ ecosystem, policy: "private", mode: "enforce" });
      return { status: 404, message: `not found: ${subjectText(ecosystem, { name: subject.name })} is a private name and is not looked up upstream` };
    }
    return null;
  }

  needsVersion(ecosystem: string, subject: Subject, request: object): boolean {
    // A request that a rule has already been reported for is in audit mode
    // (in enforce mode it was refused): there is nothing more to say about it.
    return this.deny.hasVersionRules(ecosystem, subject.name) && !this.reported.has(request);
  }

  checkVersion(ecosystem: string, subject: Subject, release: Release, request: object): string | null {
    const rule = this.deny.matchVersion(ecosystem, subject.name, release.version);
    if (rule === null) return null;
    return this.denied(ecosystem, `${subjectText(ecosystem, { name: subject.name, version: release.version })} is denied by rule ${rule}`, request);
  }

  versionUnknown(ecosystem: string, subject: Subject, reason: string, request: object): string | null {
    const line = `${subjectText(ecosystem, { name: subject.name })} has deny rules for versions, and the version of this file is unknown: ${reason}`;
    if (this.cfg.denyMode === "audit") return this.denied(ecosystem, line, request);
    // Fail closed. Not a decision of the deny list: no rule matched, and the answer is a gateway error.
    this.log.warn(`[bunten] policy: ${line}`);
    return line;
  }

  recheck(ecosystem: string, subject: Subject, release: Release | undefined, request: object): string | null {
    if (this.reported.has(request)) return null;
    let about = subject;
    let rule = this.deny.match(ecosystem, subject);
    if (rule === null && release !== undefined) {
      about = { name: subject.name, version: release.version };
      rule = this.deny.matchVersion(ecosystem, subject.name, release.version);
    }
    if (rule === null) return null;
    return this.denied(ecosystem, `${subjectText(ecosystem, about)} is denied by rule ${rule}`, request);
  }

  /** Count and log a deny decision, once per request. Returns the line if the request is to be refused. */
  private denied(ecosystem: string, line: string, request: object): string | null {
    if (!this.reported.has(request)) {
      this.reported.add(request);
      this.decided(ecosystem, "deny", this.cfg.denyMode, line);
    }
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

  oldEnough(publishedAt: number | null): boolean {
    return this.ageProblem("", publishedAt) === null;
  }

  ageUnavailable(ecosystem: string, subject: Subject, release: Release, reason: string): boolean {
    // Enforce mode fails closed, with the gateway error the caller gives.
    if (this.cfg.minReleaseAgeMode === "enforce") return true;
    // Audit mode never refuses: say what enforce mode would have stopped, and go on.
    const text = subjectText(ecosystem, { name: subject.name, version: release.version });
    this.decided(ecosystem, "min_release_age", "audit", `${text}: release time unavailable (${reason}); the minimum release age is ${formatDuration(this.cfg.minReleaseAgeMs)}`);
    return false;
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

  needsProvenance(ecosystem: string, subject: Subject, release: Release): boolean {
    if (ecosystem !== "npm" || this.cfg.provenance === undefined) return false;
    return release.provenance === true || this.provenanceRequired.match(ecosystem, { name: subject.name }) !== null;
  }

  checkProvenance(
    ecosystem: string,
    subject: Subject,
    release: Release,
    digest: { algorithm: DigestAlgorithm; digests: readonly string[] },
    attestations: unknown,
  ): string | null {
    const trust = this.cfg.provenance;
    if (trust === undefined) return null;
    let problem: string | null;
    if (attestations === undefined) {
      // Asked without a document only when a rule requires provenance.
      const rule = this.provenanceRequired.match(ecosystem, { name: subject.name });
      problem = `the metadata names no provenance attestation${rule === null ? "" : `, and rule ${rule} requires one`}`;
    } else if (digest.algorithm !== "sha512") {
      // A provenance statement names the SHA-512 of the tarball. Every version that has one has that digest in its metadata.
      problem = "the metadata gives no sha512 digest to compare the attestation with";
    } else if (digest.digests.length !== 1) {
      // The fill accepts bytes with any digest the metadata lists. With two, a statement about one would let the other in.
      problem = "the metadata gives more than one sha512 digest";
    } else {
      problem = provenanceProblem(attestations, { name: subject.name, version: release.version, sha512: digest.digests }, trust);
    }
    if (problem === null) return null;
    const line = `${subjectText(ecosystem, { name: subject.name, version: release.version })}: provenance is not verified: ${problem}`;
    this.decided(ecosystem, "provenance", this.cfg.provenanceMode, line);
    return this.cfg.provenanceMode === "enforce" ? line : null;
  }

  provenanceUnavailable(ecosystem: string, subject: Subject, release: Release, reason: string): boolean {
    // Enforce mode fails closed, with the gateway error the caller gives.
    if (this.cfg.provenanceMode === "enforce") return true;
    const text = subjectText(ecosystem, { name: subject.name, version: release.version });
    this.decided(ecosystem, "provenance", "audit", `${text}: provenance is not verified: attestations unavailable (${reason})`);
    return false;
  }

  private decided(ecosystem: string, policy: "deny" | "min_release_age" | "provenance", mode: PolicyMode, line: string): void {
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
    if (this.cfg.provenance !== undefined) {
      const { root, issuers } = this.cfg.provenance;
      parts.push(
        `npm provenance (${this.cfg.provenanceMode}): verified where the metadata names an attestation, required by ${this.provenanceRequired.size} rule(s); ` +
          `trusted root with ${root.authorities.length} certificate authority(ies), ${root.tlogs.size} transparency log(s), ${root.ctlogs.size} certificate transparency log(s); ` +
          `${issuers.length} OIDC issuer(s)`,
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
