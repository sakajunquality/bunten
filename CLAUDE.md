# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What bunten is

bunten is a stateless, read-only, pull-through cache for package registries (npm and Go modules) and, when enabled, GitHub release assets of allowlisted repositories, written in TypeScript for Bun. It is meant to run inside a CI cluster so runners stop re-downloading the same packages through a NAT gateway. A policy layer lets the operator refuse packages: a deny list, a minimum release age for npm, verified provenance for npm, and private names. It has no runtime dependencies; `typescript` and `@types/bun` are the only dev dependencies.

Clients are CI runners that execute untrusted pull-request code, so treat every request as adversarial. `SECURITY.md` states the trust boundaries.

Write all documentation and code comments in English (see `AGENTS.md`).

## Commands

```sh
bun install --frozen-lockfile --ignore-scripts   # always frozen, never run install scripts
bun run check          # typecheck + tests (what CI runs)
bun run typecheck      # tsc --noEmit (strict, noUncheckedIndexedAccess, verbatimModuleSyntax)
bun run test           # bun test --timeout 15000
bun test --timeout 15000 test/engine.test.ts                 # one file
bun test --timeout 15000 test/engine.test.ts -t "pattern"    # one test by name
bun run start          # listen on :8080 with fs storage in ./data
```

Tests use a fake upstream (`fakeUpstream` in `test/helpers.ts`, a `Bun.serve` on an ephemeral port) and fake S3, GCS and credential endpoints. They never touch the real registries, a real cloud or a real credential service. `fakeSigstore` in `test/sigstore.ts` is a Sigstore instance with keys made on the spot (certificate authority, transparency log, certificate transparency log); `test/fixtures/sigstore/` holds copies of real attestations and of the public trusted root, to show that the verifier reads what the real services write. Each test app gets its own spool directory; call `cleanupSpoolDirs` in `afterAll`.

## Architecture

- `src/main.ts` reads the deny object (`app.policy.start()`) and then starts `Bun.serve`; `src/server.ts` filters methods, serves `/healthz` and `/metrics`, routes by path prefix (`/npm/`, `/go/`, `/github/`) to an adapter, and asks the policy before it hands a route to the engine. `src/config.ts` reads `BUNTEN_*` environment variables.
- `src/adapters/{npm,go,github}.ts` each export an adapter: a fixed upstream and a `classify(path, headers)` function that maps a request to a route. A path that matches no pattern is denied. The `github` adapter is off by default and serves only the repositories in `BUNTEN_GITHUB_REPOS`. A route about a package carries a `subject` (name and, where the path shows one, version). Each adapter also exports a `RuleGrammar`: what a policy rule for that ecosystem may name.
- `src/core/engine.ts` turns a route into a response. `src/core/` also holds singleflight, the semaphores, the byte budgets, the byte-bounded LRU, spool-directory handling, metrics and path validation.
- `src/core/policy.ts` holds the rule parser, the rule matcher (`RuleSet`, hash lookups by canonical rule text), the reloading `DenyList` and `Policy`. `Policy.check` is the request-path check (deny, then private), called by the server. The engine asks the rest through `FillPolicy`: `needsVersion`/`checkVersion`/`versionUnknown` before an immutable object is looked up (a version rule, checked on the metadata's version), `recheck` after a fill, `needsProvenance`/`checkProvenance`/`provenanceUnavailable` before the object of a fill is asked for (npm provenance), and `needsReleaseTime`/`checkAge`/`ageUnavailable` when the upstream response of a fill has arrived (minimum release age).
- `src/core/provenance.ts` checks an npm attestation document: every SLSA provenance attestation in it must verify and be about the package, version and SHA-512 digest of the fill. `src/sigstore/` is the verifier it uses, with no dependencies: `der.ts` (strict DER reader), `x509.ts` (certificates, ECDSA only), `trust.ts` (the operator's `trusted_root.json`), `bundle.ts` (DSSE signature, Fulcio chain, embedded SCT, Rekor v1 signed entry timestamp, inclusion proof and checkpoint).
- `src/storage/{memory,fs,s3,gcs}.ts` implement one `Storage` interface (`get`, `putIfAbsent`, optional `presignGet` and `checkCredentials`).
- `src/credentials/{aws,gcp}.ts` obtain short-lived storage credentials without an SDK (IRSA, EKS Pod Identity, IMDSv2; Google ADC including Workload Identity Federation and the metadata server). `refresh.ts` caches and renews them. Tests replace `fetch`, the clock and file reads through `CredentialDeps`; they never contact a real credential service.

### Route classes

- `immutable`: stored write-once in object storage. On a miss the body is streamed to a spool file while it is hashed, checked against the adapter's expected digest (npm tarballs only), put-if-absent into storage, and then served by reading it back from storage.
- `mutable`: kept in a per-process LRU with a short TTL, as upstream sent it (gzip when upstream compresses). An expired copy is revalidated with upstream's ETag; the expired copy is served if upstream fails. With `mutableStore` (on for `s3` and `gcs`) a body that came with an ETag is also written to object storage under `mutableStoreKey(ecosystem, route key, ETag, encoding)`, and a process with no copy sends `HEAD` upstream and reads the body for that ETag from storage (`Engine.fromStore`, `Engine.toStore`).
- `passthrough`: relayed uncached (no route uses it yet).
- `deny`: everything else.

### Policy

- Rules are `<ecosystem>:<name>`, `<ecosystem>:<name>@<version>` or `<ecosystem>:<prefix>/*`. Names are compared in lowercase in every ecosystem (Go names in their unescaped form), npm and Go versions too; GitHub tags as written.
- Deny list: `BUNTEN_DENY` plus the text object `BUNTEN_DENY_OBJECT`, read through `Storage.get` at startup and on a timer. A covered request gets 403 before storage or upstream is touched. A failed reload keeps the last list. The object is parsed line by line into a new `RuleSet` (at most 500,000 rules), in batches that yield to the event loop, and replaces the old set only when complete.
- The deny list is looked at up to three times for a request, and a decision is counted and logged once per request (`Policy` remembers the `Request`):
  1. `Policy.check` in the server, on the name and the version the path shows.
  2. For a route with a digest resolver (npm tarballs), if `RuleSet.hasVersionRules` says the package has a version rule: `Engine.handleImmutable` resolves the digest first, which names the version, and checks the rule on it before storage is read. The resolved digest is passed on to the fill. Unknown version: 502/503 in enforce mode.
  3. `Policy.recheck` when the object has come back from storage, last thing before it is served: on a hit, and after a fill for every request that waited, with the version the metadata named.
- Private names (`BUNTEN_PRIVATE`): 404 before anything else, so that `GOPROXY=<bunten>,direct` falls through. Deny wins over private.
- Minimum release age (`BUNTEN_MIN_RELEASE_AGE`, npm only): checked only when a tarball is filled, in `Engine.openForFill`. The age comes from the `Last-Modified` header of the upstream tarball response, read before a byte of the body is kept. If the header is missing or not an HTTP date, the response is dropped and the route's `releaseTime` resolver reads `time[<version>]` from the full metadata document; then the tarball is asked for again, and a usable `Last-Modified` on that second response has to pass too (`Policy.oldEnough` keeps audit mode from counting twice). The digest always comes from the abbreviated document. The exclusions are asked first. The version is the one the digest resolver matched (`ExpectedDigest.release`).
- Provenance (`BUNTEN_NPM_PROVENANCE=verify`, npm only): checked only when a tarball is filled, in `Engine.checkProvenance`, after the digest is resolved and before the tarball is asked for. The digest resolver says whether the metadata names a provenance attestation (`Release.provenance`); if it does, the route's `attestations` resolver fetches the registry's document through the mutable cache and `Policy.checkProvenance` verifies it against the trusted root file (`BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT`, read at startup) and the allowed OIDC issuers. A version without an attestation passes unless a `BUNTEN_NPM_PROVENANCE_REQUIRE` rule covers the package; then it is refused without a request. Attestations that cannot be fetched: 502/503 in enforce mode.
- `audit` mode (deny, minimum age, provenance) logs and counts and never refuses, also where enforce mode fails closed with 502/503.

### Invariants that shape changes

- The upstream host comes from configuration, never from the request. No client header is forwarded upstream.
- An adapter that sets `redirectHosts` has its upstream redirects followed by the engine one hop at a time, and only to the upstream's own host or a listed host. GitHub needs this because a release download redirects to a separate asset host. npm and Go do not set it and follow any redirect.
- Cache keys are built from validated, normalized route components, never from raw client headers.
- Upstream bytes are stored and served unchanged; metadata is not rewritten. A gzip mutable body is decoded once when it arrives, to see that it is whole and that its decoded size is within the fetch cap; after that it is decoded only as a stream for a client that does not accept gzip (a bounded number at a time, with the weak form of the ETag), and into memory, counted against the mutable fetch budget until the reader releases it, when a resolver has to read it. The client's `Accept-Encoding` is never forwarded and never part of a cache key.
- An immutable object is never overwritten, and a miss is always served from storage, not from the bytes this process fetched. Do not serve from the spool file.
- Storage is write-once for shared mutable copies too, and it never says which version of a document is current: a stored mutable body is read only under the key of the ETag that upstream named in this request. Do not add a "latest" pointer or a stale fallback that reads storage without asking upstream. The write of a mutable body never delays or fails a response.
- Only `GET` and `HEAD` are accepted.
- The request-path policy check runs before anything else is done for a route: no storage read, no upstream request, no cache lookup. For a private name nothing is sent upstream, read, written or cached. No immutable object is read from storage before every deny check that can be made for it has passed; the one upstream request that may come first is the metadata lookup for a version rule.
- The policy sees only validated input: subjects that the adapters build from the same validated components as the key, the version key of upstream metadata only if it passes the adapter's version pattern, and rules that passed the adapter's `RuleGrammar`. An invalid rule is an error, never skipped. Only such validated text goes into policy log lines and response bodies.
- An attestation document and everything in it is untrusted upstream input. A reason the verifier gives is a fixed text of the code: nothing from a bundle, a certificate or a statement goes into a log line or a response body. The trust anchors come only from the operator's file, never from a bundle (the certificate chain a bundle brings is ignored) and never from the network.
- The policy fails closed in enforce mode: an attestation that the metadata names and that cannot be fetched or does not verify stops the fill, an unknown publish time is too young, a version that the metadata cannot tell is refused when the package has version rules, a failed or partial reload changes nothing, a deny object that vanished keeps the last list, and a configured deny object that was never read means 503.
- Memory for the deny list is bounded by a byte cap on the object and a cap on the number of rules, and no second read of the object is started while one is still open.
- The deny object's key must not start with an adapter's name or with `mutable/`, so that no client request can produce it. bunten never writes the object.
- A policy refusal is not negatively cached, and a refused fill spools and stores nothing. An upstream response is not held open while metadata is fetched for the policy: its body could pile up in memory.
- Storage credentials never appear in logs or error messages, and reach a client only as a presigned URL in `redirect` serve mode. Requests for credentials refuse redirects. An endpoint that credential material is sent to must be https (or loopback).
- Memory per immutable fill stays bounded regardless of object size, and all spool files together stay within a disk budget. Mutable fetches are held in memory and bounded by a size cap, a concurrency limit and a shared byte budget. A budget is reserved before bytes are written or kept, and given back when they are gone.

When behavior or configuration changes, update `README.md` (it holds the configuration reference and the "Not implemented yet" list) and, if a trust boundary moves, `SECURITY.md`.

## CI and dependencies

`.github/workflows/ci.yml` runs `bun run check` on Linux, and on macOS too for `main` and tags (a pull request does not wait for a macOS runner, and macOS is not a required check), and builds and starts the container image. `.github/workflows/security.yml` runs `bun audit` and scans the container, and on its schedule verifies the build provenance of the newest published image with `gh attestation verify`. `.github/workflows/container.yml` runs on a `v*` tag that matches `package.json`'s version and is on `main` (or manually from `main` for an existing tag, which is how a tag is published after a workflow fix): it builds and starts each platform on a runner of that platform, merges the per-platform layouts with `bunko merge-layouts`, pushes the index by digest, attests it, and only then adds the version tag in `ghcr.io`. It never replaces a published tag and publishes no `latest`. Actions are pinned by commit SHA, dev dependencies by exact version, and the container base by digest; Dependabot proposes updates for the first two. The base digest in `package.json` is updated by hand.

`examples/kubernetes/` holds example manifests that the README's "Running on Kubernetes" section describes. They name an image version: raise it in the release change, together with `package.json`. Validate them after a change (`kubeconform -strict`).

## Container image

There is no Dockerfile. The `bunko` key in `package.json` describes the image and [bunko](https://github.com/sakajunquality/bunko) builds it: compile mode with `build.aot`, which compiles bunten ahead of time into one executable (`/app/bunko-app`) on a distroless `nonroot` base. Consequences:

- Ahead-of-time compilation cannot cross-compile, so every workflow builds a platform on a runner of that platform. The bunko version must be the same in every job of the publish workflow.
- bunko has no `RUN`. The image cannot create directories, so its defaults must be writable in the base as uid 65532: `/home/nonroot/data` for `fs` storage and `/tmp/bunten-spool` for the spool.
- `build.aotWarnings` is `error`: a compiler warning fails the build. Bun documents behavior differences for ahead-of-time executables (interpreted `eval`, read-only built-ins); the tests run under the JIT, so start the image when changing code that could be affected.
- The Bun version is pinned three times and must stay equal: `packageManager` in `package.json`, `bun-version` in the workflows, and the runtime bunko embeds.
