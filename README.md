# bunten

**bunten** (分店, "branch shop", + Bun) is a stateless, read-only, pull-through
cache for package registries. Run it inside your CI cluster, in front of the
public registries, so CI runners stop re-downloading the same packages through
a NAT gateway.

Supported ecosystems:

| Prefix     | Upstream (fixed per adapter)  | Clients            |
| ---------- | ----------------------------- | ------------------ |
| `/npm/`    | `https://registry.npmjs.org`  | npm, pnpm, Bun     |
| `/go/`     | `https://proxy.golang.org`    | `go` (GOPROXY)     |
| `/github/` | `https://github.com`          | anything that downloads a release asset by URL, such as `setup-bun` |

`/github/` is off by default and serves release assets only for the
repositories you list. See [GitHub Releases](#github-releases).

It can also refuse packages: a deny list that covers objects already cached, a
minimum release age for npm versions, verification of npm provenance
attestations, and private names that are never looked up upstream. See
[Policy](#policy).

It runs on Bun with TypeScript and has no runtime dependencies.

> Status: early. It has been tried on an EKS cluster with S3 storage. See
> [Not implemented yet](#not-implemented-yet) for what is missing and what has
> not run against a real cloud.

## How it works

Each ecosystem is a small adapter (`src/adapters/*.ts`). It sorts every request
path into one of four classes. Any path it does not recognise is denied.

| Class         | Behaviour |
| ------------- | --------- |
| `immutable`   | Stored once in object storage and never overwritten. After that the object never goes upstream again. |
| `mutable`     | Kept in a per-process, byte-bounded in-memory LRU with a short TTL (default 5 min). An expired copy is checked against upstream with its ETag and fetched again only if it changed. If upstream fails, bunten serves the expired copy (stale-if-error). With S3 or Cloud Storage the body is also [kept in object storage](#shared-mutable-copies), so a new pod does not fetch it again (unless `BUNTEN_MUTABLE_STORE=off`). |
| `passthrough` | Relayed and not cached. No route uses it yet. |
| `deny`        | Returns 404. Only `GET` and `HEAD` are allowed anywhere; other methods get 405. |

Other behaviour:

- **Bytes are kept as sent.** Responses are stored and returned exactly as
  upstream sent them. Metadata is not rewritten.
- **Write-once storage.** Storage has a `putIfAbsent` operation. Concurrent
  misses for the same key in one process share a single upstream fetch
  (singleflight). Across pods, write-once storage makes duplicate fetches
  harmless.
- **Conditional requests from clients.** bunten answers `If-None-Match` itself
  with 304. For `immutable` objects the ETag is derived from the storage key,
  because the bytes under a key never change. For `mutable` responses it is
  upstream's ETag, or a hash of the stored bytes if upstream sent none. A
  document that is held as gzip and sent decoded carries the weak form of
  that ETag (`W/"..."`), because it is the same document in other bytes.
- **Revalidation toward upstream.** When a `mutable` copy has expired and came
  with an ETag, bunten sends that ETag upstream as `If-None-Match`. A 304
  keeps the copy for another TTL and transfers no body; the response carries
  `x-bunten-cache: REVALIDATED`. A 304 that names another ETag confirms
  nothing, and the document is fetched in full. `Last-Modified` and
  `Cache-Control` of a 304 replace those of the copy. A copy without an ETag
  is fetched again in full.
- **Shared mutable copies.** With S3 or Cloud Storage, a pod that holds no
  copy of a document asks upstream with `HEAD` which ETag is current and
  takes the body from object storage if another pod has stored it. See
  [Shared mutable copies](#shared-mutable-copies).
- **Negative caching.** Upstream 404/410 answers can be cached for a short
  time. This is on by default for Go (1 min), because `GOPROXY=<bunten>,direct`
  makes repeated misses common, and for GitHub release assets (1 min).
- **npm tarballs are checked before they are stored.** Before downloading,
  bunten finds the version in the package metadata whose `dist.tarball` URL
  path equals the requested path. If none matches, it refreshes the metadata
  once and tries again. It takes the expected digest from that version's
  `dist.integrity` (SRI; the strongest of sha512/384/256/1 that is present). It
  falls back to the legacy hex `dist.shasum` only when there is no `integrity`.
  The download is hashed as it streams in. If no version matches or the hash
  differs, nothing is stored and the client gets 502. Go modules are not
  checked on ingest; the `go` command checks them against `go.sum` and the
  checksum database.
- **GitHub release assets are not checked, and the first copy is kept.** A
  release download carries no digest, so bunten stores what it receives. A
  maintainer can replace an asset under the same name; bunten keeps serving
  the copy it stored first. Verify the download in the client when the project
  publishes checksums or signatures.
- **The policy is asked first.** Before bunten reads storage or contacts
  upstream for a request, it checks the package name and version against the
  deny list and the private names. For an npm tarball of a package that has
  deny rules for versions, it first asks the registry metadata which version
  the file belongs to. After a fill, the deny list is looked at once more
  before the object is served. See [Policy](#policy).

### How an immutable miss works

1. **Singleflight per key.** Concurrent requests for the same key wait for one
   leader and use no fill slot.
2. **A fill slot.** The leader takes a slot from a global semaphore
   (`BUNTEN_MAX_CONCURRENT_FILLS`). If `BUNTEN_FILL_QUEUE` requests are already
   waiting, it answers `503` with `Retry-After: 1`. If every client that asked
   for the key has disconnected by the time a slot is free, nothing is
   downloaded. A download that has started is always finished and stored.
3. **Expected digest.** For npm tarballs, the digest is resolved from metadata
   before anything is downloaded. The same metadata entry names the version
   the tarball belongs to.
4. **Provenance.** If the check is on and the metadata names a provenance
   attestation for the version (or a rule requires one), the attestation is
   fetched and verified before the tarball is asked for. A version that
   fails ends the fill with `403`. See [Provenance](#provenance).
5. **Minimum release age.** If one is set, it is checked when the upstream
   response for an npm tarball arrives, on its `Last-Modified` header. A
   version that is too young ends the fill with `403`. The body is not read
   and nothing is stored.
6. **Spool to disk.** The upstream body is streamed to a temp file in
   `BUNTEN_SPOOL_DIR` and hashed on the way. Memory use per fill is one chunk.
   A body over `BUNTEN_MAX_OBJECT_BYTES` is aborted. All spool files together
   stay within `BUNTEN_SPOOL_MAX_BYTES`; a fill that does not fit answers `503`
   with `Retry-After: 1`.
7. **Store.** If the digest matches, the spool file is `putIfAbsent`-ed into
   storage. The spool file is always deleted afterwards. If the storage write
   fails, the client gets 502; bunten never serves from the spool.
8. **Serve from storage.** Every waiting request reads the object back from
   storage. If another pod won the put race, they get the winner's bytes. If
   the object is gone on read-back, the client gets 502. Before that, each
   waiting request is checked against the deny list once more: a rule that
   arrived during the fill answers `403`, and the object stays stored.

The client waits for the full download and check before the first byte
arrives. The spool files of a running bunten use at most
`BUNTEN_SPOOL_MAX_BYTES` (2GiB by default). Not counted: files left by a run
that crashed, until they are deleted, and other processes that share the
directory. With the `fs` backend the copy into storage is written next to the
stored objects, outside that budget. Give the spool its own size-limited volume. At startup
bunten deletes leftover spool files from a crashed run: only regular files
named `<uuid>.part` that are more than an hour old, nothing else in the
directory.

Mutable responses are fetched into memory, capped by
`BUNTEN_MUTABLE_MAX_FETCH_BYTES`. They are fetched and kept as gzip when
upstream compresses (see [Content-encoding](#content-encoding)), and every
size limit for mutable responses counts the bytes as stored. When upstream
sends a usable Content-Length,
the body goes into a single preallocated buffer. Concurrent fetches are limited
by `BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES` with a queue of
`BUNTEN_MUTABLE_FETCH_QUEUE`. When the queue is full, bunten serves a stale
copy if it has one, and otherwise answers 503. The bodies being fetched at one
time also share a byte budget, `BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` (512MiB by
default), with the same answer when it is full. A body without a usable
Content-Length counts twice, because it is held as chunks and as the joined
copy. A request whose client has
disconnected while it waited is not fetched. The two budgets cover fetching
and the cache. They do not cover responses on their way to clients: a body
being sent, cached or not, stays in memory until its client has received it,
and neither their number nor that time is limited.

### Shared mutable copies

The in-memory LRU belongs to one process. Without more, every new pod fetches
every package document again, and an install of a few hundred packages moves
more bytes through the NAT gateway than the tarballs it saved. So a mutable
body that came with an ETag is also written to object storage, and other pods
read it from there.

| A request finds | What happens | `x-bunten-cache` |
| --------------- | ------------ | ---------------- |
| A fresh copy in the LRU | Served from memory | `HIT` |
| An expired copy in the LRU | `GET` with `If-None-Match`; a 304 keeps the copy | `REVALIDATED` |
| No copy, and the current body is in storage | `HEAD` upstream for the ETag, then the body is read from storage | `STORED` |
| No copy, and nothing stored for the current ETag | `HEAD`, then `GET` upstream; the body is written to storage | `MISS` |

- **Upstream decides what is current.** Storage is never asked "what is the
  latest": the key is made from the route key, upstream's ETag and the
  encoding (`mutable/<ecosystem>/<sha256>`), so a body is found only for the
  ETag upstream has just named. A pod with no copy still contacts upstream
  once per document, for a `HEAD` that carries no body.
- **Storage stays write-once.** A new version of a document has a new ETag
  and so a new key. Nothing is overwritten and there is no pointer to update,
  which is why the same `putIfAbsent` works on every backend. Old versions
  stay in the bucket: give the prefix `mutable/` a lifecycle rule that
  expires objects after some days.
- **The write does not delay the response.** It starts after the request
  has gone on with its response, and its bytes are counted in
  `BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` until it ends. All writes together
  hold at most half of that budget, so with a budget near its minimum (twice
  `BUNTEN_MUTABLE_MAX_FETCH_BYTES`) a large fetch can get 503 while writes
  are under way. With no room there, or with 64 writes
  already under way, the write is skipped; a failed write is
  logged and counted in `bunten_storage_errors_total`. The next pod that
  fetches the document writes it.
- **A stored body is checked like a fetched one.** It must have exactly the
  size storage announced, at most `BUNTEN_MUTABLE_MAX_FETCH_BYTES`, and it
  is read into the mutable fetch budget. A gzip body is decoded once to see
  that it is whole and within the same limit. The lookup and the read
  together have the time of `BUNTEN_UPSTREAM_TIMEOUT`; while 16 lookups that
  ran out of time have still not ended, storage is not asked. A body that
  fails any of this is not served; the document is fetched from upstream, and the
  failure is logged and counted.
- **It needs an upstream that answers `HEAD` with an ETag.** The npm
  registry does. `proxy.golang.org` sends no ETag, so Go version lists are
  not shared (they are a few hundred bytes). If the `HEAD` is answered with
  anything but 200 and an ETag, bunten sends the `GET` it would have sent
  without the store.
- **Off for `fs` and `memory` by default.** There a second process does not
  see the copies, and the `HEAD` would be an extra request for nothing.
  `BUNTEN_MUTABLE_STORE=on` turns it on anyway, for example for an `fs`
  directory on a volume that survives a restart.

### Route tables

**npm** (path after `/npm`)

| Path | Class |
| ---- | ----- |
| `/<name>/-/<file>.tgz`, `/@scope/<name>/-/<file>.tgz` | immutable, integrity verified |
| `/<name>`, `/@scope/<name>`, `/@scope%2f<name>` | mutable. Two variants chosen from `Accept`: abbreviated (`application/vnd.npm.install-v1+json`) or full JSON |
| `/<name>/<version-or-tag>` | mutable |
| `/-/npm/v1/attestations/<spec>`, `/-/npm/v1/keys` | mutable |
| anything else (publish, login, audit, search, …) | deny |

**Go** (path after `/go`; module paths keep their `!x` case escapes)

| Path | Class |
| ---- | ----- |
| `/<module>/@v/<version>.info\|.mod\|.zip` | immutable if `<version>` is canonical semver (`vX.Y.Z[-pre][+incompatible]`, which includes pseudo-versions); otherwise (branch, commit hash) mutable |
| `/<module>/@v/list`, `/<module>/@latest` | mutable |
| `/sumdb/...` | 404. The `go` command then talks to the checksum database directly |
| anything else | deny |

**GitHub Releases** (path after `/github`; the same path as on `github.com`)

| Path | Class |
| ---- | ----- |
| `/<owner>/<repo>/releases/download/<tag>/<asset>` | immutable, if `<owner>/<repo>` is in `BUNTEN_GITHUB_REPOS`; not verified |
| anything else (`/releases/latest/download/...`, source archives, other repositories, …) | deny |

Owner and repository names are matched without regard to case, as on GitHub,
and all spellings share one stored object. Tag and asset names keep their case.

### Content-encoding

The client's `Accept-Encoding` is never forwarded, and the cache key never
depends on it. bunten chooses what it asks upstream for:

- **Immutable objects** (tarballs, module zips, release assets) are fetched
  with `Accept-Encoding: identity`, stored and served as they are. They are
  compressed formats already.
- **Mutable responses** (package documents, version lists) are fetched with
  `Accept-Encoding: gzip` and kept exactly as upstream sent them, compressed.
  An npm package document is several megabytes of JSON and about a tenth of
  that as gzip: `next` is 26 MB against 2 MB in the short install form. That
  is what crosses the NAT gateway, and what the memory cache has to hold.

A gzip body is decoded once when it arrives, and the output is thrown away.
This shows that it is a whole gzip stream and how large it is decoded. A body
that does not decode, or decodes to more than
`BUNTEN_MUTABLE_MAX_FETCH_BYTES`, is an upstream error (502) and is not
cached: a few kilobytes of gzip can decode to gigabytes.

A mutable response that is held as gzip is served in one of two ways:

- A client that accepts gzip (npm, pnpm, Bun and the go command all do) gets
  the stored bytes with `Content-Encoding: gzip`.
- For any other client the body is decoded as it is sent, a piece at a time,
  so no decoded copy of the document is held. At most 8 such responses are
  being sent at one time; a ninth request is answered `503` with
  `Retry-After`. This path is for a request made by hand, not for a package
  manager.

Every mutable response carries `Vary: Accept, Accept-Encoding`: what is sent
depends on the client's `Accept-Encoding`, and for an npm package document on
its `Accept`. If upstream answers without compression, the response is stored
and served uncompressed; bunten does not compress by itself. An encoding
other than gzip was not asked for and is treated as an upstream error.

To check an npm tarball, bunten has to read the package document, so it
decodes it in memory. The decoded bytes are taken from
`BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` until the document has been parsed, and a
request that finds no room there is answered `503`. The string and the
objects the parser makes are not counted; at most
`BUNTEN_MAX_CONCURRENT_FILLS` documents are being parsed at one time.

## Usage

```sh
bun run src/main.ts          # listens on :8080, fs storage in ./data
```

**Container image**

Each release is published to GitHub Container Registry for `linux/amd64` and
`linux/arm64` as `ghcr.io/sakajunquality/bunten:vX.Y.Z`. There is no `latest`
tag, and a published version tag is never replaced.

```sh
docker run --rm -p 8080:8080 -v bunten-data:/home/nonroot ghcr.io/sakajunquality/bunten:vX.Y.Z
```

The image is built with [bunko](https://github.com/sakajunquality/bunko), not
from a Dockerfile. bunten is compiled ahead of time (Bun's experimental `--aot`)
into one executable on a `gcr.io/distroless/base-nossl-debian13` base, so the
image has no shell, no package manager and no separate `bun` command.

- It runs as the distroless `nonroot` user, `65532:65532`.
- `fs` storage writes to `/home/nonroot/data`. With Docker, mount a named
  volume at `/home/nonroot`: a volume mounted at a path the image does not have
  is owned by root. In Kubernetes, mount a volume anywhere, set `fsGroup: 65532`
  and point `BUNTEN_FS_ROOT` at it.
- Downloads are spooled in `/tmp/bunten-spool`. With a read-only root
  filesystem, mount an `emptyDir` or tmpfs at `/tmp`.

Images up to `v0.1.0` were built from a Dockerfile on Alpine: they run as uid
1000 and use `/data` and `/spool`. Do not reuse a volume from those images: it
is owned by uid 1000, so the new image cannot write to it and cache fills
answer `502`. Start with a new, empty volume; the cache refills from upstream.

Every image carries a build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/sakajunquality/bunten:vX.Y.Z \
  --repo sakajunquality/bunten \
  --signer-workflow sakajunquality/bunten/.github/workflows/container.yml
```

**pnpm / npm**

```sh
export npm_config_registry=http://bunten.ci.svc:8080/npm/
pnpm install
```

> **Important:** bunten does not rewrite metadata, so the `dist.tarball` URLs
> it serves still point at `https://registry.npmjs.org`. Whether tarballs then
> come through bunten depends on the client:
>
> - **npm v9+** replaces the `registry.npmjs.org` host with the configured
>   registry (`replace-registry-host=npmjs`, the default). Tarballs come
>   through bunten. Tested with npm 11.7.
> - **pnpm with a lockfile** that records no tarball URLs (the normal case for
>   registry packages) builds tarball URLs from the configured registry.
>   Tarballs come through bunten. Tested with pnpm 10.1 and
>   `--frozen-lockfile`.
> - **pnpm without a lockfile** uses `dist.tarball` as served, so tarballs go
>   straight to `registry.npmjs.org` and only metadata comes through bunten.
>   pnpm then records those URLs in the lockfile it writes. Seen with pnpm
>   10.1.
> - **Bun with a lockfile** builds tarball URLs from the configured registry.
>   Tarballs come through bunten. Tested with Bun 1.5.0 and
>   `--frozen-lockfile`.
> - **Bun resolving a package that is not in the lockfile** (no lockfile,
>   `bun add`, `bunx`) uses `dist.tarball` as served, so that tarball goes
>   straight to `registry.npmjs.org`. `bun.lock` records no registry URL
>   either way, so a lockfile written through bunten works without it. Seen
>   with Bun 1.5.0.

**Bun**

```sh
export BUN_CONFIG_REGISTRY=http://bunten.ci.svc:8080/npm/
bun install --frozen-lockfile
```

Bun uses the npm adapter; there is no separate prefix. `npm_config_registry`,
`registry` in `.npmrc` and `[install] registry` in `bunfig.toml` work as well.
Tested with Bun 1.5.0:

- `bun update`, `bun outdated`, `bun info` and `minimumReleaseAge` work. For
  `minimumReleaseAge` Bun asks for the full metadata, which bunten serves.
- `bun audit` fails with 405: it sends a `POST`, and bunten accepts only `GET`
  and `HEAD`. Run it without the bunten registry setting.
- `bun build --compile --target=<other platform>` downloads the target runtime
  without using the configured registry. To fetch it through bunten, set
  `BUN_COMPILE_TARGET_TARBALL_URL`, for example to
  `http://bunten.ci.svc:8080/npm/@oven/bun-linux-x64/-/bun-linux-x64-1.5.0.tgz`.
  bunten verifies it like any other tarball.
- `setup-bun` downloads Bun from GitHub Releases, not from the npm registry.
  See [GitHub Releases](#github-releases).

**Go**

```sh
export GOPROXY=http://bunten.ci.svc:8080/go,direct
# GOSUMDB is left at its default; bunten does not proxy /sumdb/.
go mod download
```

**Docker**

```sh
docker run -p 8080:8080 -v bunten-data:/home/nonroot ghcr.io/sakajunquality/bunten:vX.Y.Z
```

**Endpoints:** `/healthz` returns `ok`. `/metrics` serves Prometheus text with
these counters and gauges:

- `bunten_requests_total{ecosystem,class,status}`
- `bunten_cache_results_total{ecosystem,class,result=hit|miss|revalidated|stored|stale|negative}`:
  `revalidated` is an expired mutable copy that upstream confirmed with a 304;
  `stored` is a mutable body read from object storage for the ETag upstream named
- `bunten_upstream_errors_total{ecosystem}`
- `bunten_integrity_failures_total{ecosystem}`
- `bunten_bytes_served_total{ecosystem,class}`
- `bunten_storage_errors_total{ecosystem}`: failed writes of verified
  objects, and failed reads and writes of shared mutable copies
- `bunten_overload_rejections_total{ecosystem,class}`: requests answered 503
  because a fetch queue or a byte budget was full
- `bunten_policy_decisions_total{ecosystem,policy=deny|min_release_age|provenance|private,mode=enforce|audit}`:
  refusals (`enforce`) and would-be refusals (`audit`). A decision of the deny
  list or the private names is counted once per request. A decision of the
  minimum release age or of the provenance check is counted once per fill,
  however many requests wait for it
- `bunten_deny_reload_failures_total`: reloads of the deny object that failed
- `bunten_deny_rules{source=config|object}` (gauge): deny rules in force
- `bunten_deny_last_load_timestamp_seconds` (gauge): when the deny object was
  last read successfully. Absent when no deny object is configured

A policy refusal is counted in `bunten_requests_total` under the class of the
route that was asked for, with status 403 or 404.

### GitHub Releases

The adapter is off by default. Enable it and list the repositories it may
serve, in the environment bunten starts with:

```sh
export BUNTEN_ADAPTERS=npm,go,github
export BUNTEN_GITHUB_REPOS=oven-sh/bun,BurntSushi/ripgrep
bun run src/main.ts
```

A client then downloads from bunten by replacing `https://github.com` with the
bunten URL and the `/github` prefix:

```
https://github.com/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip
http://bunten.ci.svc:8080/github/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip
```

There is no setting that redirects every tool at once; each tool needs its own
download URL option. For example, `setup-bun` (tested with v2.2.0 and no other
network access):

```yaml
- uses: oven-sh/setup-bun@v2
  with:
    bun-download-url: http://bunten.ci.svc:8080/github/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip
```

With `bun-download-url`, `setup-bun` does not resolve a version itself, so the
URL must name the exact release and platform.

- **Only listed repositories.** A request for any other repository is denied
  without an upstream request. Entries are exact `owner/repo` names; there are
  no wildcards.
- **Assets are not verified.** See [How it works](#how-it-works). To drop a
  stored asset, delete its object (`github/<owner>/<repo>/<tag>/<asset>`, owner
  and repository in lowercase) from storage.
- **Redirects are limited.** GitHub answers a download with a redirect to its
  asset host. bunten follows a redirect only to `github.com` itself or to a
  host in `BUNTEN_GITHUB_REDIRECT_HOSTS`, and otherwise answers 502. If GitHub
  starts using another asset host, add it there.
- **Public repositories only.** bunten sends no credentials, so assets of
  private repositories answer 404.
- **Not served:** `/releases/latest/download/...`, source archives
  (`/archive/...`), tags that need percent-encoding in the URL, such as tags
  that contain `/` or `@`, and tag or asset names longer than 100 characters.
- **Large assets.** The whole download must finish within
  `BUNTEN_UPSTREAM_TIMEOUT` and fit in `BUNTEN_MAX_OBJECT_BYTES`.

## Running on Kubernetes

[`examples/kubernetes/bunten.yaml`](examples/kubernetes/bunten.yaml) is a
Deployment with S3 storage to start from: a service account, two replicas, a
Service, a PodDisruptionBudget and a NetworkPolicy.
[`examples/kubernetes/runner-egress.yaml`](examples/kubernetes/runner-egress.yaml)
is the egress policy for the runner pods. Both pass schema validation, and the
image starts with the security context they set. They have not been applied to
a cluster as they are: read them before you use them.

**The pod**

- **Read-only root filesystem.** The only path bunten writes is the spool
  directory, `/tmp/bunten-spool`. Mount an `emptyDir` at `/tmp` and give it at
  least `BUNTEN_SPOOL_MAX_BYTES` (default `2GiB`). With `fs` storage, mount a
  volume for `BUNTEN_FS_ROOT` as well.
- **No key in the cluster.** With `s3` or `gcs` storage the credentials come
  from the pod's service account. See [Credentials](#credentials) for what
  each platform needs and which permissions the role must have.
- **Memory.** bunten holds the metadata cache (`BUNTEN_MUTABLE_CACHE_BYTES`,
  `256MiB`) and the metadata being fetched
  (`BUNTEN_MUTABLE_FETCH_BUDGET_BYTES`, `512MiB`) in memory, besides the
  runtime. Tarballs go to the spool on disk, not to memory. The example asks
  for `1Gi` and limits at `2Gi`; that is a starting point, not a measurement.
- **Replicas.** bunten keeps no state of its own, so any number of replicas
  can run behind one Service. The metadata cache is per pod: each replica
  fetches a package document once per `BUNTEN_MUTABLE_TTL`, and a new pod
  starts with an empty one. Two pods that fill the same object at the same
  time both download it; one stores it, and both serve what is stored.
- **A Service named `bunten`.** Kubernetes then sets `BUNTEN_PORT` to an
  address in every pod of the namespace. Since `v0.3.0` bunten ignores that
  value with a warning; `enableServiceLinks: false` avoids the warning.
- **Probes.** `/healthz` answers `ok` as soon as bunten listens. It does not
  look at storage or upstream.

**The network**

bunten has no authentication. Whoever reaches its port can read through it,
and it is the NetworkPolicy that says who that is.

- **Into bunten:** the runner pods, and whatever scrapes `/metrics`.
- **Out of bunten:** DNS, and https to the registries, the bucket and the
  token service of your cloud. A credential service that is reached by
  address needs its own rule: the EKS Pod Identity agent, the instance
  metadata service or the GKE metadata server.
- **Out of the runners:** this is what makes the [policy](#policy) binding. A
  runner that can reach a registry directly is not bound by the deny list or
  the minimum release age, and pnpm and Bun without a lockfile go there on
  their own (see [Usage](#usage)). Allow the runners to reach bunten and what
  else they need, and not the public registries.
- A NetworkPolicy matches addresses, not host names. To allow a runner to
  reach its Git host and nothing else on the internet, use the host name rules
  of your CNI or an egress proxy.
- With `BUNTEN_SERVE_MODE=redirect` the runners download stored objects from
  S3 themselves, so they need a way to the bucket as well.

**The runners**

Point the package managers at the Service, for example in the runner pod's
environment:

```yaml
env:
  - name: npm_config_registry          # npm and pnpm
    value: http://bunten.ci.svc:8080/npm/
  - name: BUN_CONFIG_REGISTRY          # Bun
    value: http://bunten.ci.svc:8080/npm/
  - name: GOPROXY                      # go
    value: http://bunten.ci.svc:8080/go,direct
```

Without `,direct`, a module that bunten answers 404 for (a
[private name](#private-names), or a module the proxy does not have) fails
instead of being fetched from its own host.

## Policy

The policy lets an operator stop a package that upstream still serves, or that
bunten has already cached. It has four parts. Each is off until it is
configured.

| Part | What it stops | Answer |
| ---- | ------------- | ------ |
| [Deny list](#deny-list) | A package, or one version of it. This includes objects already in storage | `403` |
| [Minimum release age](#minimum-release-age) (npm only) | A version that was published less than a set time ago | `403` |
| [Provenance](#provenance) (npm only) | A version whose provenance attestation does not verify, or that has none where you require one | `403` |
| [Private names](#private-names) | Names that must never be looked up on a public registry | `404` |

Every decision is made on the package name and version that the adapter has
validated, never on the raw request.

### Rules

One rule is `<ecosystem>:<name>` or `<ecosystem>:<name>@<version>`. The
ecosystem is `npm`, `go` or `github`.

| Rule | Covers |
| ---- | ------ |
| `npm:left-pad` | Every route of the package: metadata, version documents, tarballs, attestations |
| `npm:left-pad@1.3.0` | That version: its tarball, its version document and its attestation |
| `npm:@acme/tool@1.2.3` | The same for a scoped package. The first `@` is part of the name |
| `npm:@acme/*` | Every package in the scope `@acme` |
| `go:github.com/pkg/errors` | Every route of the module, `@v/list` and `@latest` included |
| `go:github.com/pkg/errors@v0.9.1` | `v0.9.1.info`, `v0.9.1.mod` and `v0.9.1.zip` |
| `go:corp.example.com/*` | Every module path that starts with `corp.example.com/` |
| `github:oven-sh/bun@bun-v1.5.0` | The assets of that release |
| `github:oven-sh/*` | Every repository of that owner |

- **Names.** A name is exact, or a prefix written `<prefix>/*`. A prefix rule
  covers every name that starts with `<prefix>/`. So `npm:@acme/*` does not
  cover `@acme-evil/x`, and `go:corp.example.com/*` does not cover
  `corp.example.com.evil/x`. It does not cover a module named
  `corp.example.com` itself either; add `go:corp.example.com` for that. A
  prefix rule cannot have a version. For npm the only prefix is a scope.
- **Versions.** A version is one exact version. There are no ranges. For npm
  it is a full version such as `1.2.3` or `1.2.3-rc.1`. For Go it is a
  canonical version as the `go` command writes it, such as `v1.2.3`,
  `v2.0.0+incompatible` or a pseudo-version. For GitHub it is the release tag.
- **Case.** Names are compared without regard to case, and so are npm and Go
  versions. This can also block a second package whose name differs only in
  case. Go rules are written in the unescaped form (`github.com/Azure/...`,
  not `!azure`). A Go module path is case-sensitive, but a host that is not
  makes the module proxy serve one repository under several spellings
  (`proxy.golang.org` serves `github.com/pkg/errors` as
  `github.com/Pkg/errors` too), so a rule covers every spelling. GitHub
  release tags are case-sensitive.
- **Go module paths are exact.** `go:example.com/mod` does not cover
  `example.com/mod/v2`, which is another module. Add a rule for each major
  version, or the prefix rule `go:example.com/mod/*`.
- **An invalid rule is an error, never a skipped rule.** In an environment
  variable it stops startup. In the deny object it stops startup, or on a
  reload keeps the previous list.
- **Metadata is not changed.** With a version rule the package listing still
  names the denied version, because bunten never rewrites metadata. A request
  by dist-tag, such as `/left-pad/latest`, is served as well. A client that
  resolves to the denied version fails when it asks for the files.

### Deny list

The deny list is the stop switch. A request that a rule covers is answered
`403` before bunten reads storage or contacts upstream. So it also covers
objects that are already cached and conditional requests (`If-None-Match`),
and a denied package is never asked for upstream.

Rules come from two places, and both are in force together:

- `BUNTEN_DENY`: comma-separated rules, fixed at startup.
- `BUNTEN_DENY_OBJECT`: the storage key of a text object, for example
  `policy/deny.txt`. bunten reads it at startup and again every
  `BUNTEN_DENY_REFRESH` (default `1m`). A rule added there takes effect without
  a restart.

**Writing the deny object.** It is UTF-8 text with one rule per line. `#`
starts a comment and blank lines are ignored. It may be at most 16MiB and
hold at most 500,000 rules. The limits bound memory: in a measurement with Bun
1.5.0, a rule grew the process by 250 to 550 bytes, depending on its kind (a
version rule for a scoped package costs the most). So a list of 500,000 rules
takes 120 to 270MB. While a changed list is read, the old one and the new one
are both in memory. A list of a few thousand rules takes a few megabytes.

```
# policy/deny.txt
npm:event-stream@3.3.6        # one version
npm:some-typosquat            # a whole package
go:example.com/compromised/*
github:example/tool@v1.2.3
```

You write the object to the bucket with your own tools; bunten only reads it.
It lives in the same storage as the cache, under the same prefix:

```sh
aws s3 cp deny.txt s3://my-bucket/policy/deny.txt        # with BUNTEN_S3_PREFIX=bunten/: s3://my-bucket/bunten/policy/deny.txt
gcloud storage cp deny.txt gs://my-bucket/policy/deny.txt
```

With `fs` storage it is the file `<BUNTEN_FS_ROOT>/policy/deny.txt`. Use a
lowercase key there: the `fs` backend escapes uppercase letters in file names.
Replace that file with a rename (`mv`), not by writing into it: bunten could
read a half-written file. An upload to S3 or Cloud Storage replaces the object
in one step.

The first segment of the key must not be `npm`, `go` or `github`. Those are
the prefixes of cached objects, so no client request can make bunten write
the object.

**Loading and reloading.**

- At startup, an object that does not exist is an empty list, and bunten logs
  one line. An object that cannot be read, is too large or holds an invalid
  line stops startup. So with a deny object, bunten starts only when storage
  and its credentials work. Without one it starts either way.
- On a reload, the object is applied whole or not at all. If it cannot be
  read, is too large, holds too many rules or holds an invalid line, bunten
  keeps the last good list and counts the failure in
  `bunten_deny_reload_failures_total`. It logs the reason once, and again
  only when the reason changes or after a reload has worked in between. So a
  failure that lasts is one log line and a rising counter.
- A read may take 30 seconds. After that the reload has failed. While the
  storage backend has still not answered that read, bunten starts no other:
  each interval until then is a failed reload.
- An object that was there and is now missing is treated the same way: the
  last list stays. A deletion by mistake does not lift every block. To remove
  every rule, write an empty object.
- Each pod reloads on its own. A new rule is in force everywhere after at most
  one refresh interval. A pod that restarts while the object is missing starts
  with an empty list.
- Alert on `bunten_deny_reload_failures_total`, or on
  `bunten_deny_last_load_timestamp_seconds` falling behind.

**A version rule for npm also follows the registry metadata.** A tarball is
normally named `<name>-<version>.tgz`, and a rule for the version in the file
name is applied first, before anything is read. But nothing forces a registry
to name a file so. When the deny list has a rule for any version of a
package, bunten also looks up every tarball request for that package in the
package metadata, stored or not, and checks the rule on the version that the
metadata gives the file. So `npm:foo@1.2.3` also stops
`/npm/foo/-/release.tgz` if that file belongs to 1.2.3, for `GET`, `HEAD` and
conditional requests alike.

- **What it costs.** For a package with version rules, one fetch of the
  abbreviated metadata per `BUNTEN_MUTABLE_TTL` and pod. Requests in between
  use the cached copy. Packages without version rules pay nothing.
- **If the metadata cannot tell the version, the request is refused.** This
  happens when the metadata cannot be fetched and no cached copy is left
  (`502`, or `503` when there is no capacity to fetch it), and when the
  metadata does not list the file, for example after the version was
  unpublished (`502`). This holds for stored tarballs too: for a package with
  version rules, bunten no longer serves from storage while the registry
  metadata is out of reach. A package rule (`npm:foo`) needs no metadata.

**A rule that arrives while a request is being served.** The deny list is
looked at when a request arrives and again when its object has come back
from storage, on a hit and after the fill the request waited for. If a rule
has arrived in between, the request gets `403`. A fill is finished all the
same, and the object stays in storage; it is refused at request time from
then on.

**Audit mode.** With `BUNTEN_DENY_MODE=audit` nothing is refused. Each request
that a rule covers is logged and counted once with `mode="audit"`. A request
whose version the metadata cannot tell is logged and counted too, and goes
on. Use it to see what a list would stop before you enforce it.

### Minimum release age

A hijacked maintainer account publishes a malicious version, and it is
usually found within hours or days. With `BUNTEN_MIN_RELEASE_AGE=7d` bunten
does not fill an npm tarball whose version was published less than seven days
ago. It answers `403`, downloads nothing and stores nothing:

```
npm:foo@1.2.3 was published 2 days ago; the minimum release age is 7d
```

- **Checked when a tarball is filled, not when it is served.** A version that
  was old enough once stays old enough, so stored objects are not checked
  again. Tarballs stored before the setting was turned on, or while it was in
  audit mode, are served.
- **The age comes from the tarball's `Last-Modified` header.** bunten asks
  upstream for the tarball and reads the header of the response (after a
  redirect, of the last response) before it keeps a byte of the body. If the
  version is too young, it drops the body. The digest still comes from the
  abbreviated metadata, as without a minimum age.
- **`Last-Modified` is what the registry's storage reports, not a documented
  contract.** On `registry.npmjs.org` it is the time the tarball was stored: a
  few seconds after the publish time for recent versions, and later than the
  publish time for some old ones (for `is-odd@3.0.1`, 12 minutes later). A
  later time can only refuse a version for longer. The publisher does not set
  this header. Another upstream (a mirror, a private registry) may set it
  differently. If yours reports a date that has nothing to do with the
  publish time, the check means nothing there: look at the header before you
  rely on the setting.
- **The full package metadata is the fallback.** If the response has no
  `Last-Modified`, or one that is not an HTTP date, bunten drops the
  response, reads `time[<version>]` from the full metadata, and asks for the
  tarball again if the version is old enough. If that second response does
  have a usable `Last-Modified`, it has to pass the check too: the file that
  is stored is never one whose own header says it is too young. The full
  document is large
  (16MB for `typescript`), which is why it is only the fallback. It goes
  through the same cache and limits as other metadata: a document over
  `BUNTEN_MUTABLE_MAX_FETCH_BYTES` fails the fill with 502.
- **The version is the one the metadata gives the file**, not the one in the
  file name. The exclusions, the fallback and the message use it.
- **Unknown is refused.** If neither source gives a usable time, the answer
  is `403` ("release time unknown"). A time in the future counts as too
  young.
- **A refusal is not remembered.** The same request succeeds once the version
  is old enough. Each refused request costs one request to upstream for the
  tarball's headers.
- **Exceptions.** `BUNTEN_MIN_RELEASE_AGE_EXCLUDE` lists npm rules that skip
  the check: your own public packages (`npm:@acme-oss/*`), or one version that
  carries an urgent fix (`npm:foo@1.2.4`). They are asked first: for an
  excluded version bunten looks at no time at all.
- **Audit mode.** With `BUNTEN_MIN_RELEASE_AGE_MODE=audit` nothing is
  refused. A too-young version is logged and counted, then filled and stored
  as usual. So is a version whose fallback metadata cannot be fetched
  ("release time unavailable"), which enforce mode answers `502` or `503`.
- **There is no fallback to an older version.** Metadata still lists the new
  version. A lockfile that points at a too-new version fails the install. An
  install without a lockfile resolves to the newest version and fails too.
  Bun's own `minimumReleaseAge` setting makes the client pick an older version
  during resolution; set it to the same value and keep bunten as the
  enforcement behind it.
- **Go and GitHub are not covered.** For Go there is no metadata to fall back
  on: the `Time` in a `.info` file is the commit time, which the author sets,
  so it proves nothing about when a version appeared. `proxy.golang.org` and
  GitHub's asset host do send `Last-Modified` on these files, but it has not
  been checked what the header means there, and bunten does not use it.

### Provenance

A package published with `npm publish --provenance` (or through npm's trusted
publishing) comes with a provenance attestation: a statement, signed through
[Sigstore](https://www.sigstore.dev/) by the CI system that built it, that
names the package, the version and the SHA-512 of the tarball. The registry
serves it at `/-/npm/v1/attestations/<name>@<version>` and names it in the
version's metadata (`dist.attestations`).

With `BUNTEN_NPM_PROVENANCE=verify` bunten verifies that statement before it
fills a tarball. A version that fails is answered `403`, and nothing is
downloaded or stored:

```
npm:foo@1.2.3: provenance is not verified: the attestation is about another package, version or file
```

```sh
export BUNTEN_NPM_PROVENANCE=verify
export BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT=/etc/bunten/trusted_root.json
export BUNTEN_NPM_PROVENANCE_REQUIRE='npm:@acme-oss/*,npm:some-lib'
```

- **Which versions are checked.** Every version whose metadata names a
  provenance attestation. A version without one is filled as before, unless
  `BUNTEN_NPM_PROVENANCE_REQUIRE` covers its package: these name and scope
  rules list the packages whose versions must have provenance. Most packages
  on the public registry have none, so there is no setting that requires it
  everywhere.
- **Without `BUNTEN_NPM_PROVENANCE_REQUIRE`, the check does not stop a
  version that was published without provenance.** Somebody who publishes
  with a stolen token simply publishes without it. List the packages you know
  to publish with provenance; for those, a version without it is refused.
- **What is verified.** For every provenance attestation the registry holds
  for the version (there has to be at least one):
  1. The signature of the statement, with the key of the signing certificate.
  2. The certificate: issued by a Fulcio certificate authority of the trusted
     root, a code signing certificate, valid at the time the signature was
     logged, and carrying a signed certificate timestamp of a certificate
     transparency log of the trusted root.
  3. The Rekor transparency log entry: the log's signature over the entry and
     its time, the inclusion proof up to a checkpoint the log signed, and
     that the entry is about this statement, this signature and this
     certificate. A bundle of the oldest format (v0.1) has no inclusion proof; for it the log's signature over the entry
     is what is checked.
  4. The identity: the certificate was issued to an identity of one of the
     OIDC issuers in `BUNTEN_NPM_PROVENANCE_ISSUERS` (by default GitHub
     Actions and GitLab.com, the CI systems the npm registry accepts
     provenance from).
  5. The statement: an in-toto statement with a SLSA provenance predicate
     (v0.2 or v1) whose subject is `pkg:npm/<name>@<version>` with the
     SHA-512 that the metadata gives the tarball. The downloaded bytes are
     then compared with that digest, as always.
- **What is not verified.** Which repository or workflow built the package.
  The check proves that a build on an allowed CI system produced exactly
  these bytes and that the transparency logs recorded it. It does not prove
  that it was the right repository; the registry compares the repository
  with the package's `repository` field when the version is published, and
  bunten does not repeat that. The registry's own publish attestation
  (signed with a registry key) is not looked at.
- **The trusted root is a file you supply.**
  `BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT` is the path of a Sigstore
  `trusted_root.json`: the Fulcio certificate authorities and the keys of
  the transparency logs, each with the period it is valid for. bunten has no
  copy built in and fetches none, so it trusts exactly what you give it. Take
  the file from Sigstore's TUF repository with a client that verifies it,
  for example:

  ```sh
  gh attestation trusted-root | head -n 1 > trusted_root.json   # the first line is the public Sigstore instance
  ```

  Mount it into the pod (a ConfigMap will do; the file holds no secret). It is
  read once at startup. A file that is missing or invalid stops startup.
  Sigstore changes its keys rarely; when it does, replace the file and
  restart, or attestations signed with the new keys are refused.
- **Checked when a tarball is filled, not when it is served.** As with the
  minimum release age, stored objects are not checked again. Tarballs stored
  before the setting was turned on, or while it was in audit mode, are
  served.
- **The attestations are fetched before the tarball**, through the same
  cache as a client's request for them, and only when the metadata names
  some. A required package whose metadata names none is refused without a
  further request.
- **Unavailable is refused.** If the metadata names an attestation and the
  registry does not deliver it (an error, a 404, a document that is not
  JSON), the fill ends with `502`, or with `503` if there was no capacity to
  fetch it. A version whose metadata has no SHA-512 digest, or more than
  one, cannot be verified and is refused: the fill accepts any digest the
  metadata lists, and the statement vouches for one.
- **A refusal is not remembered**, and nothing from the attestation document
  is written into a log line or a response: every reason is a fixed text.
- **Audit mode.** With `BUNTEN_NPM_PROVENANCE_MODE=audit` nothing is refused.
  A version that would be refused is logged and counted, then filled and
  stored as usual.
- **Not supported.** Attestations recorded only in a Rekor v2 log (the public
  registry does not write these today), attestations signed with a bare key,
  and Sigstore instances whose logs do not use ECDSA P-256 keys. Such an
  attestation does not verify, and the version is refused.
- **Go and GitHub are not covered.** The `go` command verifies modules
  against the checksum database itself. For the bunten image, see
  [Usage](#usage).

### Private names

`BUNTEN_PRIVATE` lists names that belong to you: `npm:@acme/*`,
`go:corp.example.com/*`. Rules here have no version. A request about such a
name is answered `404` before anything else is done. Nothing is sent
upstream, not even the name. Nothing is read from or written to storage, and
nothing is cached. This protects against dependency confusion and keeps
internal names off the public registry.

The answer is `404`, not `403`, on purpose. With
`GOPROXY=http://bunten.ci.svc:8080/go,direct` the `go` command moves on to the
next source only after `404` or `410`. That is what a private module needs:
bunten says "not here", and `go` fetches the module directly. A deny rule
answers `403` for the opposite reason: `go` then stops and does not fall
through to `direct`.

- A name that is both private and denied is answered `403`.
- There is no audit mode.
- Private answers are counted but not logged line by line: for a private Go
  module they are normal traffic.
- The `go` command asks about every parent path of a package it does not
  know, down to `corp.example.com` itself. To keep that host name off the
  public proxy as well, list both `go:corp.example.com/*` and
  `go:corp.example.com`.
- The `go` command also asks the public checksum database about a module it
  fetched directly. That request does not go through bunten. Set `GOPRIVATE`
  (or `GONOSUMDB`) on the runners for your private module paths.
- For npm, a private scope still needs its own registry setting in the client
  (`@acme:registry=...`). bunten only makes sure a missing setting ends in
  `404` and not in a lookup on the public registry.

### What clients see

Tested with npm 11.21.3, Bun 1.5.0 and Go 1.27.5.

A denied or too-young npm tarball:

```
npm error code E403
npm error 403 403 Forbidden - GET http://bunten.ci.svc:8080/npm/is-odd/-/is-odd-3.0.1.tgz
npm error 403 In most cases, you or one of your dependencies are requesting a package version that is forbidden by your security policy, or on a server you do not have access to.
```

```
error: GET http://bunten.ci.svc:8080/npm/is-odd/-/is-odd-3.0.1.tgz - 403
```

npm and Bun do not print the response body. The reason is in bunten's log,
and `curl` on the same URL shows it:

```
npm:is-odd@3.0.1 is denied by rule npm:is-odd@3.0.1
```

The `go` command prints the body:

```
go: github.com/pkg/errors@v0.9.1: reading http://bunten.ci.svc:8080/go/github.com/pkg/errors/@v/v0.9.1.info: 403 Forbidden
	server response: go:github.com/pkg/errors@v0.9.1 is denied by rule go:github.com/pkg/errors@v0.9.1
```

A private npm name ends in `npm error code E404`. A private Go module makes
`go` continue with the next entry of `GOPROXY`.

bunten logs each refusal and each audit hit:

```
[bunten] policy deny (enforce): npm:is-odd@3.0.1 is denied by rule npm:is-odd@3.0.1
[bunten] policy min_release_age (audit): npm:foo@1.2.3 was published 2 days ago; the minimum release age is 7d
[bunten] policy provenance (enforce): npm:foo@1.2.3: provenance is not verified: the signing certificate is not issued by a trusted certificate authority
```

These lines are capped at 50 per 10 seconds, and a following line says how
many were left out. The counters count every decision.

### Example

A cluster that blocks one known-bad version at once, takes further blocks
from the bucket, holds new npm versions back for a week, and keeps its own
names off the public registries:

```sh
export BUNTEN_STORAGE=s3
export BUNTEN_S3_BUCKET=ci-cache
export BUNTEN_DENY=npm:event-stream@3.3.6
export BUNTEN_DENY_OBJECT=policy/deny.txt
export BUNTEN_MIN_RELEASE_AGE=7d
export BUNTEN_MIN_RELEASE_AGE_EXCLUDE='npm:@acme-oss/*'
export BUNTEN_PRIVATE='npm:@acme/*,go:corp.example.com/*,go:corp.example.com'
bun run src/main.ts
```

```
[bunten] deny list loaded: 0 rule(s) from policy/deny.txt
[bunten] policy: deny (enforce): 1 from config + 0 from policy/deny.txt, reloaded every 1m; npm minimum release age (enforce): 7d, 1 exclusion(s); private names: 3 rule(s)
```

Later a release of `some-lib` turns out to be malicious. Its tarball is
already in the cache. Add one line and upload the object:

```sh
echo 'npm:some-lib@4.2.1   # advisory, 2026-12-23' >> deny.txt
aws s3 cp deny.txt s3://ci-cache/policy/deny.txt
```

Within a minute every pod logs `deny list reloaded: 1 rule(s) from
policy/deny.txt`, and `/npm/some-lib/-/some-lib-4.2.1.tgz` answers `403` on
all of them. The stored object stays in the bucket; delete it separately if
you want it gone.

### Limits

- **A deny cannot recall what a runner already has.** Package manager caches,
  CI cache actions and built images keep the files.
- **Tarballs are served with a one-year `immutable` cache header.** An HTTP
  cache between a runner and bunten may keep serving a tarball after it was
  denied.
- **A presigned URL stays valid until it expires.** In `redirect` serve mode,
  a URL handed out before the rule arrived still works for up to
  `BUNTEN_PRESIGN_TTL`.
- **A rule takes up to one refresh interval to arrive.** A response that is
  already being sent when it arrives is finished.
- **The policy binds only runners that cannot reach the registries
  directly.** It is enforcement only if egress from the runners is restricted
  to bunten. Clients that take tarball URLs from metadata bypass it without
  any ill intent: pnpm and Bun without a lockfile download tarballs straight
  from `registry.npmjs.org` (see [Usage](#usage)). With Bun 1.5.0, `bun add`
  of a denied version succeeded for this reason, while `bun install
  --frozen-lockfile` got the `403`.
- **A version rule for npm depends on the registry metadata.** It is checked
  on the version that the metadata gives a tarball. For a package with
  version rules, a tarball is refused while the metadata is out of reach or
  no longer lists it, even if it is stored. See [Deny list](#deny-list).
- **A version rule stops one version string.** In Go the same commit can be
  asked for under a pseudo-version. Deny the module if that matters.
- **Private names stop lookups that tools make on their own.** They do not
  stop code on a runner from sending a name upstream on purpose, for example
  as part of another package name.
- **The minimum release age trusts what upstream says.** It reads the
  `Last-Modified` header of the tarball response, and the `time` field of the
  metadata as the fallback. Neither is signed, and the header is not a
  documented contract. It checks only npm tarballs, only when they are filled.
- **Provenance says who built the bytes, not whether they are good.** A
  verified attestation proves that a build on an allowed CI system produced
  the tarball. It does not say which repository it was, and a version
  published without provenance passes unless you require it for the package.
  See [Provenance](#provenance).

## Configuration

All settings come from environment variables and all are optional, except that
the `github` adapter needs `BUNTEN_GITHUB_REPOS`.

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `BUNTEN_HOST` | `0.0.0.0` | Listen address |
| `BUNTEN_PORT` | `8080` | Listen port. Kubernetes sets `BUNTEN_PORT=tcp://<ip>:<port>` in every pod of a namespace that has a Service named `bunten`. That exact value (it agrees with `BUNTEN_SERVICE_HOST` and `BUNTEN_SERVICE_PORT`) is ignored with a warning; set `enableServiceLinks: false` in the pod spec to avoid it. Anything else that is not a port number stops startup |
| `BUNTEN_ADAPTERS` | `npm,go` | Enabled adapters: `npm`, `go`, `github`. An unknown name stops startup |
| `BUNTEN_NPM_UPSTREAM` | `https://registry.npmjs.org` | npm upstream base URL |
| `BUNTEN_GO_UPSTREAM` | `https://proxy.golang.org` | Go upstream base URL |
| `BUNTEN_NPM_NEGATIVE_TTL` | `0` (off) | How long npm 404/410 answers are cached |
| `BUNTEN_GO_NEGATIVE_TTL` | `1m` | How long Go 404/410 answers are cached |
| `BUNTEN_GITHUB_REPOS` | – | Repositories whose release assets are served, as `owner/repo,owner/repo`. Required when `github` is enabled; bunten does not start without it |
| `BUNTEN_GITHUB_UPSTREAM` | `https://github.com` | GitHub base URL |
| `BUNTEN_GITHUB_REDIRECT_HOSTS` | `release-assets.githubusercontent.com` | Hosts (`host` or `host:port`) a release download may be redirected to, besides the upstream itself |
| `BUNTEN_GITHUB_NEGATIVE_TTL` | `1m` | How long GitHub 404/410 answers are cached |
| `BUNTEN_STORAGE` | `fs` | `memory`, `fs`, `s3` or `gcs` |
| `BUNTEN_FS_ROOT` | `./data` (`/home/nonroot/data` in the image) | Root directory for `fs` storage |
| `BUNTEN_S3_BUCKET` | – | Bucket name, required for `s3` |
| `BUNTEN_S3_PREFIX` | `""` | Key prefix inside the bucket |
| `BUNTEN_S3_ENDPOINT` | – | S3-compatible endpoint (MinIO, R2, …) |
| `BUNTEN_S3_REGION` | – | Region |
| `BUNTEN_S3_VIRTUAL_HOSTED_STYLE` | `false` | Use virtual-hosted-style URLs |
| `BUNTEN_GCS_BUCKET` | – | Bucket name, required for `gcs` |
| `BUNTEN_GCS_PREFIX` | `""` | Object name prefix inside the bucket, as path segments such as `bunten/` |
| `BUNTEN_GCS_ENDPOINT` | `https://storage.googleapis.com` | Base URL of the Cloud Storage XML API. It receives the access token, so it must be `https`, or `http` on loopback for an emulator |
| `BUNTEN_SERVE_MODE` | `stream` | `stream` serves immutable hits through bunten. `redirect` sends a 302 to a presigned URL (S3 only; other backends, including `gcs`, fall back to `stream`) |
| `BUNTEN_PRESIGN_TTL` | `15m` | Lifetime of presigned URLs |
| `BUNTEN_MUTABLE_TTL` | `5m` | How long a mutable response stays fresh |
| `BUNTEN_MUTABLE_CACHE_BYTES` | `256MiB` | Total memory budget for the mutable LRU. Counts bytes as stored (gzip when upstream compresses) |
| `BUNTEN_MUTABLE_MAX_ENTRY_BYTES` | `32MiB` | Largest mutable response kept in the LRU, as stored (larger ones are served but not cached) |
| `BUNTEN_MUTABLE_MAX_FETCH_BYTES` | `128MiB` | Largest mutable upstream body fetched, as it arrives; held in memory. Also the largest size a gzip body may decode to |
| `BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES` | `16` | Concurrent mutable upstream fetches |
| `BUNTEN_MUTABLE_FETCH_QUEUE` | `1024` | Mutable fetches that may wait for a slot (then stale copy or 503) |
| `BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` | `512MiB` | Memory for all mutable bodies being fetched at one time (then stale copy or 503). At least twice `BUNTEN_MUTABLE_MAX_FETCH_BYTES`; the default grows to that value |
| `BUNTEN_MUTABLE_STORE` | `auto` | Also keep mutable bodies in object storage, [shared by all pods](#shared-mutable-copies). `auto` is on for `s3` and `gcs` and off for `fs` and `memory`; `on` and `off` set it whatever the backend |
| `BUNTEN_MAX_OBJECT_BYTES` | `512MiB` | Largest immutable upstream body; spooled to disk, not memory |
| `BUNTEN_MAX_CONCURRENT_FILLS` | `16` | Concurrent immutable downloads (fills) |
| `BUNTEN_FILL_QUEUE` | `256` | Fills that may wait for a slot (then 503 + `Retry-After`) |
| `BUNTEN_SPOOL_DIR` | `<os tmpdir>/bunten-spool` (`/tmp/bunten-spool` in the image) | Temp dir for immutable downloads; old `<uuid>.part` leftovers are removed at startup |
| `BUNTEN_SPOOL_MAX_BYTES` | `2GiB` | Disk for all spool files that exist at one time (then 503 + `Retry-After`). At least `BUNTEN_MAX_OBJECT_BYTES`; the default grows to that value |
| `BUNTEN_UPSTREAM_TIMEOUT` | `60s` | Time limit for one upstream fetch: every redirect hop and the whole body download together. Raise it if large objects do not arrive in time |
| `BUNTEN_DENY` | – | Deny [rules](#rules), comma-separated. A request they cover is answered 403. An invalid rule stops startup |
| `BUNTEN_DENY_OBJECT` | – | Storage key of a text object with more deny rules, one per line, such as `policy/deny.txt`. Read at startup and on every refresh. At most 16MiB and 500,000 rules. Its first segment must not be `npm`, `go`, `github` or `mutable` |
| `BUNTEN_DENY_REFRESH` | `1m` | How often the deny object is read again. At least `1s`, at most `1d` |
| `BUNTEN_DENY_MODE` | `enforce` | `enforce` refuses. `audit` logs and counts what would be refused, and serves it |
| `BUNTEN_MIN_RELEASE_AGE` | `0` (off) | Minimum age of an npm version when its tarball is filled, such as `7d`. A younger version is answered 403 and not stored. A number without a unit is refused, except `0` |
| `BUNTEN_MIN_RELEASE_AGE_EXCLUDE` | – | npm rules, comma-separated, that skip the age check |
| `BUNTEN_MIN_RELEASE_AGE_MODE` | `enforce` | `enforce` or `audit`, as for the deny list |
| `BUNTEN_NPM_PROVENANCE` | `off` | `verify` verifies the [provenance attestation](#provenance) of an npm version before its tarball is filled, where the metadata names one. A version that fails is answered 403 and not stored |
| `BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT` | – | Path of the Sigstore `trusted_root.json` that attestations are verified against. Needed with `verify`. Read at startup; at most 1MiB |
| `BUNTEN_NPM_PROVENANCE_REQUIRE` | – | npm name and scope rules, comma-separated, for packages whose versions must have provenance. Needs `verify` |
| `BUNTEN_NPM_PROVENANCE_ISSUERS` | `https://token.actions.githubusercontent.com,https://gitlab.com` | OIDC issuers whose identities may sign provenance, comma-separated |
| `BUNTEN_NPM_PROVENANCE_MODE` | `enforce` | `enforce` or `audit`, as for the deny list |
| `BUNTEN_PRIVATE` | – | Name and prefix rules, comma-separated, for names that are answered 404 and never looked up upstream |

Durations accept `ms`, `s`, `m`, `h` and `d`. Sizes accept `B`, `KB`/`KiB`,
`MB`/`MiB` and `GB`/`GiB`.

### Credentials

bunten needs no long-lived key in a cluster. It obtains short-lived credentials
from the platform, caches them in memory and renews them before they expire.
There is nothing to configure in bunten itself: it reads the variables that the
platform or the SDK conventions already define. At startup it loads the
credentials once and logs where they came from, or why it could not. If the
credential service does not answer, bunten keeps running and tries again on
the next request. A setting that can never work stops startup instead: no
usable source, or an invalid region, URI, endpoint, bucket or prefix.

**AWS (`BUNTEN_STORAGE=s3`).** The first source that matches is used:

| Source | Chosen when | Typical setup |
| ------ | ----------- | ------------- |
| Static keys | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are set (or Bun's `S3_*` names), optionally with `AWS_SESSION_TOKEN` | MinIO, R2, local runs |
| Web identity | `AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN` are set | IAM roles for service accounts (IRSA) on EKS, or any OIDC federation |
| Container credentials | `AWS_CONTAINER_CREDENTIALS_FULL_URI` or `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` is set | EKS Pod Identity, ECS task roles |
| Instance metadata | none of the above, and `AWS_EC2_METADATA_DISABLED` is not `true` | EC2 instance profile (IMDSv2 only) |

- EKS sets these variables for you: associate the pod's service account with a
  role (Pod Identity) or annotate it with the role ARN (IRSA).
- Web identity calls `sts:AssumeRoleWithWebIdentity` at the regional endpoint
  for `BUNTEN_S3_REGION`, then `AWS_REGION`, then `AWS_DEFAULT_REGION`.
  `AWS_ENDPOINT_URL_STS` overrides the endpoint and `AWS_ROLE_SESSION_NAME` the
  session name (default `bunten`). The override receives the identity token,
  so it must be `https`, or `http` on loopback. The built-in endpoint covers
  the `aws` and `aws-cn` partitions; set the override for any other.
- Every source must return a session token and an expiration. An answer
  without them is refused, because it could never be renewed.
- A container credentials URI over plain `http` is accepted only for loopback
  and the ECS and EKS Pod Identity addresses.
- The role needs `s3:GetObject` and `s3:PutObject` on the bucket's objects, and
  `s3:ListBucket` on the bucket: without it S3 answers "access denied" instead
  of "not found" for an object that is not cached yet.
- Not supported: shared config and credentials files, profiles, SSO,
  `credential_process` and IMDSv1.

**Google Cloud (`BUNTEN_STORAGE=gcs`).** bunten follows Application Default
Credentials:

1. the file named by `GOOGLE_APPLICATION_CREDENTIALS`;
2. gcloud's `application_default_credentials.json` (under `CLOUDSDK_CONFIG`, or
   `~/.config/gcloud`), if it exists;
3. the metadata server. This is what GKE with Workload Identity Federation for
   GKE, Compute Engine and Cloud Run use; there is no file to mount.

Supported credential file types:

| `type` | Use |
| ------ | --- |
| `external_account` | Workload Identity Federation from another platform, for example a Kubernetes service account token on EKS. The subject token is read from a `file` or a `url` source and exchanged at the Security Token Service, with service account impersonation if the file asks for it |
| `service_account` | A service account key |
| `authorized_user` | `gcloud auth application-default login` |
| `impersonated_service_account` | One of the above, then impersonation |

- Grant the identity `roles/storage.objectViewer` and
  `roles/storage.objectCreator` on the bucket: read, list and create, without
  delete or overwrite. bunten never lists objects, but without
  `storage.objects.list` Cloud Storage may answer "forbidden" instead of "not
  found" for an object that is not cached yet. It asks for the
  `devstorage.read_write` scope; on Compute Engine the instance's access
  scopes still limit the token.
- Not supported: a quota project (`quota_project_id`,
  `GOOGLE_CLOUD_QUOTA_PROJECT`), so a Requester Pays bucket does not work.
- A credential file's `token_url`, `token_uri` and
  `service_account_impersonation_url` must be `https` URLs on `googleapis.com`.
- Not supported: `external_account` with an AWS, executable or certificate
  source, and `external_account_authorized_user` (workforce pools).

### Storage backends

- **`memory`** is unbounded and intended for tests.
- **`fs`** streams the input into a temp file, then `link(2)`s it into place.
  That makes put-if-absent atomic and readers never see partial files. The temp
  file is removed even when the write fails. Uppercase letters
  in keys are escaped (`A` → `!a`, `!` → `!!`) so that case-insensitive
  filesystems cannot merge two keys.
- **`s3`** uses Bun's built-in S3 client; there is no AWS SDK. Bun's
  `S3Client.write()` cannot set request headers. So for a conditional write,
  bunten asks Bun to presign a short-lived PUT URL and sends the PUT itself
  with `If-None-Match: *`. The body is the spool file, sent with
  `Content-Length` (not chunked). A 412 or 409 response means the object already
  exists. AWS S3 supports this (conditional writes, since Aug 2024), and so do
  recent MinIO and Cloudflare R2. **A store that ignores `If-None-Match` on
  PUT will silently overwrite.** Check that your store supports it. With
  temporary credentials, a presigned URL stops working when the credentials
  that signed it expire, which can be sooner than `BUNTEN_PRESIGN_TTL`.
- **`gcs`** talks to the Cloud Storage XML API with an OAuth access token; there
  is no Google SDK and no HMAC key. The conditional write is a PUT with
  `x-goog-if-generation-match: 0`, which Cloud Storage answers with 412 when
  the object already exists. A token that Cloud Storage rejects is replaced
  once and the request is sent again.

## Security model

CI runners execute untrusted pull-request code, so bunten assumes clients are
hostile:

- **No writes.** Only `GET` and `HEAD` are allowed. There are no publish,
  login or admin endpoints.
- **Fixed upstream.** Each adapter's upstream host comes from config and is
  never derived from the request. Query strings are ignored and never
  forwarded.
- **Redirects.** For GitHub, bunten follows an upstream redirect only to the
  upstream's own host or to a host in `BUNTEN_GITHUB_REDIRECT_HOSTS`, and
  checks every hop before contacting it. The target must use https, unless
  `BUNTEN_GITHUB_UPSTREAM` itself is set to an `http` URL. For npm and Go it
  follows whatever redirect the configured upstream sends.
- **Allowlisted repositories.** The GitHub adapter serves only the
  repositories in `BUNTEN_GITHUB_REPOS`, so clients cannot use bunten to fetch
  and store assets of arbitrary repositories.
- **Upstream requests are built from scratch.** No client header is forwarded.
  This includes `Authorization`, `Cookie`, `Accept-Encoding` and
  `X-Forwarded-*`. Requests that carry `Authorization` are served as anonymous
  and share the anonymous cache. bunten is meant for public packages only;
  private packages will 404.
- **Strict path validation.**
  - Paths must be printable ASCII.
  - Paths must not contain backslashes, empty segments, `.` or `..` segments,
    or any percent-encoding. The one exception is npm's `@scope%2fname`, which
    is normalised before validation.
  - Each adapter then applies its own character set (npm names, Go module path
    elements and versions, GitHub repository, tag and asset names).
  - Storage backends check keys again before use.
  - Bun.serve already resolves dot segments in the request target before
    bunten sees it, so `/npm/../go/x` is handled as `/go/x` and cannot escape a
    prefix.
- **Cache keys never depend on raw client input.** The npm metadata variant
  comes from `Accept` but is reduced to exactly two values. `Accept-Encoding`
  does not affect keys.
- **Write-once storage.** Once stored, an object is never replaced. That
  holds for shared mutable copies too: each is stored under the ETag of one
  version of the document.
- **Storage credentials stay inside bunten.** They are held in memory, never
  logged and never sent to a package upstream. Requests for credentials refuse
  redirects. Error messages carry a status and the service's error code and
  message, with anything bunten sent removed from them. One exception reaches
  clients: with `BUNTEN_SERVE_MODE=redirect` the client receives a presigned
  S3 URL, which with temporary credentials contains the session token and a
  signature (not the secret key). It grants `GET` on that one object until it
  expires.
- **Verified npm tarballs.** An npm tarball is stored only after its hash
  matches the registry's published integrity value. Go modules and GitHub
  release assets are stored unverified.
- **Provenance is verified against your trust anchors only.** With the
  [provenance check](#provenance) on, an attestation is verified against the
  Sigstore trusted root file you supply. Nothing the registry sends, and no
  certificate inside an attestation, is a trust anchor. The verifier is
  bunten's own code and has not been audited.
- **The policy cannot be moved by a client.** Deny rules, private names and
  the minimum release age are checked against names and versions that the
  adapters have validated, and against rules that were validated when they
  were read. The request-path check runs before storage is read and before
  upstream is contacted. No client request can read or write the deny object:
  every key a request produces starts with an adapter's name or with
  `mutable/`, and the object's key may not. Where the policy cannot decide, it refuses: an
  unknown publish time is too young, a provenance attestation that cannot be
  fetched or does not verify stops the fill, a failed reload keeps the last list, and
  until a configured deny object has been read once, requests about a package
  get 503.
- **The policy is as trustworthy as the bucket and the network.** Whoever can
  write the bucket can change the deny object. And a runner that can reach a
  registry directly is not bound by any of it. See [Limits](#limits).

## Development

```sh
bun install --frozen-lockfile --ignore-scripts   # dev dependencies only (typescript, @types/bun)
bun run check        # typecheck + tests (what CI runs)
bun run test         # uses a fake upstream on an ephemeral port; no network
bun run typecheck    # tsc --noEmit (strict)
```

Layout:

```
src/
  main.ts              entry point (Bun.serve)
  server.ts            method filter, /healthz, /metrics, prefix routing
  config.ts            environment configuration
  core/                types, cache engine, policy, singleflight, semaphore, spool, LRU, metrics, path validation
  adapters/npm.ts      npm route table + tarball integrity verification
  adapters/go.ts       GOPROXY route table
  adapters/github.ts   GitHub release asset route table + repository allowlist
  storage/             memory, fs, s3, gcs backends behind one interface
  credentials/         AWS and Google credential sources, and their cache
test/                  bun test suites
```

The image is described by the `bunko` key in `package.json`. To build it
locally you need Bun 1.5.0, `gpgv` and bunko 0.14.0, on Linux with the target
architecture, because ahead-of-time compilation cannot cross-compile:

```sh
bunx @sakajunquality/bunko@0.14.0 build . --platform linux/amd64 --push=false \
  --oci-layout /tmp/bunten-layout --tarball /tmp/bunten.tar
docker load -i /tmp/bunten.tar
```

To release, set `version` in `package.json`, merge that to `main`, and push
the matching tag (`v` + the version). `.github/workflows/container.yml` then
builds each platform on a runner of that platform, starts it, merges the
platforms into one image, attests it and publishes it. If that run fails because of
the workflow itself, fix it on `main` and run the workflow manually with the
existing tag; tags are never moved.

To add an ecosystem, write an `Adapter` with a `name`, a fixed `upstream`, a
`negativeTtlMs` and a `classify(path, headers) → Route` function. Then register
it in `src/server.ts`.

## Not implemented yet

- **pnpm and Bun tarballs bypass bunten when there is no lockfile.** Metadata
  is not rewritten, so pnpm or Bun resolving from scratch fetches tarballs
  directly from `registry.npmjs.org`. Installs from a lockfile go through
  bunten. See [Usage](#usage).
- **GitHub release assets are neither verified nor refreshed.** bunten keeps
  the first copy of an asset even if it is replaced upstream. The allowlist
  has no wildcards. `/releases/latest/download/...`, source archives, tags that
  need percent-encoding, tag or asset names over 100 characters and private
  repositories are not served.
- **npm and Go follow any upstream redirect.** Only the GitHub adapter limits
  redirect targets.
- **No advisory feed.** Nothing fills the deny object for you. Rules are
  written by hand or by your own tooling.
- **No version ranges in rules.** A rule names one exact version or a whole
  package.
- **No minimum release age for Go and GitHub.** See
  [Minimum release age](#minimum-release-age).
- **Provenance is not tied to a repository.** The check does not compare the
  repository or workflow in a provenance statement with anything, and stored
  tarballs are not verified again. The trusted root is read once at startup
  and is not updated through TUF. Rekor v2 entries are not supported. See
  [Provenance](#provenance).
- **Too-new versions are not hidden from metadata.** A client is not steered
  to an older version; an install that resolves to a too-new version fails.
- **No local file as a deny source.** The deny object is read through the
  storage backend only. With `fs` storage that is a file under
  `BUNTEN_FS_ROOT`.
- **No progressive serving on a cold miss.** The client receives nothing until
  the full download is hashed and stored. This is deliberate.
- **Fills always read back from storage.** With S3, that is one extra round
  trip per miss.
- **No stale copy from storage.** A stored mutable body is read only for the
  ETag upstream has just named. When upstream is down, a pod that holds no
  copy in memory cannot tell which stored body is current, and answers 502.
- **Mutable responses are always sent by bunten.** `BUNTEN_SERVE_MODE=redirect`
  covers immutable objects only; a stored mutable body is read by bunten and
  sent from its memory.
- **Revalidation needs an ETag.** bunten does not use `If-Modified-Since`. A
  document that upstream sends without an ETag is not shared through storage,
  and a copy of it that was evicted, or lost with a restarted pod, is fetched
  again in full.
- **Slow clients can hold mutable responses in memory.** A body being sent to
  a client is outside the memory budgets until the client has read it. A
  response over `BUNTEN_MUTABLE_MAX_ENTRY_BYTES` is also not cached, so each
  request for it fetches its own copy.
- **A started upstream fetch is not cancelled** when its clients disconnect.
  Only requests still waiting for a slot are dropped.
- **A missing S3 bucket looks like a miss.** S3 answers a `HEAD` for a key in
  a bucket that does not exist the same way as for a missing key. With a
  wrong `BUNTEN_S3_BUCKET` every request is fetched from upstream and then
  fails with `502` when it cannot be stored.
- **Only part of the cloud side has run against a real cloud.** `v0.2.1` was
  tried on an EKS cluster: S3 storage with a bucket encrypted with SSE-KMS,
  credentials from EKS Pod Identity, and `redirect` serve mode. Everything
  else is tested only against fake endpoints: the GCS backend, IRSA, the
  instance metadata service, the Google metadata server, Workload Identity
  Federation and key files. That S3 refuses a second write of the same key
  has not been observed on real S3 either.
- `redirect` serve mode is wired up only for S3 (`presignGet`). The GCS backend
  has no presigned URLs.
- No Azure Blob Storage backend.
- AWS: no shared config or credentials files, profiles, SSO or
  `credential_process`. Google: no AWS-, executable- or certificate-sourced
  Workload Identity Federation.
- bunten does not compress by itself. A mutable response that upstream sent
  uncompressed is stored and served uncompressed.
- The decoded package document is not kept: checking several tarballs of one
  package decodes and parses its document once per tarball.
- No `passthrough` routes yet.
- Singleflight, the semaphores and the queues are per process only. There is
  no coordination across pods.
- No eviction or lifecycle for object storage. Use bucket lifecycle rules.
- No structured logging or tracing.
- No yarn-specific behaviour has been checked.

## License

[MIT](LICENSE)
