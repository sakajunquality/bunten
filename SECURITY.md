# Security policy

bunten is an early skeleton and has not been run in production. Security fixes target the latest development revision; there are no releases or backports yet.

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/sakajunquality/bunten/security/advisories/new) when the reporting form is available. Include the affected revision, reproduction steps, the trust boundary you expected, and a minimal example with credentials removed. Do not include real tokens, private keys, or customer data.

If the private reporting form is unavailable, open an issue asking the maintainer to enable a private reporting channel, without vulnerability details or exploit material. Do not disclose the vulnerability in a public issue or pull request. Response times are best effort.

## Trust boundaries

bunten is meant to serve CI runners that execute untrusted code, so its clients are treated as adversarial. The intended guarantees are:

- Clients can only read. Only `GET` and `HEAD` are accepted, and every path must match an adapter's route table.
- The upstream host is fixed per adapter in configuration and is never derived from a request. No client header is forwarded upstream.
- The GitHub adapter is off by default. When enabled, it serves release assets only for the repositories listed in configuration, and follows an upstream redirect only to the upstream's own host or to a configured asset host.
- Objects in storage are written once and never overwritten. npm tarballs are checked against the registry metadata's digest before they are stored.
- With S3 or Cloud Storage, package metadata (the bodies of mutable responses) is also kept in storage, under a key made from upstream's ETag. Which version is current is always asked of upstream; storage is read only for the ETag upstream has just named. A stored body is not checked against that ETag (an ETag is not a digest), so the digest that an npm tarball is verified against can come from a stored package document.
- The policy (deny list, private names, minimum release age for npm) is checked against names and versions that the adapters have validated, and against rules that were validated when they were read. The deny list and the private names are checked before storage is read or upstream is contacted, so a deny rule also stops an object that is already cached, and a private name is never sent upstream. A deny rule for an npm version is checked on the version in the file name and also on the version that the registry metadata gives the tarball, both before storage is read. The deny list is looked at again when the object has come back from storage, on a hit and after a fill, so a rule that arrived while a request was being served stops that request.
- No client request can read or write the deny object. Every storage key that a request produces starts with an adapter's name (`npm/`, `go/`, `github/`) or with `mutable/`, and bunten refuses to start with a `BUNTEN_DENY_OBJECT` key under one of them.
- Where the policy cannot decide, it refuses. An invalid rule stops startup. A reload that fails, or finds the object gone, keeps the last list. For a package with deny rules for versions, an npm tarball whose version the metadata cannot tell is not served, stored or not. An npm version without a usable publish time is not filled while a minimum release age is set. (In audit mode nothing is refused: these cases are logged and counted.) Until a configured deny object has been read once, requests about a package get 503.

These depend on the deployment as much as on the code:

- The storage bucket and the bunten process itself must be trusted. Anything that can write to the bucket can replace what every client receives: tarballs, and with shared mutable copies also the package metadata, which names the digests tarballs are verified against. Give runners no access to it.
- Whoever can write the bucket can change the policy: the deny object is read from it. Replacing the object with an empty one lifts every rule in it, and adding rules to it blocks packages. Rules set through `BUNTEN_DENY` cannot be lifted from the bucket. bunten itself never writes the deny object, and its identity needs no right to overwrite or delete it. A pod that starts while the object is missing starts with no rules from it.
- The policy binds only clients that cannot reach the upstream registries directly. Without restricted egress from the runners it is advice, not enforcement. It also cannot recall what a runner has already downloaded, and a presigned URL handed out in `redirect` serve mode stays valid until it expires. The README lists these limits under "Policy".
- The deny list and the private names stop honest clients from fetching a package or looking up a name. They do not stop code on a runner from sending a string of its choice upstream as part of another package name.
- A deny rule for an npm version relies on the npm metadata to say which version a tarball belongs to. The metadata is unsigned. An upstream that names another version for a file, or a file name that the metadata of the configured upstream does not list, is outside what the rule can see; a rule for the whole package does not depend on it.
- The minimum release age relies on what the npm upstream says: the `Last-Modified` header of the tarball response, and the `time` field of the package metadata when that header is missing or unusable. Neither is signed. The header is what the registry's storage reports, not a documented contract; an upstream that reports an unrelated date there makes the check meaningless.
- Rules compare names without regard to case in every ecosystem, because a host that ignores case (GitHub, for Go modules) serves one repository under several spellings. A rule can therefore also cover a second package whose name differs only in case.
- Write-once storage on S3 relies on the backend honoring `If-None-Match: *` on `PUT`. A backend that ignores it silently allows overwrites. This has been tested only against a fake S3 endpoint.
- Go module files are not verified on ingest; the `go` client verifies them against `go.sum` and the checksum database. npm metadata is unsigned and is served as received from upstream.
- GitHub release assets are not verified on ingest, because a release download carries no digest. bunten stores the first copy it receives and keeps serving it even if the asset is replaced upstream. Everyone who can publish a release in a listed repository is trusted for that repository's assets; clients should verify downloads against checksums or signatures where the project publishes them.
- For npm and Go, bunten follows whatever redirect the configured upstream sends. Only the GitHub adapter restricts redirect targets.
- bunten obtains storage credentials from the platform (IRSA, EKS Pod Identity, the instance metadata service, the Google metadata server, or a credential file) and keeps them in memory. Grant that identity only object read, list and create on the cache bucket, without delete or overwrite. With `BUNTEN_SERVE_MODE=redirect` clients receive presigned S3 URLs; with temporary credentials such a URL contains the session token and a signature for one object, not the secret key. A credential file is trusted configuration: it names the endpoints that bunten sends its subject token to, and bunten accepts only `https` endpoints on `googleapis.com` there. Runners must not share bunten's service account or be able to read its token files.
- The credential sources and the GCS backend have been tested only against fake endpoints, not against AWS or Google Cloud.
- bunten has no authentication and no TLS of its own. Expose it only on a network where every reachable client is meant to use it.
- Resource limits bound, but do not eliminate, what one client can cost the others. See the memory and spool-disk figures in the [README](README.md).

Report cache poisoning, key confusion between routes, path escapes, credential forwarding, a way around a deny rule or a private name for a client that reaches upstream only through bunten, or other violations of these boundaries through the private channel. Known gaps are listed under "Not implemented yet" in the README.

## Continuous checks

The Security workflow runs `bun audit` on the lockfile and scans the container image on amd64 and arm64 with a commit-pinned Anchore/Grype Action, on pull requests, main pushes, tag pushes, a daily schedule and manual dispatch. The first scan reports all findings; the second fails on high and critical findings that have a fix. A passing scan does not prove the image is free of vulnerabilities.

Dependabot proposes weekly updates for Actions and Bun dependencies, with a seven-day cooldown on Bun dependencies. The container base is a distroless image pinned by digest in `package.json`; Dependabot does not track it, so it is updated by hand, and the daily scan is what reports a base that has fallen behind. Branch protection must separately require these jobs to make them merge gates.
