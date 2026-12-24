import { afterAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { provenanceProblem } from "../src/core/provenance.ts";
import { SigstoreError, verifyBundle } from "../src/sigstore/bundle.ts";
import { children, DerError, encodeDer, oid, parseDer, TAG, time } from "../src/sigstore/der.ts";
import { parseTrustedRoot } from "../src/sigstore/trust.ts";
import { parseCertificate, precertificateTbs } from "../src/sigstore/x509.ts";
import { fakeSigstore, GITHUB_ISSUER, type AttestOptions } from "./sigstore.ts";

const T0 = 1_700_000_000_000;
const MINUTE = 60_000;
const tgz = new TextEncoder().encode("the tarball bytes");
const sha512 = (b: Uint8Array) => new Bun.CryptoHasher("sha512").update(b).digest("hex");

const sigstore = fakeSigstore(T0);
const other = fakeSigstore(T0);
afterAll(() => {
  sigstore.cleanup();
  other.cleanup();
});
const trust = parseTrustedRoot(sigstore.trustedRoot());
const FOO: AttestOptions = { name: "foo", version: "1.2.3", tarball: tgz };

const failure = (bundle: unknown, root = trust): string => {
  try {
    verifyBundle(bundle, root);
  } catch (e) {
    if (e instanceof SigstoreError) return e.message;
    throw e;
  }
  return "verified";
};

/** A copy of a bundle with one change made to it. */
function changed(bundle: Record<string, any>, change: (b: Record<string, any>) => void): Record<string, any> {
  const copy = structuredClone(bundle);
  change(copy);
  return copy;
}

const flip = (b64: string): string => {
  const bytes = Buffer.from(b64, "base64");
  bytes[bytes.length - 1]! ^= 1;
  return bytes.toString("base64");
};

describe("DER", () => {
  test("reads lengths in short and long form, and nested elements", () => {
    const long = new Uint8Array(300).fill(7);
    const el = parseDer(encodeDer(TAG.sequence, encodeDer(TAG.octetString, long), encodeDer(TAG.integer, Uint8Array.of(5))));
    const [a, b] = children(el);
    expect(a!.value).toEqual(long);
    expect(b!.value).toEqual(Uint8Array.of(5));
  });

  test("refuses what DER does not allow", () => {
    const bad = (bytes: number[]) => () => parseDer(Uint8Array.from(bytes));
    expect(bad([0x30])).toThrow(DerError);
    expect(bad([0x30, 0x80, 0x00, 0x00])).toThrow(/indefinite/);
    // A length of 5 written in the long form.
    expect(bad([0x04, 0x81, 0x05, 1, 2, 3, 4, 5])).toThrow(/shortest form/);
    expect(bad([0x04, 0x82, 0x00, 0x81, ...new Array(129).fill(0)])).toThrow(/shortest form/);
    expect(bad([0x04, 0x05, 1, 2])).toThrow(/longer than its container/);
    expect(bad([0x04, 0x01, 1, 2])).toThrow(/bytes after/);
    expect(bad([0x1f, 0x01, 1])).toThrow(/multi-byte tags/);
    expect(() => children(parseDer(Uint8Array.of(0x04, 0x01, 0x00)))).toThrow(/not a constructed/);
    expect(() => children(parseDer(Uint8Array.of(0x30, 0x02, 0x04, 0x05)))).toThrow(DerError);
  });

  test("decodes object identifiers and times", () => {
    expect(oid(parseDer(Uint8Array.of(0x06, 0x03, 0x55, 0x1d, 0x13)))).toBe("2.5.29.19");
    expect(oid(parseDer(Uint8Array.of(0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xbf, 0x30, 0x01, 0x08)))).toBe("1.3.6.1.4.1.57264.1.8");
    expect(() => oid(parseDer(Uint8Array.of(0x06, 0x02, 0x55, 0x80)))).toThrow(DerError);
    const text = (tag: number, s: string) => parseDer(encodeDer(tag, new TextEncoder().encode(s)));
    expect(time(text(TAG.utcTime, "231114221320Z"))).toBe(T0);
    expect(time(text(TAG.generalizedTime, "20231114221320Z"))).toBe(T0);
    expect(time(text(TAG.utcTime, "500101000000Z"))).toBe(Date.UTC(1950, 0, 1));
    expect(() => time(text(TAG.utcTime, "2311142213Z"))).toThrow(DerError);
    expect(() => time(text(TAG.utcTime, "230230000000Z"))).toThrow(DerError);
    expect(() => time(text(TAG.generalizedTime, "20231114221320+0100"))).toThrow(DerError);
  });
});

describe("trusted root", () => {
  test("reads the authorities and the logs", () => {
    expect(trust.authorities.length).toBe(1);
    expect(trust.authorities[0]!.chain.length).toBe(2);
    expect(trust.tlogs.size).toBe(1);
    expect(trust.ctlogs.size).toBe(1);
  });

  test("says what is wrong with a file", () => {
    const edit = (change: (doc: Record<string, any>) => void) => () => {
      const doc = JSON.parse(sigstore.trustedRoot());
      change(doc);
      parseTrustedRoot(JSON.stringify(doc));
    };
    expect(() => parseTrustedRoot("{")).toThrow("not valid JSON");
    expect(() => parseTrustedRoot("[]")).toThrow("the document is not an object");
    expect(edit((d) => (d.mediaType = "application/json"))).toThrow(/mediaType/);
    expect(edit((d) => (d.certificateAuthorities = []))).toThrow("no certificate authority");
    expect(edit((d) => delete d.tlogs)).toThrow("tlogs is not a list");
    expect(edit((d) => (d.tlogs[0].publicKey.keyDetails = "PKIX_ED25519"))).toThrow(/no transparency log with a supported key/);
    expect(edit((d) => (d.ctlogs = []))).toThrow(/no certificate transparency log/);
    expect(edit((d) => (d.tlogs[0].logId.keyId = d.ctlogs[0].logId.keyId))).toThrow(/logId is not the SHA-256 of the public key/);
    expect(edit((d) => (d.tlogs[0].publicKey.validFor = { start: "yesterday" }))).toThrow(/validFor: invalid time/);
    expect(edit((d) => d.certificateAuthorities[0].certChain.certificates.reverse())).toThrow(/is not issued by the next one/);
    expect(edit((d) => (d.certificateAuthorities[0].certChain.certificates[0].rawBytes = "AAAA"))).toThrow(/certificateAuthorities\[0\]/);
    // The chain must end in a certificate that signs itself.
    expect(edit((d) => d.certificateAuthorities[0].certChain.certificates.pop())).toThrow(/is not issued by the next one/);
  });
});

describe("bundle verification", () => {
  test("verifies each bundle version and entry kind, and gives what was signed", () => {
    for (const o of [
      { bundleVersion: 3 },
      { bundleVersion: 3, entryKind: "intoto" },
      { bundleVersion: 2 },
      { bundleVersion: 2, entryKind: "dsse" },
      { bundleVersion: 1 },
      { issuerV1: true },
    ] as Partial<AttestOptions>[]) {
      const v = verifyBundle(sigstore.bundle({ ...FOO, ...o, at: T0 - 5 * MINUTE }), trust);
      expect(v.payloadType).toBe("application/vnd.in-toto+json");
      expect(v.issuer).toBe(GITHUB_ISSUER);
      expect(v.integratedAt).toBe(T0 - 5 * MINUTE);
      expect(JSON.parse(new TextDecoder().decode(v.payload)).subject[0].name).toBe("pkg:npm/foo@1.2.3");
    }
  });

  test("verifies an inclusion proof at every position of trees of several sizes", () => {
    for (const treeSize of [1, 2, 3, 5, 8, 13]) {
      for (let treeIndex = 0; treeIndex < treeSize; treeIndex++) {
        expect(failure(sigstore.bundle({ ...FOO, treeSize, treeIndex }))).toBe("verified");
      }
    }
  });

  test("an instance that is not the trusted one is refused", () => {
    expect(failure(other.bundle(FOO))).toBe("the transparency log is not a trusted one");
    // The log is trusted, the certificate authority is not.
    const mixed = JSON.parse(sigstore.trustedRoot());
    mixed.tlogs = JSON.parse(other.trustedRoot()).tlogs;
    expect(failure(other.bundle(FOO), parseTrustedRoot(JSON.stringify(mixed)))).toBe(
      "the signing certificate is not issued by a trusted certificate authority",
    );
  });

  test("a changed payload, signature or certificate is refused", () => {
    const good = sigstore.bundle(FOO);
    expect(failure(changed(good, (b) => (b.dsseEnvelope.payload = Buffer.from("{}").toString("base64"))))).toBe("the envelope signature does not verify");
    expect(failure(changed(good, (b) => (b.dsseEnvelope.payloadType = "text/plain")))).toBe("the envelope signature does not verify");
    expect(failure(changed(good, (b) => (b.dsseEnvelope.signatures[0].sig = flip(b.dsseEnvelope.signatures[0].sig))))).toBe(
      "the envelope signature does not verify",
    );
    // A certificate whose signature by the authority is broken.
    expect(failure(changed(good, (b) => (b.verificationMaterial.certificate.rawBytes = flip(b.verificationMaterial.certificate.rawBytes))))).toBe(
      "the transparency log entry is about another certificate",
    );
    expect(failure(changed(good, (b) => (b.verificationMaterial.certificate.rawBytes = "AAAA")))).toMatch(/^malformed certificate \(/);
  });

  test("an envelope signed by another certificate than the logged one is refused", () => {
    const a = sigstore.bundle(FOO);
    const b = sigstore.bundle(FOO);
    // The envelope and certificate of one signing with the log entry of another.
    expect(failure(changed(a, (x) => (x.verificationMaterial.tlogEntries = b.verificationMaterial.tlogEntries)))).toBe(
      "the transparency log entry is about another signature",
    );
    const evil = sigstore.bundle({ ...FOO, tarball: new TextEncoder().encode("other bytes") });
    expect(failure(changed(a, (x) => (x.dsseEnvelope = evil.dsseEnvelope)))).toBe("the envelope signature does not verify");
    expect(
      failure(
        changed(a, (x) => {
          x.dsseEnvelope = evil.dsseEnvelope;
          x.verificationMaterial.certificate = evil.verificationMaterial.certificate;
        }),
      ),
    ).toBe("the transparency log entry is about another payload");
  });

  test("the transparency log entry has to be signed by the log", () => {
    const good = sigstore.bundle(FOO);
    const entry = (change: (e: Record<string, any>) => void) => changed(good, (b) => change(b.verificationMaterial.tlogEntries[0]));
    // A later time would bring an expired certificate back to life: the time is signed.
    expect(failure(entry((e) => (e.integratedTime = String(Number(e.integratedTime) + 1))))).toBe("the signed entry timestamp does not verify");
    expect(failure(entry((e) => (e.logIndex = "1001")))).toBe("the signed entry timestamp does not verify");
    expect(failure(entry((e) => (e.inclusionPromise.signedEntryTimestamp = flip(e.inclusionPromise.signedEntryTimestamp))))).toBe(
      "the signed entry timestamp does not verify",
    );
    expect(failure(entry((e) => delete e.inclusionPromise))).toBe("the transparency log entry has no signed entry timestamp");
    expect(failure(entry((e) => (e.integratedTime = "0")))).toBe("the transparency log entry has no integrated time");
    expect(failure(entry((e) => (e.logId.keyId = Buffer.alloc(32).toString("base64"))))).toBe("the transparency log is not a trusted one");
    expect(failure(changed(good, (b) => (b.verificationMaterial.tlogEntries = [])))).toBe("malformed bundle (tlogEntries)");
    // Every entry has to hold, not just one.
    expect(
      failure(
        changed(good, (b) => {
          const second = structuredClone(b.verificationMaterial.tlogEntries[0]);
          second.logIndex = "7";
          b.verificationMaterial.tlogEntries.push(second);
        }),
      ),
    ).toBe("the signed entry timestamp does not verify");
  });

  test("the inclusion proof and its checkpoint have to hold", () => {
    const good = sigstore.bundle(FOO);
    const proof = (change: (p: Record<string, any>) => void) => changed(good, (b) => change(b.verificationMaterial.tlogEntries[0].inclusionProof));
    expect(failure(proof((p) => (p.hashes[0] = flip(p.hashes[0]))))).toBe("the inclusion proof does not verify");
    expect(failure(proof((p) => p.hashes.pop()))).toBe("the inclusion proof does not verify");
    expect(failure(proof((p) => p.hashes.push(p.hashes[0])))).toBe("the inclusion proof does not verify");
    expect(failure(proof((p) => (p.logIndex = "3")))).toBe("the inclusion proof does not verify");
    expect(failure(proof((p) => (p.logIndex = p.treeSize)))).toBe("the inclusion proof does not verify");
    expect(failure(proof((p) => (p.rootHash = flip(p.rootHash))))).toBe("the inclusion proof does not verify");
    // A proof that holds, with a checkpoint about another tree.
    const elsewhere = sigstore.bundle({ ...FOO, treeSize: 9 }).verificationMaterial.tlogEntries[0].inclusionProof.checkpoint;
    expect(failure(proof((p) => (p.checkpoint = elsewhere)))).toBe("the checkpoint is not about the tree of the inclusion proof");
    // A checkpoint about this tree that the log did not sign.
    expect(failure(proof((p) => (p.checkpoint.envelope = p.checkpoint.envelope.replace("log.test - 1\n", "log.test - 2\n"))))).toBe(
      "the checkpoint is not signed by the transparency log",
    );
    expect(failure(proof((p) => (p.checkpoint.envelope = p.checkpoint.envelope.split("\n\n")[0] + "\n\n")))).toBe(
      "the checkpoint is not signed by the transparency log",
    );
    expect(failure(proof((p) => (p.checkpoint.envelope = "no blank line")))).toBe("invalid checkpoint");
    // From bundle version 0.2 on the proof is not optional.
    expect(failure(changed(good, (b) => delete b.verificationMaterial.tlogEntries[0].inclusionProof))).toBe(
      "the transparency log entry has no inclusion proof",
    );
  });

  test("the certificate has to be valid when the signature was logged", () => {
    // Logged eleven minutes after the certificate was issued: one minute after it expired.
    expect(failure(sigstore.bundle({ ...FOO, certificateAge: 11 * MINUTE }))).toBe("the signing certificate was not valid when the signature was logged");
    // Logged before the certificate was valid.
    expect(failure(sigstore.bundle({ ...FOO, certificateAge: -MINUTE }))).toBe("the signing certificate was not valid when the signature was logged");
    expect(failure(sigstore.bundle({ ...FOO, certificateAge: 9 * MINUTE }))).toBe("verified");
  });

  test("the validity periods of the trusted root are honored", () => {
    const past = (key: "tlogs" | "ctlogs" | "certificateAuthorities") => {
      const doc = JSON.parse(sigstore.trustedRoot());
      const entry = doc[key][0];
      (key === "certificateAuthorities" ? entry : entry.publicKey).validFor.end = new Date(T0 - 86_400_000).toISOString();
      return parseTrustedRoot(JSON.stringify(doc));
    };
    const good = sigstore.bundle(FOO);
    expect(failure(good, past("tlogs"))).toBe("the transparency log key was not valid at the time of the entry");
    expect(failure(good, past("certificateAuthorities"))).toBe("the signing certificate is not issued by a trusted certificate authority");
    expect(failure(good, past("ctlogs"))).toBe("no signed certificate timestamp of a trusted log verifies");
    // A signature made while everything was valid stays good.
    const early = sigstore.bundle({ ...FOO, at: T0 - 2 * 86_400_000 });
    for (const key of ["tlogs", "ctlogs", "certificateAuthorities"] as const) expect(failure(early, past(key))).toBe("verified");
  });

  test("the certificate has to be a logged code signing certificate", () => {
    expect(failure(sigstore.bundle({ ...FOO, withoutCodeSigning: true }))).toBe("the signing certificate is not a code signing certificate");
    expect(failure(sigstore.bundle({ ...FOO, withoutSct: true }))).toBe("the signing certificate has no signed certificate timestamp");
    expect(failure(sigstore.bundle({ ...FOO, sctFrom: other }))).toBe("no signed certificate timestamp of a trusted log verifies");
  });

  test("the certificate timestamp is about the certificate it is in", () => {
    const a = parseCertificate(Buffer.from(sigstore.bundle(FOO).verificationMaterial.certificate.rawBytes, "base64"));
    const b = parseCertificate(Buffer.from(sigstore.bundle(FOO).verificationMaterial.certificate.rawBytes, "base64"));
    // The precertificate is the certificate without the timestamp extension.
    const fields = children(parseDer(precertificateTbs(a)));
    expect(children(children(fields[7]!)[0]!).length).toBe(a.extensions.size - 1);
    expect(precertificateTbs(a)).not.toEqual(precertificateTbs(b));
  });

  test("forms that are not supported are refused, and so is anything malformed", () => {
    const good = sigstore.bundle(FOO);
    expect(failure(changed(good, (b) => (b.mediaType = "application/vnd.dev.sigstore.bundle.v0.4+json")))).toBe("unsupported bundle media type");
    expect(failure(changed(good, (b) => (b.mediaType = "constructor")))).toBe("unsupported bundle media type");
    expect(
      failure(
        changed(good, (b) => {
          delete b.verificationMaterial.certificate;
          b.verificationMaterial.publicKey = { hint: "SHA256:abc" };
        }),
      ),
    ).toBe("the bundle has no signing certificate");
    expect(
      failure(
        changed(good, (b) => {
          delete b.dsseEnvelope;
          b.messageSignature = {};
        }),
      ),
    ).toBe("the bundle has no DSSE envelope");
    expect(failure(changed(good, (b) => b.dsseEnvelope.signatures.push(b.dsseEnvelope.signatures[0])))).toBe("malformed bundle (signatures)");
    expect(failure(changed(good, (b) => (b.dsseEnvelope.payload = "not base64!")))).toBe("malformed bundle (payload)");
    for (const junk of [null, undefined, 1, "bundle", [], {}]) expect(failure(junk)).toMatch(/^(malformed bundle|unsupported bundle media type)/);
  });
});

describe("provenance statement", () => {
  const issuers = [GITHUB_ISSUER];
  const subject = { name: "foo", version: "1.2.3", sha512: [sha512(tgz)] };
  const problem = (o: Partial<AttestOptions>, about = subject, allowed = issuers) =>
    provenanceProblem(sigstore.attestations({ ...FOO, ...o }), about, { root: trust, issuers: allowed });

  test("passes for the package, version and digest it names", () => {
    expect(problem({})).toBeNull();
    expect(problem({ bundleVersion: 1 })).toBeNull();
    expect(problem({ name: "@acme/tool" }, { ...subject, name: "@acme/tool" })).toBeNull();
    // The digest is compared without regard to case, and any of the expected ones will do.
    expect(problem({}, { ...subject, sha512: ["00", sha512(tgz)] })).toBeNull();
  });

  test("another package, version or file is refused", () => {
    const about = "the attestation is about another package, version or file";
    expect(problem({ name: "bar" })).toBe(about);
    expect(problem({ version: "1.2.4" })).toBe(about);
    expect(problem({ tarball: new TextEncoder().encode("other bytes") })).toBe(about);
    expect(problem({ name: "@acme/tool" }, { ...subject, name: "@acme-evil/tool" })).toBe(about);
    expect(problem({ subject: [] })).toBe(about);
    expect(problem({ subject: [{ name: "pkg:npm/foo@1.2.3", digest: { sha256: sha512(tgz) } }] })).toBe(about);
    expect(problem({ subject: "pkg:npm/foo@1.2.3" })).toBe("the attestation is malformed");
  });

  test("a statement that is signed but is no provenance statement is refused", () => {
    const doc = sigstore.attestations({ ...FOO, predicateType: "https://example.test/other" });
    // The type next to the bundle is not signed: a registry could write anything there.
    doc.attestations[0]!.predicateType = "https://slsa.dev/provenance/v1";
    expect(provenanceProblem(doc, subject, { root: trust, issuers })).toBe("the signed statement is not a provenance statement");
  });

  test("an issuer that is not allowed is refused", () => {
    expect(problem({ issuer: "https://oidc.example.test" })).toBe("the attestation is signed by an identity of an OIDC issuer that is not allowed");
    expect(problem({ issuer: "https://oidc.example.test" }, subject, [GITHUB_ISSUER, "https://oidc.example.test"])).toBeNull();
  });

  test("a document without a provenance attestation, or with a bad one next to a good one, is refused", () => {
    const none = "the registry has no provenance attestation for it";
    expect(provenanceProblem({ attestations: [] }, subject, { root: trust, issuers })).toBe(none);
    expect(provenanceProblem({ attestations: [{ predicateType: "https://github.com/npm/attestation/tree/main/specs/publish/v0.1", bundle: {} }] }, subject, { root: trust, issuers })).toBe(none);
    for (const junk of [null, [], "x", { attestations: {} }, {}]) {
      expect(provenanceProblem(junk, subject, { root: trust, issuers })).toBe("the attestation document is malformed");
    }
    const doc = sigstore.attestations(FOO);
    doc.attestations.push({ predicateType: "https://slsa.dev/provenance/v1", bundle: other.bundle(FOO) });
    expect(provenanceProblem(doc, subject, { root: trust, issuers })).toBe("the transparency log is not a trusted one");
  });
});

describe("attestations of the public registry", () => {
  // Copies of what registry.npmjs.org serves for two versions of the package
  // "sigstore", and of the public Sigstore trusted root. They show that the
  // verifier reads what the real services write; nothing is fetched.
  const fixture = (name: string) => readFileSync(join(import.meta.dir, "fixtures", "sigstore", name), "utf8");
  const publicRoot = parseTrustedRoot(fixture("trusted_root.json"));
  const issuers = [GITHUB_ISSUER];
  const hexOf = (integrity: string) => Buffer.from(integrity.slice("sha512-".length), "base64").toString("hex");

  test("the public trusted root is read; its Ed25519 log is left out", () => {
    expect(publicRoot.authorities.length).toBe(2);
    expect(publicRoot.tlogs.size).toBe(1);
    expect(publicRoot.ctlogs.size).toBe(2);
  });

  test("a version 0.3 bundle with SLSA provenance v1 verifies (sigstore@4.0.0)", () => {
    const doc = JSON.parse(fixture("attestations-sigstore-4.0.0.json"));
    const sha = hexOf("sha512-Gw/FgHtrLM9WP8P5lLcSGh9OQcrTruWCELAiS48ik1QbL0cH+dfjomiRTUE9zzz+D1N6rOLkwXUvVmXZAsNE0Q==");
    expect(provenanceProblem(doc, { name: "sigstore", version: "4.0.0", sha512: [sha] }, { root: publicRoot, issuers })).toBeNull();
    expect(provenanceProblem(doc, { name: "sigstore", version: "4.0.1", sha512: [sha] }, { root: publicRoot, issuers })).toBe(
      "the attestation is about another package, version or file",
    );
    expect(provenanceProblem(doc, { name: "sigstore", version: "4.0.0", sha512: [sha] }, { root: publicRoot, issuers: ["https://gitlab.com"] })).toBe(
      "the attestation is signed by an identity of an OIDC issuer that is not allowed",
    );
    // Against another instance's root, the real bundle is worth nothing.
    expect(provenanceProblem(doc, { name: "sigstore", version: "4.0.0", sha512: [sha] }, { root: trust, issuers })).toBe(
      "the transparency log is not a trusted one",
    );
  });

  test("a version 0.1 bundle with SLSA provenance v0.2 verifies (sigstore@1.5.0)", () => {
    const doc = JSON.parse(fixture("attestations-sigstore-1.5.0.json"));
    const sha = hexOf("sha512-i3nhvdobiPj8XrXNIggjeur6+A5iAQ4f+r1bR5SGitFJBbthy/6c7Fz0h+kY70Wua1FSMdDr/UEhXSVRXNpynw==");
    expect(provenanceProblem(doc, { name: "sigstore", version: "1.5.0", sha512: [sha] }, { root: publicRoot, issuers })).toBeNull();
    const tampered = structuredClone(doc);
    const provenance = tampered.attestations.find((a: { predicateType: string }) => a.predicateType.startsWith("https://slsa.dev/"));
    provenance.bundle.dsseEnvelope.payload = flip(provenance.bundle.dsseEnvelope.payload);
    expect(provenanceProblem(tampered, { name: "sigstore", version: "1.5.0", sha512: [sha] }, { root: publicRoot, issuers })).toBe(
      "the envelope signature does not verify",
    );
  });
});
