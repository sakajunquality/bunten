/**
 * A Sigstore instance for tests: a certificate authority like Fulcio, a
 * transparency log like Rekor (version 1) and a certificate transparency log,
 * all with keys made on the spot. It writes the trusted root that describes
 * it and signs npm provenance attestations the way `npm publish --provenance`
 * gets them signed. Nothing here talks to a real Sigstore service.
 */

import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encodeDer, TAG } from "../src/sigstore/der.ts";

type KeyPair = { publicKey: KeyObject; privateKey: KeyObject };

const enc = new TextEncoder();
const b64 = (b: Uint8Array | string) => Buffer.from(b).toString("base64");
const sha256 = (...parts: Uint8Array[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
const spkiOf = (key: KeyObject) => new Uint8Array(key.export({ format: "der", type: "spki" }));
const ecKey = (namedCurve: string): KeyPair => generateKeyPairSync("ec", { namedCurve });

// ------------------------------------------------------------------------- DER

const seq = (...parts: Uint8Array[]) => encodeDer(TAG.sequence, ...parts);
const octets = (b: Uint8Array) => encodeDer(TAG.octetString, b);
const utf8 = (s: string) => encodeDer(TAG.utf8String, enc.encode(s));
const TRUE = encodeDer(TAG.boolean, Uint8Array.of(0xff));

function oid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map(Number);
  const bytes = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const chunk = [arc & 0x7f];
    for (let n = Math.floor(arc / 128); n > 0; n = Math.floor(n / 128)) chunk.unshift((n & 0x7f) | 0x80);
    bytes.push(...chunk);
  }
  return encodeDer(TAG.oid, Uint8Array.from(bytes));
}

function utcTime(ms: number): Uint8Array {
  const text = new Date(ms).toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z";
  return encodeDer(TAG.utcTime, enc.encode(text));
}

const name = (commonName: string) => seq(encodeDer(0x31, seq(oid("2.5.4.3"), utf8(commonName))));
const extension = (id: string, value: Uint8Array, critical = false) => seq(oid(id), ...(critical ? [TRUE] : []), octets(value));

const ECDSA_SHA384 = seq(oid("1.2.840.10045.4.3.3"));
const SCT_LIST = "1.3.6.1.4.1.11129.2.4.2";

interface CertificateSpec {
  serial: number;
  issuer: Uint8Array;
  subject: Uint8Array;
  notBefore: number;
  notAfter: number;
  key: KeyObject;
  extensions: Uint8Array[];
}

function tbsCertificate(c: CertificateSpec): Uint8Array {
  return seq(
    encodeDer(0xa0, encodeDer(TAG.integer, Uint8Array.of(2))),
    encodeDer(TAG.integer, Uint8Array.of(c.serial)),
    ECDSA_SHA384,
    c.issuer,
    seq(utcTime(c.notBefore), utcTime(c.notAfter)),
    c.subject,
    spkiOf(c.key),
    encodeDer(0xa3, seq(...c.extensions)),
  );
}

function certificate(c: CertificateSpec, signer: KeyObject): Uint8Array {
  const tbs = tbsCertificate(c);
  return seq(tbs, ECDSA_SHA384, encodeDer(TAG.bitString, Uint8Array.of(0), sign("sha384", tbs, signer)));
}

const pem = (der: Uint8Array) => `-----BEGIN CERTIFICATE-----\n${b64(der).replace(/(.{64})/g, "$1\n").trimEnd()}\n-----END CERTIFICATE-----\n`;

// ----------------------------------------------------------------- Merkle tree

function treeHash(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 1) return leaves[0]!;
  const k = split(leaves.length);
  return sha256(Uint8Array.of(1), treeHash(leaves.slice(0, k)), treeHash(leaves.slice(k)));
}

function auditPath(index: number, leaves: Uint8Array[]): Uint8Array[] {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  return index < k
    ? [...auditPath(index, leaves.slice(0, k)), treeHash(leaves.slice(k))]
    : [...auditPath(index - k, leaves.slice(k)), treeHash(leaves.slice(0, k))];
}

/** The largest power of two smaller than n. */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

// -------------------------------------------------------------------- instance

export const GITHUB_ISSUER = "https://token.actions.githubusercontent.com";
const MINUTE = 60_000;
const YEAR = 365 * 86_400_000;

export interface AttestOptions {
  /** npm package name. */
  name: string;
  version: string;
  /** The bytes the statement is about. */
  tarball: Uint8Array;
  /** When the signature is logged, epoch millis. Default: the instance's `now`. */
  at?: number;
  /** OIDC issuer written into the certificate. */
  issuer?: string;
  /** Write the issuer as the old raw extension instead of the DER one. */
  issuerV1?: boolean;
  /** Bundle format: 1 (v0.1, certificate chain, no inclusion proof), 2 (v0.2) or 3 (v0.3, single certificate). */
  bundleVersion?: 1 | 2 | 3;
  /** Kind of the log entry. Default: "dsse" for bundle version 3, "intoto" otherwise, as npm writes them. */
  entryKind?: "dsse" | "intoto";
  predicateType?: string;
  /** Replaces the statement's subject list. */
  subject?: unknown;
  /** The certificate's validity starts this long before `at` and lasts ten minutes. Default one minute. */
  certificateAge?: number;
  /** Leave the certificate timestamp out of the certificate. */
  withoutSct?: boolean;
  /** Sign the certificate timestamp with this instance's key instead (a log that is not trusted). */
  sctFrom?: FakeSigstore;
  /** Leave the code signing usage out of the certificate. */
  withoutCodeSigning?: boolean;
  /** Entries in the log when the checkpoint is made, and the position of this one. Default 7 and 4. */
  treeSize?: number;
  treeIndex?: number;
}

export interface FakeSigstore {
  /** The text of the instance's trusted_root.json. */
  trustedRoot(): string;
  /** A file that holds it. */
  trustedRootPath: string;
  /** A Sigstore bundle with a signed provenance statement. */
  bundle(opts: AttestOptions): Record<string, any>;
  /** The registry's attestation document for a version: one provenance attestation. */
  attestations(opts: AttestOptions): { attestations: { predicateType: string; bundle: Record<string, any> }[] };
  /** Remove the temporary files. */
  cleanup(): void;
}

export function fakeSigstore(now = 1_700_000_000_000): FakeSigstore {
  const root = ecKey("P-384");
  const intermediate = ecKey("P-384");
  const rekor = ecKey("P-256");
  const ct = ecKey("P-256");
  const rootName = name("test root");
  const intermediateName = name("test intermediate");
  const ca = [extension("2.5.29.19", seq(TRUE), true)];
  const rootCert = certificate(
    { serial: 1, issuer: rootName, subject: rootName, notBefore: now - 5 * YEAR, notAfter: now + 5 * YEAR, key: root.publicKey, extensions: ca },
    root.privateKey,
  );
  const intermediateCert = certificate(
    {
      serial: 2,
      issuer: rootName,
      subject: intermediateName,
      notBefore: now - 5 * YEAR,
      notAfter: now + 5 * YEAR,
      key: intermediate.publicKey,
      extensions: [...ca, extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.3")))],
    },
    root.privateKey,
  );
  const rekorId = sha256(spkiOf(rekor.publicKey));
  const ctId = sha256(spkiOf(ct.publicKey));
  const validFor = { start: new Date(now - 5 * YEAR).toISOString() };
  const logEntry = (key: KeyObject, id: Uint8Array) => ({
    baseUrl: "https://log.test",
    hashAlgorithm: "SHA2_256",
    publicKey: { rawBytes: b64(spkiOf(key)), keyDetails: "PKIX_ECDSA_P256_SHA_256", validFor },
    logId: { keyId: b64(id) },
  });

  const trustedRoot = () =>
    JSON.stringify({
      mediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
      tlogs: [logEntry(rekor.publicKey, rekorId)],
      certificateAuthorities: [
        {
          subject: { organization: "test", commonName: "test" },
          uri: "https://fulcio.test",
          certChain: { certificates: [{ rawBytes: b64(intermediateCert) }, { rawBytes: b64(rootCert) }] },
          validFor,
        },
      ],
      ctlogs: [logEntry(ct.publicKey, ctId)],
      timestampAuthorities: [],
    });

  /** A signed certificate timestamp list for a precertificate, as the extension's value. */
  const sctList = (precertTbs: Uint8Array, at: number, key: KeyObject, id: Uint8Array): Uint8Array => {
    const timestamp = new Uint8Array(8);
    new DataView(timestamp.buffer).setBigUint64(0, BigInt(at));
    const signed = Buffer.concat([
      Uint8Array.of(0, 0),
      timestamp,
      Uint8Array.of(0, 1),
      sha256(spkiOf(intermediate.publicKey)),
      Uint8Array.of((precertTbs.length >> 16) & 0xff, (precertTbs.length >> 8) & 0xff, precertTbs.length & 0xff),
      precertTbs,
      Uint8Array.of(0, 0),
    ]);
    const sig = sign("sha256", signed, key);
    const sct = Buffer.concat([Uint8Array.of(0), id, timestamp, Uint8Array.of(0, 0), Uint8Array.of(4, 3, sig.length >> 8, sig.length & 0xff), sig]);
    const list = Buffer.concat([Uint8Array.of(sct.length >> 8, sct.length & 0xff), sct]);
    return octets(Buffer.concat([Uint8Array.of(list.length >> 8, list.length & 0xff), list]));
  };

  const bundle = (o: AttestOptions): Record<string, any> => {
    const at = o.at ?? now;
    const integratedTime = Math.floor(at / 1000);
    const bundleVersion = o.bundleVersion ?? 3;
    const kind = o.entryKind ?? (bundleVersion === 3 ? "dsse" : "intoto");
    const issuer = o.issuer ?? GITHUB_ISSUER;

    // The signing certificate.
    const leaf = ecKey("P-256");
    const notBefore = at - (o.certificateAge ?? MINUTE);
    const spec: CertificateSpec = {
      serial: 3,
      issuer: intermediateName,
      subject: seq(),
      notBefore,
      notAfter: notBefore + 10 * MINUTE,
      key: leaf.publicKey,
      extensions: [
        extension("2.5.29.15", encodeDer(TAG.bitString, Uint8Array.of(7, 0x80)), true),
        ...(o.withoutCodeSigning ? [] : [extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.3")))]),
        // The identity: a URI in the subject alternative name.
        extension("2.5.29.17", seq(encodeDer(0x86, enc.encode("https://github.com/acme/tool/.github/workflows/release.yml@refs/tags/v1"))), true),
        o.issuerV1 ? extension("1.3.6.1.4.1.57264.1.1", enc.encode(issuer)) : extension("1.3.6.1.4.1.57264.1.8", utf8(issuer)),
      ],
    };
    if (!o.withoutSct) {
      const from = o.sctFrom === undefined ? { key: ct.privateKey, id: ctId } : (o.sctFrom as unknown as { ctSigner: { key: KeyObject; id: Uint8Array } }).ctSigner;
      spec.extensions.push(extension(SCT_LIST, sctList(tbsCertificate(spec), notBefore, from.key, from.id)));
    }
    const leafCert = certificate(spec, intermediate.privateKey);

    // The statement and its envelope.
    const statement = {
      _type: bundleVersion === 3 ? "https://in-toto.io/Statement/v1" : "https://in-toto.io/Statement/v0.1",
      subject: o.subject ?? [
        { name: `pkg:npm/${o.name.replace(/^@/, "%40")}@${o.version}`, digest: { sha512: createHash("sha512").update(o.tarball).digest("hex") } },
      ],
      predicateType: o.predicateType ?? (bundleVersion === 3 ? "https://slsa.dev/provenance/v1" : "https://slsa.dev/provenance/v0.2"),
      predicate: { buildDefinition: { buildType: "https://example.test/build" } },
    };
    const payloadType = "application/vnd.in-toto+json";
    const payload = enc.encode(JSON.stringify(statement));
    const signature = sign("sha256", Buffer.concat([enc.encode(`DSSEv1 ${payloadType.length} ${payloadType} ${payload.length} `), payload]), leaf.privateKey);
    const envelope = { payload: b64(payload), payloadType, signatures: [{ sig: b64(signature), keyid: "" }] };

    // The log entry.
    const payloadHash = { algorithm: "sha256", value: Buffer.from(sha256(payload)).toString("hex") };
    const body =
      kind === "dsse"
        ? { apiVersion: "0.0.1", kind: "dsse", spec: { envelopeHash: payloadHash, payloadHash, signatures: [{ signature: b64(signature), verifier: b64(pem(leafCert)) }] } }
        : {
            apiVersion: "0.0.2",
            kind: "intoto",
            spec: { content: { envelope: { payloadType, signatures: [{ publicKey: b64(pem(leafCert)), sig: b64(b64(signature)) }] }, hash: payloadHash, payloadHash } },
          };
    const canonicalizedBody = b64(JSON.stringify(body));
    const logIndex = 1000;
    const promise = sign(
      "sha256",
      enc.encode(JSON.stringify({ body: canonicalizedBody, integratedTime, logID: Buffer.from(rekorId).toString("hex"), logIndex })),
      rekor.privateKey,
    );
    const entry: Record<string, unknown> = {
      logIndex: String(logIndex),
      logId: { keyId: b64(rekorId) },
      kindVersion: { kind, version: body.apiVersion },
      integratedTime: String(integratedTime),
      inclusionPromise: { signedEntryTimestamp: b64(promise) },
      canonicalizedBody,
    };
    if (bundleVersion >= 2) {
      const treeSize = o.treeSize ?? 7;
      const treeIndex = o.treeIndex ?? 4;
      const leaves = Array.from({ length: treeSize }, (_, i) =>
        i === treeIndex ? sha256(Uint8Array.of(0), enc.encode(JSON.stringify(body))) : sha256(Uint8Array.of(0), enc.encode(`another entry ${i}`)),
      );
      const rootHash = treeHash(leaves);
      const note = `log.test - 1\n${treeSize}\n${b64(rootHash)}\n`;
      const noteSignature = Buffer.concat([rekorId.subarray(0, 4), sign("sha256", enc.encode(note), rekor.privateKey)]);
      entry.inclusionProof = {
        logIndex: String(treeIndex),
        rootHash: b64(rootHash),
        treeSize: String(treeSize),
        hashes: auditPath(treeIndex, leaves).map((h) => b64(h)),
        checkpoint: { envelope: `${note}\n\u2014 log.test ${b64(noteSignature)}\n` },
      };
    }

    const mediaType =
      bundleVersion === 3 ? "application/vnd.dev.sigstore.bundle.v0.3+json" : `application/vnd.dev.sigstore.bundle+json;version=0.${bundleVersion}`;
    const verificationMaterial =
      bundleVersion === 3
        ? { certificate: { rawBytes: b64(leafCert) }, tlogEntries: [entry], timestampVerificationData: { rfc3161Timestamps: [] } }
        : {
            x509CertificateChain: { certificates: [{ rawBytes: b64(leafCert) }, { rawBytes: b64(intermediateCert) }, { rawBytes: b64(rootCert) }] },
            tlogEntries: [entry],
            timestampVerificationData: null,
          };
    return { mediaType, verificationMaterial, dsseEnvelope: envelope };
  };

  const dir = mkdtempSync(join(tmpdir(), "bunten-sigstore-test-"));
  const trustedRootPath = join(dir, "trusted_root.json");
  writeFileSync(trustedRootPath, trustedRoot());

  const instance: FakeSigstore & { ctSigner: { key: KeyObject; id: Uint8Array } } = {
    trustedRoot,
    trustedRootPath,
    bundle,
    attestations: (o) => {
      const made = bundle(o);
      const statement = JSON.parse(Buffer.from(made.dsseEnvelope.payload, "base64").toString()) as { predicateType: string };
      return { attestations: [{ predicateType: statement.predicateType, bundle: made }] };
    },
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
    ctSigner: { key: ct.privateKey, id: ctId },
  };
  return instance;
}
