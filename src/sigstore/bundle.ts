/**
 * Verification of a Sigstore bundle that holds a DSSE envelope signed with a
 * short-lived Fulcio certificate and recorded in a Rekor (version 1)
 * transparency log. This is the form of an npm provenance attestation.
 *
 * What is checked, all of it against the operator's {@link TrustedRoot}:
 *
 * 1. The envelope's signature, with the key of the signing certificate.
 * 2. The transparency log entry: the log's signature over the entry and its
 *    time (the signed entry timestamp), the inclusion proof up to a checkpoint
 *    the log signed (required from bundle version 0.2 on), and that the entry
 *    is about this envelope: same payload, same signature, same certificate.
 * 3. The certificate: issued by a trusted certificate authority, a code
 *    signing certificate, and valid at the time the log recorded the signature
 *    (it lives for ten minutes; the log's time is what makes a signature
 *    outlast it).
 * 4. A signed certificate timestamp embedded in the certificate, from a
 *    trusted certificate transparency log: the certificate was logged.
 *
 * Not supported, and refused: bundles signed with a bare public key, message
 * signatures, and Rekor version 2 entries (no signed entry timestamp; their
 * time comes from a timestamp authority).
 *
 * The bundle comes from upstream and is not trusted. Every reason a
 * verification fails for is a fixed text of this file: nothing from the bundle
 * is echoed.
 */

import { type Der, DerError, parseDer, TAG } from "./der.ts";
import { covers, hex, type LogKey, type TrustedRoot } from "./trust.ts";
import {
  allowsCodeSigning,
  bytesEqual,
  type Certificate,
  ecdsaVerify,
  issuedBy,
  OID,
  parseCertificate,
  pemCertificate,
  precertificateTbs,
  sha256,
  validAt,
} from "./x509.ts";

/** Why a bundle does not verify. The message never contains text from the bundle. */
export class SigstoreError extends Error {}

export interface VerifiedBundle {
  payloadType: string;
  /** The signed payload. */
  payload: Uint8Array;
  /** The OIDC issuer of the identity the signing certificate was issued to. Text from the certificate. */
  issuer: string;
  /** When the transparency log recorded the signature, epoch millis. */
  integratedAt: number;
}

/** Bundle media types, by the version of the format. */
const MEDIA_TYPES: Record<string, number> = {
  "application/vnd.dev.sigstore.bundle+json;version=0.1": 1,
  "application/vnd.dev.sigstore.bundle+json;version=0.2": 2,
  "application/vnd.dev.sigstore.bundle+json;version=0.3": 3,
  "application/vnd.dev.sigstore.bundle.v0.3+json": 3,
};

const MAX_TLOG_ENTRIES = 4;
/** An inclusion proof has one hash per level of the tree: 64 covers any log. */
const MAX_PROOF_HASHES = 64;
const MAX_CHECKPOINT_LENGTH = 4096;
const MAX_CHECKPOINT_SIGNATURES = 8;
const MAX_SCTS = 16;

interface Signed {
  leaf: Certificate;
  payloadType: string;
  payload: Uint8Array;
  signature: Uint8Array;
}

/** Verify a parsed bundle. Returns what was signed, or throws {@link SigstoreError}. */
export function verifyBundle(bundle: unknown, trust: TrustedRoot): VerifiedBundle {
  try {
    return verify(bundle, trust);
  } catch (e) {
    if (e instanceof DerError) throw new SigstoreError(`malformed certificate (${e.message})`);
    throw e;
  }
}

function verify(bundle: unknown, trust: TrustedRoot): VerifiedBundle {
  const b = record(bundle, "bundle");
  const version = typeof b.mediaType === "string" && Object.hasOwn(MEDIA_TYPES, b.mediaType) ? MEDIA_TYPES[b.mediaType]! : 0;
  if (version === 0) throw new SigstoreError("unsupported bundle media type");

  const material = record(b.verificationMaterial, "verificationMaterial");
  let leafBytes: unknown;
  if (material.certificate !== undefined) {
    leafBytes = record(material.certificate, "certificate").rawBytes;
  } else if (material.x509CertificateChain !== undefined) {
    // Only the signing certificate is taken from the bundle. The rest of the chain comes from the trusted root.
    const certs = array(record(material.x509CertificateChain, "x509CertificateChain").certificates, "certificates", 1, 8);
    leafBytes = record(certs[0], "certificate").rawBytes;
  } else {
    throw new SigstoreError("the bundle has no signing certificate");
  }
  const leaf = parseCertificate(base64(leafBytes, "certificate"));

  if (b.dsseEnvelope === undefined) throw new SigstoreError("the bundle has no DSSE envelope");
  const envelope = record(b.dsseEnvelope, "dsseEnvelope");
  const payloadType = envelope.payloadType;
  if (typeof payloadType !== "string" || !/^[\x21-\x7e]{1,255}$/.test(payloadType)) throw new SigstoreError("invalid payload type");
  const payload = base64(envelope.payload, "payload");
  const signatures = array(envelope.signatures, "signatures", 1, 1);
  const signature = base64(record(signatures[0], "signature").sig, "signature");
  const signed: Signed = { leaf, payloadType, payload, signature };

  // 1. The envelope.
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${payloadType.length} ${payloadType} ${payload.length} `, "ascii"), payload]);
  if (!ecdsaVerify("sha256", pae, leaf.key, signature)) throw new SigstoreError("the envelope signature does not verify");

  // 2. The transparency log. Every entry the bundle brings has to hold.
  const entries = array(material.tlogEntries, "tlogEntries", 1, MAX_TLOG_ENTRIES);
  const times = entries.map((entry) => verifyLogEntry(record(entry, "tlogEntry"), version, signed, trust));
  const integratedAt = times[0]!;

  // 3. The certificate, at the time of every log entry.
  if (leaf.ca || !allowsCodeSigning(leaf)) throw new SigstoreError("the signing certificate is not a code signing certificate");
  let issuer: Certificate | undefined;
  for (const at of times) {
    if (!validAt(leaf, at)) throw new SigstoreError("the signing certificate was not valid when the signature was logged");
    issuer = issuerOf(leaf, at, trust);
    if (issuer === undefined) throw new SigstoreError("the signing certificate is not issued by a trusted certificate authority");
  }

  // 4. The certificate was logged.
  verifyCertificateTimestamp(leaf, issuer!, trust);

  return { payloadType, payload, issuer: oidcIssuer(leaf), integratedAt };
}

/** The certificate of a trusted authority that issued `leaf` and whose whole chain was valid at `at`. */
function issuerOf(leaf: Certificate, at: number, trust: TrustedRoot): Certificate | undefined {
  for (const authority of trust.authorities) {
    if (!covers(authority, at) || !authority.chain.every((c) => validAt(c, at))) continue;
    if (issuedBy(leaf, authority.chain[0]!)) return authority.chain[0]!;
  }
  return undefined;
}

// ------------------------------------------------------------ transparency log

/** Verify one transparency log entry. Returns the time the log recorded it, epoch millis. */
function verifyLogEntry(entry: Record<string, unknown>, version: number, signed: Signed, trust: TrustedRoot): number {
  const logId = base64(record(entry.logId, "logId").keyId, "logId");
  const log = trust.tlogs.get(hex(logId));
  if (log === undefined) throw new SigstoreError("the transparency log is not a trusted one");
  const integratedTime = integer(entry.integratedTime, "integratedTime");
  if (integratedTime <= 0) throw new SigstoreError("the transparency log entry has no integrated time");
  const at = integratedTime * 1000;
  if (!covers(log, at)) throw new SigstoreError("the transparency log key was not valid at the time of the entry");
  const body = base64(entry.canonicalizedBody, "canonicalizedBody");

  // The signed entry timestamp: the log's promise that it holds this body, at this time.
  if (entry.inclusionPromise === undefined) throw new SigstoreError("the transparency log entry has no signed entry timestamp");
  const promise = base64(record(entry.inclusionPromise, "inclusionPromise").signedEntryTimestamp, "signedEntryTimestamp");
  // Canonical JSON: the keys in order, no white space.
  const promised = JSON.stringify({
    body: Buffer.from(body).toString("base64"),
    integratedTime,
    logID: hex(logId),
    logIndex: integer(entry.logIndex, "logIndex"),
  });
  if (!ecdsaVerify("sha256", Buffer.from(promised, "utf8"), log.key, promise)) {
    throw new SigstoreError("the signed entry timestamp does not verify");
  }

  if (entry.inclusionProof !== undefined && entry.inclusionProof !== null) {
    verifyInclusion(record(entry.inclusionProof, "inclusionProof"), body, log);
  } else if (version >= 2) {
    throw new SigstoreError("the transparency log entry has no inclusion proof");
  }

  verifyEntryBody(body, signed);
  return at;
}

/** Check that the log entry is about this envelope: its payload, its signature and its certificate. */
function verifyEntryBody(body: Uint8Array, signed: Signed): void {
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    throw new SigstoreError("the transparency log entry is not valid JSON");
  }
  const doc = record(parsed, "log entry");
  const spec = record(doc.spec, "log entry spec");
  let payloadHash: unknown;
  let entrySignature: Uint8Array;
  let entryCertificate: unknown;
  if (doc.kind === "intoto" && doc.apiVersion === "0.0.2") {
    const content = record(spec.content, "log entry content");
    const envelope = record(content.envelope, "log entry envelope");
    if (envelope.payloadType !== signed.payloadType) throw new SigstoreError("the transparency log entry is about another payload type");
    payloadHash = content.payloadHash;
    const s = record(array(envelope.signatures, "log entry signatures", 1, 1)[0], "log entry signature");
    // This kind of entry holds the signature encoded twice.
    entrySignature = base64(Buffer.from(base64(s.sig, "log entry signature")).toString("latin1"), "log entry signature");
    entryCertificate = s.publicKey;
  } else if (doc.kind === "dsse" && doc.apiVersion === "0.0.1") {
    payloadHash = spec.payloadHash;
    const s = record(array(spec.signatures, "log entry signatures", 1, 1)[0], "log entry signature");
    entrySignature = base64(s.signature, "log entry signature");
    entryCertificate = s.verifier;
  } else {
    throw new SigstoreError("unsupported kind of transparency log entry");
  }
  const hash = record(payloadHash, "log entry payload hash");
  if (hash.algorithm !== "sha256" || hash.value !== hex(sha256(signed.payload))) {
    throw new SigstoreError("the transparency log entry is about another payload");
  }
  if (!bytesEqual(entrySignature, signed.signature)) throw new SigstoreError("the transparency log entry is about another signature");
  const pem = pemCertificate(Buffer.from(base64(entryCertificate, "log entry certificate")).toString("latin1"));
  if (pem === null || !bytesEqual(pem, signed.leaf.der)) throw new SigstoreError("the transparency log entry is about another certificate");
}

/** Verify the inclusion proof of an entry body, up to a checkpoint signed by the log (RFC 6962 and RFC 9162, section 2.1.3.2). */
function verifyInclusion(proof: Record<string, unknown>, body: Uint8Array, log: LogKey): void {
  const index = BigInt(integer(proof.logIndex, "inclusion proof index"));
  const size = BigInt(integer(proof.treeSize, "inclusion proof tree size"));
  const root = base64(proof.rootHash, "inclusion proof root");
  const hashes = array(proof.hashes, "inclusion proof hashes", 0, MAX_PROOF_HASHES).map((h) => base64(h, "inclusion proof hash"));
  if (index >= size) throw new SigstoreError("the inclusion proof does not verify");

  let fn = index;
  let sn = size - 1n;
  let r = sha256(Uint8Array.of(0x00), body);
  for (const p of hashes) {
    if (sn === 0n) throw new SigstoreError("the inclusion proof does not verify");
    if ((fn & 1n) === 1n || fn === sn) {
      r = sha256(Uint8Array.of(0x01), p, r);
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = sha256(Uint8Array.of(0x01), r, p);
    }
    fn >>= 1n;
    sn >>= 1n;
  }
  if (sn !== 0n || !bytesEqual(r, root)) throw new SigstoreError("the inclusion proof does not verify");

  // The checkpoint: a signed note that names the tree size and root the proof leads to.
  const text = record(proof.checkpoint, "checkpoint").envelope;
  if (typeof text !== "string" || text.length > MAX_CHECKPOINT_LENGTH) throw new SigstoreError("invalid checkpoint");
  const split = text.indexOf("\n\n");
  if (split === -1) throw new SigstoreError("invalid checkpoint");
  const note = text.slice(0, split + 1);
  const lines = note.split("\n");
  if (lines.length < 4 || !/^\d{1,18}$/.test(lines[1]!)) throw new SigstoreError("invalid checkpoint");
  if (BigInt(lines[1]!) !== size || !bytesEqual(base64(lines[2], "checkpoint root"), root)) {
    throw new SigstoreError("the checkpoint is not about the tree of the inclusion proof");
  }
  const signatureLines = text
    .slice(split + 2)
    .split("\n")
    .filter((l) => l !== "");
  if (signatureLines.length > MAX_CHECKPOINT_SIGNATURES) throw new SigstoreError("invalid checkpoint");
  const noteBytes = Buffer.from(note, "utf8");
  for (const line of signatureLines) {
    const m = /^\u2014 \S+ ([A-Za-z0-9+/]+={0,2})$/.exec(line);
    if (!m) throw new SigstoreError("invalid checkpoint");
    const sig = new Uint8Array(Buffer.from(m[1]!, "base64"));
    // The first four bytes say which key signed: the start of the log's id.
    if (sig.length > 4 && bytesEqual(sig.subarray(0, 4), log.id.subarray(0, 4)) && ecdsaVerify("sha256", noteBytes, log.key, sig.subarray(4))) return;
  }
  throw new SigstoreError("the checkpoint is not signed by the transparency log");
}

// -------------------------------------------------- certificate transparency

/**
 * Verify that the certificate carries a signed certificate timestamp of a
 * trusted certificate transparency log (RFC 6962, section 3.2). One is
 * enough; timestamps of logs that are not in the trusted root are passed over.
 */
function verifyCertificateTimestamp(leaf: Certificate, issuer: Certificate, trust: TrustedRoot): void {
  const ext = leaf.extensions.get(OID.sctList);
  if (!ext) throw new SigstoreError("the signing certificate has no signed certificate timestamp");
  const list = expect(parseDer(ext.value), TAG.octetString).value;
  const malformed = () => new SigstoreError("malformed signed certificate timestamp");
  if (list.length < 2 || ((list[0]! << 8) | list[1]!) !== list.length - 2) throw malformed();

  const tbs = precertificateTbs(leaf);
  const issuerKeyHash = sha256(issuer.spki);
  let count = 0;
  for (let offset = 2; offset < list.length; ) {
    if (++count > MAX_SCTS || offset + 2 > list.length) throw malformed();
    const length = (list[offset]! << 8) | list[offset + 1]!;
    const sct = list.subarray(offset + 2, offset + 2 + length);
    offset += 2 + length;
    // version(1) logId(32) timestamp(8) extensions(2+n) hash(1) signature algorithm(1) signature(2+n)
    if (sct.length !== length || length < 47) throw malformed();
    const extensionsLength = (sct[41]! << 8) | sct[42]!;
    const rest = 43 + extensionsLength;
    if (rest + 4 > sct.length) throw malformed();
    const signatureLength = (sct[rest + 2]! << 8) | sct[rest + 3]!;
    if (rest + 4 + signatureLength !== sct.length) throw malformed();
    // Version 1, SHA-256 (4) with ECDSA (3): the only form supported.
    if (sct[0] !== 0 || sct[rest] !== 4 || sct[rest + 1] !== 3) continue;
    const log = trust.ctlogs.get(hex(sct.subarray(1, 33)));
    if (log === undefined) continue;
    const timestamp = sct.subarray(33, 41);
    if (!covers(log, Number(new DataView(timestamp.buffer, timestamp.byteOffset, 8).getBigUint64(0)))) continue;
    const signedData = Buffer.concat([
      Uint8Array.of(0, 0), // version 1, certificate_timestamp
      timestamp,
      Uint8Array.of(0, 1), // precert_entry
      issuerKeyHash,
      Uint8Array.of((tbs.length >> 16) & 0xff, (tbs.length >> 8) & 0xff, tbs.length & 0xff),
      tbs,
      sct.subarray(41, rest), // the extensions, with their length
    ]);
    if (ecdsaVerify("sha256", signedData, log.key, sct.subarray(rest + 4))) return;
  }
  throw new SigstoreError("no signed certificate timestamp of a trusted log verifies");
}

/** The OIDC issuer Fulcio wrote into the certificate. */
function oidcIssuer(leaf: Certificate): string {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  try {
    const v2 = leaf.extensions.get(OID.fulcioIssuerV2);
    if (v2) return decoder.decode(expect(parseDer(v2.value), TAG.utf8String).value);
    const v1 = leaf.extensions.get(OID.fulcioIssuerV1);
    if (v1) return decoder.decode(v1.value);
  } catch (e) {
    if (e instanceof DerError || e instanceof SigstoreError) throw e;
    throw new SigstoreError("the signing certificate names no readable OIDC issuer");
  }
  throw new SigstoreError("the signing certificate names no OIDC issuer");
}

// -------------------------------------------------------------------- helpers

function expect(el: Der, tag: number): Der {
  if (el.tag !== tag) throw new DerError("unexpected element in an extension");
  return el;
}

function record(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new SigstoreError(`malformed bundle (${what})`);
  return value as Record<string, unknown>;
}

function array(value: unknown, what: string, min: number, max: number): unknown[] {
  if (!Array.isArray(value) || value.length < min || value.length > max) throw new SigstoreError(`malformed bundle (${what})`);
  return value;
}

function base64(value: unknown, what: string): Uint8Array {
  if (typeof value !== "string" || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new SigstoreError(`malformed bundle (${what})`);
  }
  return new Uint8Array(Buffer.from(value, "base64"));
}

/** A non-negative integer, as a JSON number or as the decimal string protobuf JSON writes for 64-bit values. */
function integer(value: unknown, what: string): number {
  if (typeof value === "string" && /^\d{1,15}$/.test(value)) return Number(value);
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return value;
  throw new SigstoreError(`malformed bundle (${what})`);
}
