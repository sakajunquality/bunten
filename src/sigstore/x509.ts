/**
 * X.509 certificates as Sigstore uses them: ECDSA keys and signatures only.
 * A certificate is taken apart with the DER reader, because the parts a
 * Sigstore verifier needs (the Fulcio extensions, the embedded certificate
 * timestamps, the exact bytes that were signed) are not what a general
 * certificate API hands out.
 */

import { createHash, createPublicKey, type KeyObject, verify } from "node:crypto";
import { bitStringBytes, children, type Der, DerError, encodeDer, expectTag, oid, parseDer, TAG, time } from "./der.ts";

export const OID = {
  ecdsaSha256: "1.2.840.10045.4.3.2",
  ecdsaSha384: "1.2.840.10045.4.3.3",
  ecdsaSha512: "1.2.840.10045.4.3.4",
  keyUsage: "2.5.29.15",
  subjectAltName: "2.5.29.17",
  basicConstraints: "2.5.29.19",
  extKeyUsage: "2.5.29.37",
  codeSigning: "1.3.6.1.5.5.7.3.3",
  /** The list of signed certificate timestamps embedded in a certificate (RFC 6962). */
  sctList: "1.3.6.1.4.1.11129.2.4.2",
  /** Fulcio: the OIDC issuer of the identity, as raw text. */
  fulcioIssuerV1: "1.3.6.1.4.1.57264.1.1",
  /** Fulcio: the OIDC issuer of the identity, as a DER UTF8String. */
  fulcioIssuerV2: "1.3.6.1.4.1.57264.1.8",
} as const;

const SIGNATURE_HASH: Record<string, string> = {
  [OID.ecdsaSha256]: "sha256",
  [OID.ecdsaSha384]: "sha384",
  [OID.ecdsaSha512]: "sha512",
};

/** The critical extensions this code knows how to honor. Any other critical extension fails the certificate. */
const KNOWN_CRITICAL: ReadonlySet<string> = new Set([OID.keyUsage, OID.subjectAltName, OID.basicConstraints, OID.extKeyUsage]);

export interface Extension {
  critical: boolean;
  /** The contents of the extension's OCTET STRING. */
  value: Uint8Array;
}

export interface Certificate {
  der: Uint8Array;
  /** The part that is signed, as it stands in the certificate. */
  tbs: Der;
  /** Hash of the signature algorithm ("sha256", ...). */
  signatureHash: string;
  signature: Uint8Array;
  /** Issuer and subject names as their DER bytes: names are compared, never read. */
  issuer: Uint8Array;
  subject: Uint8Array;
  /** Epoch millis. */
  notBefore: number;
  notAfter: number;
  /** The SubjectPublicKeyInfo, DER. */
  spki: Uint8Array;
  key: KeyObject;
  extensions: Map<string, Extension>;
  /** basicConstraints says this is a CA. */
  ca: boolean;
}

/** Import a DER SubjectPublicKeyInfo. Only elliptic-curve keys are accepted. */
export function ecPublicKey(spki: Uint8Array): KeyObject {
  let key: KeyObject;
  try {
    key = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  } catch {
    throw new DerError("invalid public key");
  }
  if (key.asymmetricKeyType !== "ec") throw new DerError("not an ECDSA key");
  return key;
}

/** Verify an ECDSA signature in its DER form. False for any signature that does not verify, malformed ones included. */
export function ecdsaVerify(hash: string, data: Uint8Array, key: KeyObject, signature: Uint8Array): boolean {
  try {
    return verify(hash, data, key, signature);
  } catch {
    return false;
  }
}

export function sha256(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Parse a version 3 certificate. Throws {@link DerError} for anything else. */
export function parseCertificate(der: Uint8Array): Certificate {
  const cert = children(expectTag(parseDer(der), TAG.sequence, "certificate"));
  if (cert.length !== 3) throw new DerError("certificate: unexpected structure");
  const tbs = expectTag(cert[0], TAG.sequence, "tbsCertificate");
  const outerAlgorithm = expectTag(cert[1], TAG.sequence, "signatureAlgorithm");
  const signature = bitStringBytes(cert[2]!);

  const fields = children(tbs);
  // [0] version, serial, signature, issuer, validity, subject, subjectPublicKeyInfo, ... [3] extensions
  const version = expectTag(fields[0], 0xa0, "version");
  const versionNumber = expectTag(children(version)[0], TAG.integer, "version");
  if (versionNumber.value.length !== 1 || versionNumber.value[0] !== 2) throw new DerError("not a version 3 certificate");
  expectTag(fields[1], TAG.integer, "serialNumber");
  const innerAlgorithm = expectTag(fields[2], TAG.sequence, "signature");
  if (!bytesEqual(innerAlgorithm.raw, outerAlgorithm.raw)) throw new DerError("signature algorithms differ");
  const signatureHash = SIGNATURE_HASH[oid(children(outerAlgorithm)[0]!)];
  if (signatureHash === undefined) throw new DerError("unsupported signature algorithm");
  const issuer = expectTag(fields[3], TAG.sequence, "issuer");
  const validity = children(expectTag(fields[4], TAG.sequence, "validity"));
  if (validity.length !== 2) throw new DerError("validity: unexpected structure");
  const subject = expectTag(fields[5], TAG.sequence, "subject");
  const spki = expectTag(fields[6], TAG.sequence, "subjectPublicKeyInfo");

  const extensions = new Map<string, Extension>();
  const wrapper = fields.slice(7).find((f) => f.tag === 0xa3);
  if (wrapper) {
    for (const ext of children(expectTag(children(wrapper)[0], TAG.sequence, "extensions"))) {
      const parts = children(expectTag(ext, TAG.sequence, "extension"));
      const id = oid(parts[0]!);
      const critical = parts.length === 3;
      if (critical && (parts[1]!.tag !== TAG.boolean || parts[1]!.value.length !== 1 || parts[1]!.value[0] !== 0xff)) {
        throw new DerError("extension: invalid critical flag");
      }
      if (parts.length !== 2 && parts.length !== 3) throw new DerError("extension: unexpected structure");
      const value = expectTag(parts[parts.length - 1], TAG.octetString, "extension value").value;
      if (extensions.has(id)) throw new DerError("extension appears twice");
      if (critical && !KNOWN_CRITICAL.has(id)) throw new DerError("unknown critical extension");
      extensions.set(id, { critical, value });
    }
  }

  let ca = false;
  const basic = extensions.get(OID.basicConstraints);
  if (basic) {
    const first = children(expectTag(parseDer(basic.value), TAG.sequence, "basicConstraints"))[0];
    ca = first !== undefined && first.tag === TAG.boolean && first.value.length === 1 && first.value[0] === 0xff;
  }

  return {
    der,
    tbs,
    signatureHash,
    signature,
    issuer: issuer.raw,
    subject: subject.raw,
    notBefore: time(validity[0]!),
    notAfter: time(validity[1]!),
    spki: spki.raw,
    key: ecPublicKey(spki.raw),
    extensions,
    ca,
  };
}

/** Whether `issuer` issued `cert`: the names match, the issuer is a CA, and its key made the signature. */
export function issuedBy(cert: Certificate, issuer: Certificate): boolean {
  return issuer.ca && bytesEqual(cert.issuer, issuer.subject) && ecdsaVerify(cert.signatureHash, cert.tbs.raw, issuer.key, cert.signature);
}

export function validAt(cert: Certificate, at: number): boolean {
  return cert.notBefore <= at && at <= cert.notAfter;
}

/** Whether the certificate may be used for code signing (extended key usage). */
export function allowsCodeSigning(cert: Certificate): boolean {
  const eku = cert.extensions.get(OID.extKeyUsage);
  if (!eku) return false;
  return children(expectTag(parseDer(eku.value), TAG.sequence, "extKeyUsage")).some((usage) => oid(usage) === OID.codeSigning);
}

/**
 * The to-be-signed bytes of the precertificate a certificate was made from:
 * the same bytes without the extension that holds the certificate timestamps.
 * This is what a certificate transparency log signs (RFC 6962, section 3.2).
 */
export function precertificateTbs(cert: Certificate): Uint8Array {
  const fields = children(cert.tbs);
  const rebuilt = fields.map((field) => {
    if (field.tag !== 0xa3) return field.raw;
    const kept = children(children(field)[0]!).filter((ext) => oid(children(ext)[0]!) !== OID.sctList);
    return encodeDer(0xa3, encodeDer(TAG.sequence, ...kept.map((ext) => ext.raw)));
  });
  return encodeDer(TAG.sequence, ...rebuilt);
}

/** Decode the PEM text of one certificate into DER, or null if it is not that. */
export function pemCertificate(text: string): Uint8Array | null {
  const m = /^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)-----END CERTIFICATE-----\n?$/.exec(text.replace(/\r\n/g, "\n"));
  return m ? new Uint8Array(Buffer.from(m[1]!.replace(/\n/g, ""), "base64")) : null;
}
