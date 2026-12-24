/**
 * The trust anchors of a Sigstore instance, read from its `trusted_root.json`:
 * the Fulcio certificate authorities, the keys of the Rekor transparency logs
 * and the keys of the certificate transparency logs, each with the period it
 * is valid for.
 *
 * bunten does not fetch this file and has no copy built in: the operator
 * supplies it (it is distributed through Sigstore's TUF repository), so what
 * bunten trusts is exactly what the operator gave it.
 */

import type { KeyObject } from "node:crypto";
import { DerError } from "./der.ts";
import { bytesEqual, type Certificate, ecPublicKey, issuedBy, parseCertificate, sha256 } from "./x509.ts";

/** Largest trusted root file read. The public one is under 10 kB. */
export const MAX_TRUSTED_ROOT_BYTES = 1024 * 1024;

export interface Period {
  /** Epoch millis. */
  start: number;
  /** Epoch millis; infinite when the root names no end. */
  end: number;
}

export interface LogKey extends Period {
  key: KeyObject;
  /** The log's id: the SHA-256 of its public key. */
  id: Uint8Array;
}

export interface CertificateAuthority extends Period {
  /** From the certificate that issues signing certificates up to the self-signed root. */
  chain: Certificate[];
}

export interface TrustedRoot {
  authorities: CertificateAuthority[];
  /** Transparency logs (Rekor) by the hex form of their id. */
  tlogs: Map<string, LogKey>;
  /** Certificate transparency logs by the hex form of their id. */
  ctlogs: Map<string, LogKey>;
}

export function covers(period: Period, at: number): boolean {
  return period.start <= at && at <= period.end;
}

/**
 * Parse a `trusted_root.json`. Throws an Error that says what is wrong with
 * it. A log whose key type is not supported (anything but ECDSA P-256) is left
 * out: a bundle that needs it does not verify. A root that leaves no
 * certificate authority, no transparency log or no certificate transparency
 * log is an error, because nothing could ever verify against it.
 */
export function parseTrustedRoot(text: string): TrustedRoot {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error("not valid JSON");
  }
  const root = record(doc, "the document");
  if (typeof root.mediaType !== "string" || !root.mediaType.startsWith("application/vnd.dev.sigstore.trustedroot")) {
    throw new Error("mediaType is not that of a Sigstore trusted root");
  }

  const authorities = array(root.certificateAuthorities, "certificateAuthorities").map((entry, i) => {
    const what = `certificateAuthorities[${i}]`;
    const ca = record(entry, what);
    const certs = array(record(ca.certChain, `${what}.certChain`).certificates, `${what}.certChain.certificates`);
    if (certs.length === 0) throw new Error(`${what}: empty certificate chain`);
    let chain: Certificate[];
    try {
      chain = certs.map((c, j) => parseCertificate(base64(record(c, `${what} certificate ${j}`).rawBytes, `${what} certificate ${j}`)));
    } catch (e) {
      throw new Error(`${what}: ${e instanceof DerError ? e.message : errMsg(e)}`);
    }
    for (let j = 0; j < chain.length; j++) {
      // The last certificate is the root: it signs itself.
      if (!issuedBy(chain[j]!, chain[j + 1] ?? chain[j]!)) throw new Error(`${what}: certificate ${j} is not issued by the next one in the chain`);
    }
    return { chain, ...period(ca.validFor, what) };
  });

  const logs = (value: unknown, name: string): Map<string, LogKey> => {
    const out = new Map<string, LogKey>();
    array(value, name).forEach((entry, i) => {
      const what = `${name}[${i}]`;
      const log = record(entry, what);
      const publicKey = record(log.publicKey, `${what}.publicKey`);
      if (publicKey.keyDetails !== "PKIX_ECDSA_P256_SHA_256") return;
      const spki = base64(publicKey.rawBytes, `${what}.publicKey.rawBytes`);
      let key: KeyObject;
      try {
        key = ecPublicKey(spki);
      } catch (e) {
        throw new Error(`${what}: ${errMsg(e)}`);
      }
      const id = sha256(spki);
      if (!bytesEqual(id, base64(record(log.logId, `${what}.logId`).keyId, `${what}.logId.keyId`))) {
        throw new Error(`${what}: logId is not the SHA-256 of the public key`);
      }
      out.set(hex(id), { key, id, ...period(publicKey.validFor, what) });
    });
    return out;
  };
  const tlogs = logs(root.tlogs, "tlogs");
  const ctlogs = logs(root.ctlogs, "ctlogs");

  if (authorities.length === 0) throw new Error("no certificate authority");
  if (tlogs.size === 0) throw new Error("no transparency log with a supported key (ECDSA P-256)");
  if (ctlogs.size === 0) throw new Error("no certificate transparency log with a supported key (ECDSA P-256)");
  return { authorities, tlogs, ctlogs };
}

function period(value: unknown, what: string): Period {
  const v = record(value, `${what}.validFor`);
  const start = typeof v.start === "string" ? Date.parse(v.start) : Number.NaN;
  const end = v.end === undefined ? Number.POSITIVE_INFINITY : typeof v.end === "string" ? Date.parse(v.end) : Number.NaN;
  if (Number.isNaN(start) || Number.isNaN(end)) throw new Error(`${what}.validFor: invalid time`);
  return { start, end };
}

function record(value: unknown, what: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error(`${what} is not an object`);
  return value as Record<string, unknown>;
}

function array(value: unknown, what: string): unknown[] {
  if (!Array.isArray(value)) throw new Error(`${what} is not a list`);
  return value;
}

function base64(value: unknown, what: string): Uint8Array {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error(`${what} is not base64`);
  return new Uint8Array(Buffer.from(value, "base64"));
}

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
