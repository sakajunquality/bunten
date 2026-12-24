/**
 * The check of an npm provenance attestation: a SLSA provenance statement,
 * signed through Sigstore, that says which build produced a tarball.
 *
 * A version passes when the registry's attestation document holds at least
 * one provenance attestation and every one it holds
 *
 * - is a Sigstore bundle that verifies against the operator's trusted root
 *   (see `sigstore/bundle.ts`),
 * - was signed by an identity of an allowed OIDC issuer (the CI system the
 *   build ran on), and
 * - is an in-toto statement with a SLSA provenance predicate whose subject is
 *   this package, this version and the SHA-512 digest the tarball must have.
 *
 * The digest is the one the fill compares the downloaded bytes with, so the
 * bytes that are stored are the bytes the statement is about. For that the
 * metadata has to name exactly one SHA-512 digest (the caller sees to it):
 * the fill accepts any digest the metadata lists.
 *
 * What is not checked: which repository or workflow built the package. The
 * statement proves that a build on an allowed CI system produced these bytes
 * and that the registry accepted them, not that it was the right build. The
 * registry's own publish attestation (signed with a registry key, not through
 * Fulcio) is not looked at.
 *
 * The document comes from upstream and is not trusted. Every reason returned
 * is a fixed text: nothing from the document is echoed.
 */

import { SigstoreError, verifyBundle } from "../sigstore/bundle.ts";
import type { TrustedRoot } from "../sigstore/trust.ts";

const SLSA_PREDICATES: ReadonlySet<string> = new Set(["https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"]);
const STATEMENT_TYPES: ReadonlySet<string> = new Set(["https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1"]);
const IN_TOTO_PAYLOAD = "application/vnd.in-toto+json";
/** The registry holds one or two attestations for a version. */
const MAX_ATTESTATIONS = 16;
const MAX_SUBJECTS = 16;

export interface ProvenanceTrust {
  root: TrustedRoot;
  /** OIDC issuers whose identities may sign provenance. */
  issuers: readonly string[];
}

export interface ProvenanceSubject {
  /** The npm package name. */
  name: string;
  version: string;
  /** The SHA-512 digests the tarball may have, lowercase hex. */
  sha512: readonly string[];
}

/**
 * Why the attestation document does not prove the provenance of the subject,
 * or null if it does.
 */
export function provenanceProblem(document: unknown, subject: ProvenanceSubject, trust: ProvenanceTrust): string | null {
  const list = own(document, "attestations");
  if (!Array.isArray(list) || list.length > MAX_ATTESTATIONS) return "the attestation document is malformed";
  const provenance = list.filter((a) => {
    const type = own(a, "predicateType");
    return typeof type === "string" && SLSA_PREDICATES.has(type);
  });
  if (provenance.length === 0) return "the registry has no provenance attestation for it";

  const purl = `pkg:npm/${subject.name.replace(/^@/, "%40")}@${subject.version}`;
  for (const attestation of provenance) {
    let payload: Uint8Array;
    try {
      const verified = verifyBundle(own(attestation, "bundle"), trust.root);
      if (verified.payloadType !== IN_TOTO_PAYLOAD) return "the attestation is not an in-toto statement";
      if (!trust.issuers.includes(verified.issuer)) return "the attestation is signed by an identity of an OIDC issuer that is not allowed";
      payload = verified.payload;
    } catch (e) {
      if (e instanceof SigstoreError) return e.message;
      throw e;
    }

    let statement: unknown;
    try {
      statement = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payload));
    } catch {
      return "the attestation is not valid JSON";
    }
    const type = own(statement, "_type");
    const predicateType = own(statement, "predicateType");
    if (typeof type !== "string" || !STATEMENT_TYPES.has(type)) return "the attestation is not an in-toto statement";
    // The type next to the bundle is not signed; this one is.
    if (typeof predicateType !== "string" || !SLSA_PREDICATES.has(predicateType)) return "the signed statement is not a provenance statement";
    const subjects = own(statement, "subject");
    if (!Array.isArray(subjects) || subjects.length > MAX_SUBJECTS) return "the attestation is malformed";
    const about = subjects.some((s) => {
      const digest = own(own(s, "digest"), "sha512");
      return own(s, "name") === purl && typeof digest === "string" && subject.sha512.includes(digest.toLowerCase());
    });
    if (!about) return "the attestation is about another package, version or file";
  }
  return null;
}

/** An own property of a JSON object, or undefined. */
function own(o: unknown, key: string): unknown {
  return typeof o === "object" && o !== null && !Array.isArray(o) && Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
}
