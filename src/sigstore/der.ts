/**
 * A reader for DER, the encoding of X.509 certificates: just enough to take a
 * certificate apart and to put a changed copy of one together again.
 *
 * Everything read here comes from upstream, so the reader is strict: definite
 * lengths in their shortest form only, no multi-byte tags, and every length is
 * checked against the bytes that are there. Elements are parsed one level at a
 * time, when asked for, so nesting depth costs nothing.
 */

export class DerError extends Error {}

export interface Der {
  /** The identifier octet: class, constructed bit and tag number. */
  tag: number;
  /** The whole element, header included. */
  raw: Uint8Array;
  /** The contents. */
  value: Uint8Array;
}

export const TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  oid: 0x06,
  utf8String: 0x0c,
  utcTime: 0x17,
  generalizedTime: 0x18,
  sequence: 0x30,
} as const;

/** Read the element that starts at `offset`. `next` is the offset after it. */
function readAt(bytes: Uint8Array, offset: number): { el: Der; next: number } {
  if (offset + 2 > bytes.length) throw new DerError("truncated element");
  const tag = bytes[offset]!;
  if ((tag & 0x1f) === 0x1f) throw new DerError("multi-byte tags are not supported");
  let length = bytes[offset + 1]!;
  let header = 2;
  if (length === 0x80) throw new DerError("indefinite length");
  if (length > 0x80) {
    const n = length & 0x7f;
    if (n > 4 || offset + 2 + n > bytes.length) throw new DerError("invalid length");
    length = 0;
    for (let i = 0; i < n; i++) length = length * 256 + bytes[offset + 2 + i]!;
    // DER: the shortest form only.
    if (length < 0x80 || bytes[offset + 2] === 0) throw new DerError("length is not in its shortest form");
    header += n;
  }
  const end = offset + header + length;
  if (end > bytes.length) throw new DerError("element is longer than its container");
  return { el: { tag, raw: bytes.subarray(offset, end), value: bytes.subarray(offset + header, end) }, next: end };
}

/** Parse bytes that hold exactly one element. */
export function parseDer(bytes: Uint8Array): Der {
  const { el, next } = readAt(bytes, 0);
  if (next !== bytes.length) throw new DerError("bytes after the element");
  return el;
}

/** The elements inside a constructed element. */
export function children(el: Der): Der[] {
  if ((el.tag & 0x20) === 0) throw new DerError("not a constructed element");
  const out: Der[] = [];
  for (let offset = 0; offset < el.value.length; ) {
    const { el: child, next } = readAt(el.value, offset);
    out.push(child);
    offset = next;
  }
  return out;
}

export function expectTag(el: Der | undefined, tag: number, what: string): Der {
  if (el === undefined || el.tag !== tag) throw new DerError(`${what}: unexpected element`);
  return el;
}

/** An OBJECT IDENTIFIER in dotted form. */
export function oid(el: Der): string {
  expectTag(el, TAG.oid, "object identifier");
  const v = el.value;
  if (v.length === 0 || (v[v.length - 1]! & 0x80) !== 0) throw new DerError("invalid object identifier");
  const arcs: number[] = [];
  let n = 0;
  let started = false;
  for (const b of v) {
    if (!started && b === 0x80) throw new DerError("invalid object identifier");
    started = true;
    n = n * 128 + (b & 0x7f);
    if (n > Number.MAX_SAFE_INTEGER) throw new DerError("object identifier arc too large");
    if ((b & 0x80) === 0) {
      arcs.push(n);
      n = 0;
      started = false;
    }
  }
  const first = arcs[0]!;
  const head = first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  return [...head, ...arcs.slice(1)].join(".");
}

/** The bytes of a BIT STRING that has no unused bits (keys and signatures). */
export function bitStringBytes(el: Der): Uint8Array {
  expectTag(el, TAG.bitString, "bit string");
  if (el.value.length < 1 || el.value[0] !== 0) throw new DerError("bit string with unused bits");
  return el.value.subarray(1);
}

/** Epoch millis of a UTCTime or GeneralizedTime in the one form DER allows (seconds, "Z"). */
export function time(el: Der): number {
  const text = ascii(el.value);
  let m: RegExpExecArray | null;
  let year: number;
  if (el.tag === TAG.utcTime) {
    m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (!m) throw new DerError("invalid UTCTime");
    year = Number(m[1]) + (Number(m[1]) < 50 ? 2000 : 1900);
  } else if (el.tag === TAG.generalizedTime) {
    m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(text);
    if (!m) throw new DerError("invalid GeneralizedTime");
    year = Number(m[1]);
  } else {
    throw new DerError("not a time");
  }
  const [month, day, hour, minute, second] = [Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])];
  const t = Date.UTC(year, month - 1, day, hour, minute, second);
  const d = new Date(t);
  // Date.UTC rolls an impossible date over; such a time is not accepted.
  if (d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day || hour > 23 || minute > 59 || second > 59) {
    throw new DerError("invalid time");
  }
  return t;
}

function ascii(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) {
    if (b > 0x7e || b < 0x20) throw new DerError("not printable ASCII");
    s += String.fromCharCode(b);
  }
  return s;
}

/** Encode one element. */
export function encodeDer(tag: number, ...contents: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const c of contents) length += c.length;
  const header = [tag];
  if (length < 0x80) {
    header.push(length);
  } else {
    const bytes: number[] = [];
    for (let n = length; n > 0; n = Math.floor(n / 256)) bytes.unshift(n % 256);
    header.push(0x80 | bytes.length, ...bytes);
  }
  const out = new Uint8Array(header.length + length);
  out.set(header, 0);
  let offset = header.length;
  for (const c of contents) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}
