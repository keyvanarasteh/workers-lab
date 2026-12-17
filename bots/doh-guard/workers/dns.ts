/**
 * Pure RFC 8484 DNS wire-format parser, sinkhole response synthesizer, and DoH JSON response builder.
 * Zero side effects; safe to run on Workers isolates and in Node unit tests.
 */

export const MAX_DNS_PACKET_BYTES = 512;
export const MIN_DNS_PACKET_BYTES = 12;
export const MAX_DNS_LABEL_LENGTH = 63;
export const MAX_DNS_NAME_LENGTH = 253;
export const DNS_CLASS_IN = 1;

export const DNS_TYPE = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  SRV: 33,
  HTTPS: 65,
  ANY: 255,
} as const;

export const DNS_RCODE = {
  NOERROR: 0,
  FORMERR: 1,
  SERVFAIL: 2,
  NXDOMAIN: 3,
  NOTIMP: 4,
  REFUSED: 5,
} as const;

export type DnsSinkholeMode = 'zero_ip' | 'nxdomain';

export class DnsFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DnsFormatError';
  }
}

export interface ParsedDnsQuery {
  id: number;
  flags: number;
  rd: boolean;
  qdcount: number;
  qname: string;
  qtype: number;
  qtypeName: string;
  qclass: number;
  questionEndOffset: number;
}

export interface DohJsonQuestion {
  name: string;
  type: number;
}

export interface DohJsonAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

export interface DohJsonResponse {
  Status: number;
  TC: boolean;
  RD: boolean;
  RA: boolean;
  AD: boolean;
  CD: boolean;
  Question: DohJsonQuestion[];
  Answer: DohJsonAnswer[];
  Comment?: string;
}

const QTYPE_NAMES: Record<number, string> = {
  [DNS_TYPE.A]: 'A',
  [DNS_TYPE.NS]: 'NS',
  [DNS_TYPE.CNAME]: 'CNAME',
  [DNS_TYPE.SOA]: 'SOA',
  [DNS_TYPE.PTR]: 'PTR',
  [DNS_TYPE.MX]: 'MX',
  [DNS_TYPE.TXT]: 'TXT',
  [DNS_TYPE.AAAA]: 'AAAA',
  [DNS_TYPE.SRV]: 'SRV',
  [DNS_TYPE.HTTPS]: 'HTTPS',
  [DNS_TYPE.ANY]: 'ANY',
};

const NAME_TO_QTYPE: Record<string, number> = Object.fromEntries(
  Object.entries(QTYPE_NAMES).map(([code, name]) => [name, Number(code)]),
);

const LABEL_ASCII_RE = /^[A-Za-z0-9_-]+$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function qtypeToName(qtype: number): string {
  return QTYPE_NAMES[qtype] ?? `TYPE${qtype}`;
}

export function parseQtype(raw: string | number | undefined): number | null {
  if (raw === undefined) return DNS_TYPE.A;
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw >= 1 && raw <= 65_535 ? raw : null;
  }
  const s = raw.trim().toUpperCase();
  if (!s) return DNS_TYPE.A;
  if (/^\d+$/.test(s)) {
    const n = Number(s);
    return Number.isInteger(n) && n >= 1 && n <= 65_535 ? n : null;
  }
  return NAME_TO_QTYPE[s] ?? null;
}

/** Decode an RFC 8484 `dns=` base64url query parameter while enforcing the 512-byte packet cap. */
export function decodeBase64Url(encoded: string): Uint8Array {
  const clean = encoded.trim();
  if (!clean || !BASE64URL_RE.test(clean) || clean.length % 4 === 1) {
    throw new DnsFormatError('Invalid base64url DNS payload');
  }
  // 512 raw bytes encode to at most 683 unpadded base64url characters.
  if (clean.length > 684) {
    throw new DnsFormatError('Encoded DNS packet exceeds maximum size');
  }
  const padLen = (4 - (clean.length % 4)) % 4;
  const b64 = clean.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    throw new DnsFormatError('Malformed base64url DNS payload');
  }
  if (bin.length > MAX_DNS_PACKET_BYTES) {
    throw new DnsFormatError(`DNS packet exceeds ${MAX_DNS_PACKET_BYTES} bytes`);
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function validateLabel(label: string): string {
  if (!label || label.length > MAX_DNS_LABEL_LENGTH) {
    throw new DnsFormatError('DNS label length out of bounds');
  }
  if (!LABEL_ASCII_RE.test(label)) {
    throw new DnsFormatError('DNS label contains invalid characters');
  }
  if (!label.startsWith('_') && (label.startsWith('-') || label.endsWith('-'))) {
    throw new DnsFormatError('DNS label cannot start or end with a hyphen');
  }
  return label.toLowerCase();
}

/** Encode a domain name into wire-format DNS labels terminated by a zero root byte. */
export function encodeDnsName(qname: string): Uint8Array {
  const trimmed = qname.trim().replace(/\.$/, '').toLowerCase();
  if (!trimmed || trimmed.length > MAX_DNS_NAME_LENGTH) {
    throw new DnsFormatError('DNS name length out of bounds');
  }
  const labels = trimmed.split('.').map(validateLabel);
  let totalBytes = 1;
  for (const label of labels) totalBytes += 1 + label.length;
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const label of labels) {
    out[offset++] = label.length;
    for (let i = 0; i < label.length; i++) {
      out[offset++] = label.charCodeAt(i);
    }
  }
  out[offset] = 0;
  return out;
}

/** Build a standard 1-question RFC 1035/8484 DNS query packet (useful for clients and tests). */
export function encodeDnsQuery(qname: string, qtype: number = DNS_TYPE.A, id = 0x1234): Uint8Array {
  if (!Number.isInteger(id) || id < 0 || id > 0xffff) {
    throw new DnsFormatError('DNS transaction ID must be 0..65535');
  }
  if (!Number.isInteger(qtype) || qtype < 1 || qtype > 0xffff) {
    throw new DnsFormatError('DNS QTYPE must be 1..65535');
  }
  const nameWire = encodeDnsName(qname);
  const total = MIN_DNS_PACKET_BYTES + nameWire.length + 4;
  if (total > MAX_DNS_PACKET_BYTES) {
    throw new DnsFormatError(`DNS query exceeds ${MAX_DNS_PACKET_BYTES} bytes`);
  }
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint16(0, id, false);
  view.setUint16(2, 0x0100, false); // standard query, RD=1
  view.setUint16(4, 1, false); // QDCOUNT=1
  out.set(nameWire, MIN_DNS_PACKET_BYTES);
  const qOffset = MIN_DNS_PACKET_BYTES + nameWire.length;
  view.setUint16(qOffset, qtype, false);
  view.setUint16(qOffset + 2, DNS_CLASS_IN, false);
  return out;
}

/**
 * Parse and validate an RFC 8484 DNS wire-format query packet.
 * Rejects oversized (> 512 bytes), truncated, non-query, multi-question, compressed-QNAME, and non-IN packets.
 */
export function parseDnsQuery(input: Uint8Array | ArrayBuffer): ParsedDnsQuery {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.byteLength < MIN_DNS_PACKET_BYTES) {
    throw new DnsFormatError(`DNS packet too short (${bytes.byteLength} bytes)`);
  }
  if (bytes.byteLength > MAX_DNS_PACKET_BYTES) {
    throw new DnsFormatError(`DNS packet exceeds ${MAX_DNS_PACKET_BYTES} bytes`);
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const id = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false);

  const isResponse = (flags & 0x8000) !== 0;
  const opcode = (flags >> 11) & 0x0f;
  if (isResponse) throw new DnsFormatError('Expected DNS query (QR=0), received response');
  if (opcode !== 0) throw new DnsFormatError(`Unsupported DNS opcode ${opcode}`);
  if (qdcount !== 1) throw new DnsFormatError(`Expected QDCOUNT=1, got ${qdcount}`);
  if (ancount !== 0 || nscount !== 0) {
    throw new DnsFormatError('DNS query must not contain answer or authority records');
  }

  let offset = MIN_DNS_PACKET_BYTES;
  const labels: string[] = [];
  let totalNameChars = 0;

  while (true) {
    if (offset >= bytes.byteLength) {
      throw new DnsFormatError('Truncated DNS QNAME');
    }
    const len = bytes[offset++]!;
    if (len === 0) break;
    if ((len & 0xc0) !== 0) {
      throw new DnsFormatError('Compression pointers or reserved label bits are invalid in query QNAME');
    }
    if (len > MAX_DNS_LABEL_LENGTH) {
      throw new DnsFormatError(`DNS label exceeds ${MAX_DNS_LABEL_LENGTH} bytes`);
    }
    if (offset + len > bytes.byteLength) {
      throw new DnsFormatError('Truncated DNS label');
    }
    let rawLabel = '';
    for (let i = 0; i < len; i++) {
      rawLabel += String.fromCharCode(bytes[offset + i]!);
    }
    offset += len;
    const normalizedLabel = validateLabel(rawLabel);
    totalNameChars += (labels.length > 0 ? 1 : 0) + normalizedLabel.length;
    if (totalNameChars > MAX_DNS_NAME_LENGTH) {
      throw new DnsFormatError(`DNS name exceeds ${MAX_DNS_NAME_LENGTH} characters`);
    }
    labels.push(normalizedLabel);
  }

  if (labels.length === 0) {
    throw new DnsFormatError('Empty root QNAME is not permitted');
  }
  if (offset + 4 > bytes.byteLength) {
    throw new DnsFormatError('Truncated DNS question QTYPE/QCLASS');
  }

  const qtype = view.getUint16(offset, false);
  const qclass = view.getUint16(offset + 2, false);
  if (qclass !== DNS_CLASS_IN) {
    throw new DnsFormatError(`Unsupported DNS QCLASS ${qclass}`);
  }

  return {
    id,
    flags,
    rd: (flags & 0x0100) !== 0,
    qdcount,
    qname: labels.join('.'),
    qtype,
    qtypeName: qtypeToName(qtype),
    qclass,
    questionEndOffset: offset + 4,
  };
}

/**
 * Synthesize an RFC 8484 wire-format sinkhole response:
 * - `zero_ip`: `0.0.0.0` (A), `::` (AAAA), or NODATA (`RCODE=0, ANCOUNT=0`) for other qtypes.
 * - `nxdomain`: `RCODE=3` (`NXDOMAIN`), `ANCOUNT=0`.
 */
export function synthesizeSinkholeResponse(
  query: ParsedDnsQuery,
  mode: DnsSinkholeMode = 'zero_ip',
  ttl = 60,
): Uint8Array {
  const safeTtl = Math.max(0, Math.min(86_400, Math.floor(ttl)));
  const nameWire = encodeDnsName(query.qname);
  const questionSize = nameWire.length + 4;

  const hasAnswer = mode === 'zero_ip' && (query.qtype === DNS_TYPE.A || query.qtype === DNS_TYPE.AAAA);
  const rdataLen = query.qtype === DNS_TYPE.AAAA ? 16 : 4;
  // Answer RR: 2B compression pointer (0xc00c) + 2B type + 2B class + 4B TTL + 2B rdlength + RDATA
  const answerSize = hasAnswer ? 12 + rdataLen : 0;

  const out = new Uint8Array(MIN_DNS_PACKET_BYTES + questionSize + answerSize);
  const view = new DataView(out.buffer);

  const rcode = mode === 'nxdomain' ? DNS_RCODE.NXDOMAIN : DNS_RCODE.NOERROR;
  const respFlags = 0x8000 | (query.rd ? 0x0100 : 0) | 0x0080 | rcode;

  view.setUint16(0, query.id, false);
  view.setUint16(2, respFlags, false);
  view.setUint16(4, 1, false); // QDCOUNT
  view.setUint16(6, hasAnswer ? 1 : 0, false); // ANCOUNT

  out.set(nameWire, MIN_DNS_PACKET_BYTES);
  const qMetaOffset = MIN_DNS_PACKET_BYTES + nameWire.length;
  view.setUint16(qMetaOffset, query.qtype, false);
  view.setUint16(qMetaOffset + 2, query.qclass, false);

  if (hasAnswer) {
    const aOffset = MIN_DNS_PACKET_BYTES + questionSize;
    view.setUint16(aOffset, 0xc00c, false); // pointer to question QNAME at offset 12
    view.setUint16(aOffset + 2, query.qtype, false);
    view.setUint16(aOffset + 4, DNS_CLASS_IN, false);
    view.setUint32(aOffset + 6, safeTtl, false);
    view.setUint16(aOffset + 10, rdataLen, false);
    // Remaining rdataLen bytes are already zero-initialized (0.0.0.0 or ::)
  }

  return out;
}

/** Build an `application/dns-json` sinkhole response matching RFC 8484 JSON semantics. */
export function buildDohJsonSinkholeResponse(
  qname: string,
  qtype: number = DNS_TYPE.A,
  mode: DnsSinkholeMode = 'zero_ip',
  ttl = 60,
): DohJsonResponse {
  const safeTtl = Math.max(0, Math.min(86_400, Math.floor(ttl)));
  const clean = qname.trim().replace(/\.$/, '').toLowerCase();
  const fqdn = clean ? `${clean}.` : '.';

  const answers: DohJsonAnswer[] = [];
  if (mode === 'zero_ip') {
    if (qtype === DNS_TYPE.A) {
      answers.push({ name: fqdn, type: DNS_TYPE.A, TTL: safeTtl, data: '0.0.0.0' });
    } else if (qtype === DNS_TYPE.AAAA) {
      answers.push({ name: fqdn, type: DNS_TYPE.AAAA, TTL: safeTtl, data: '::' });
    }
  }

  return {
    Status: mode === 'nxdomain' ? DNS_RCODE.NXDOMAIN : DNS_RCODE.NOERROR,
    TC: false,
    RD: true,
    RA: true,
    AD: false,
    CD: false,
    Question: [{ name: fqdn, type: qtype }],
    Answer: answers,
    Comment: mode === 'nxdomain' ? 'Blocked by DoH Guard (NXDOMAIN)' : 'Sinkholed by DoH Guard',
  };
}
