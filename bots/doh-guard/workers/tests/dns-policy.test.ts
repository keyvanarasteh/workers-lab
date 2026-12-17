import { test } from 'node:test';
import assert from 'node:assert/strict';
import { UserError } from '@workers-lab/engine';
import {
  buildDohJsonSinkholeResponse,
  decodeBase64Url,
  DNS_CLASS_IN,
  DNS_RCODE,
  DNS_TYPE,
  DnsFormatError,
  encodeDnsQuery,
  MAX_DNS_PACKET_BYTES,
  parseDnsQuery,
  parseQtype,
  qtypeToName,
  synthesizeSinkholeResponse,
} from '../dns';
import {
  CURATED_FEEDS,
  FeedSecurityError,
  fetchThreatFeed,
  isAllowedFeedUrl,
  parseThreatFeed,
} from '../feeds';
import {
  domainMatchesRule,
  evaluatePolicy,
  normalizeDomain,
  requireValidDomain,
  validateFirewallMode,
  validateSinkholeMode,
  type PolicySnapshot,
} from '../policy';

const isDnsFormatError = (e: unknown): boolean => e instanceof DnsFormatError;
const isUserError = (e: unknown): boolean => e instanceof UserError;
const isFeedSecurityError = (e: unknown): boolean => e instanceof FeedSecurityError;

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

test('dns: parses valid A and AAAA RFC 8484 queries and decodes base64url', () => {
  const pktA = encodeDnsQuery('Ads.Example.COM.', DNS_TYPE.A, 0x4242);
  const parsedA = parseDnsQuery(pktA);
  assert.equal(parsedA.id, 0x4242);
  assert.equal(parsedA.rd, true);
  assert.equal(parsedA.qdcount, 1);
  assert.equal(parsedA.qname, 'ads.example.com');
  assert.equal(parsedA.qtype, DNS_TYPE.A);
  assert.equal(parsedA.qtypeName, 'A');
  assert.equal(parsedA.qclass, DNS_CLASS_IN);

  const b64u = toBase64Url(pktA);
  const roundtrip = parseDnsQuery(decodeBase64Url(b64u));
  assert.equal(roundtrip.qname, 'ads.example.com');
  assert.equal(roundtrip.id, 0x4242);

  const pktAAAA = encodeDnsQuery('tracker.example.org', DNS_TYPE.AAAA, 0xbeef);
  const parsedAAAA = parseDnsQuery(pktAAAA);
  assert.equal(parsedAAAA.qtype, DNS_TYPE.AAAA);
  assert.equal(parsedAAAA.qtypeName, 'AAAA');

  // Tolerates EDNS0 OPT additional record (ARCOUNT=1) after question section
  const withEdns = new Uint8Array(pktA.length + 11);
  withEdns.set(pktA, 0);
  new DataView(withEdns.buffer).setUint16(10, 1, false);
  assert.equal(parseDnsQuery(withEdns).qname, 'ads.example.com');

  assert.equal(parseQtype('aaaa'), DNS_TYPE.AAAA);
  assert.equal(parseQtype('16'), DNS_TYPE.TXT);
  assert.equal(parseQtype('bad-type'), null);
  assert.equal(qtypeToName(DNS_TYPE.HTTPS), 'HTTPS');
});

test('dns: synthesizes wire sinkhole responses for zero_ip (0.0.0.0 / :: / NODATA) and nxdomain', () => {
  const qA = parseDnsQuery(encodeDnsQuery('malware.example.com', DNS_TYPE.A, 0x1122));
  const respA = synthesizeSinkholeResponse(qA, 'zero_ip', 120);
  const viewA = new DataView(respA.buffer);
  assert.equal(viewA.getUint16(0, false), 0x1122);
  assert.equal((viewA.getUint16(2, false) & 0x800f), 0x8000); // QR=1, RCODE=NOERROR
  assert.equal(viewA.getUint16(4, false), 1);
  assert.equal(viewA.getUint16(6, false), 1); // ANCOUNT=1
  const ansA = qA.questionEndOffset;
  assert.equal(viewA.getUint16(ansA, false), 0xc00c);
  assert.equal(viewA.getUint16(ansA + 2, false), DNS_TYPE.A);
  assert.equal(viewA.getUint16(ansA + 4, false), DNS_CLASS_IN);
  assert.equal(viewA.getUint32(ansA + 6, false), 120);
  assert.equal(viewA.getUint16(ansA + 10, false), 4);
  assert.deepEqual([...respA.slice(ansA + 12)], [0, 0, 0, 0]);

  const qAAAA = parseDnsQuery(encodeDnsQuery('malware.example.com', DNS_TYPE.AAAA, 0x3344));
  const respAAAA = synthesizeSinkholeResponse(qAAAA, 'zero_ip', 60);
  const viewAAAA = new DataView(respAAAA.buffer);
  assert.equal(viewAAAA.getUint16(6, false), 1);
  const ansAAAA = qAAAA.questionEndOffset;
  assert.equal(viewAAAA.getUint16(ansAAAA + 2, false), DNS_TYPE.AAAA);
  assert.equal(viewAAAA.getUint16(ansAAAA + 10, false), 16);
  assert.deepEqual([...respAAAA.slice(ansAAAA + 12)], new Array(16).fill(0));

  const qTxt = parseDnsQuery(encodeDnsQuery('malware.example.com', DNS_TYPE.TXT, 0x5566));
  const respTxtZero = synthesizeSinkholeResponse(qTxt, 'zero_ip', 60);
  const viewTxt = new DataView(respTxtZero.buffer);
  assert.equal((viewTxt.getUint16(2, false) & 0x0f), DNS_RCODE.NOERROR);
  assert.equal(viewTxt.getUint16(6, false), 0); // NODATA

  const respNx = synthesizeSinkholeResponse(qA, 'nxdomain', 60);
  const viewNx = new DataView(respNx.buffer);
  assert.equal((viewNx.getUint16(2, false) & 0x0f), DNS_RCODE.NXDOMAIN);
  assert.equal(viewNx.getUint16(6, false), 0);
});

test('dns: builds RFC 8484 JSON sinkhole responses accurately', () => {
  const jsonA = buildDohJsonSinkholeResponse('ads.example.com', DNS_TYPE.A, 'zero_ip', 90);
  assert.equal(jsonA.Status, DNS_RCODE.NOERROR);
  assert.equal(jsonA.Question[0]?.name, 'ads.example.com.');
  assert.equal(jsonA.Answer[0]?.data, '0.0.0.0');
  assert.equal(jsonA.Answer[0]?.TTL, 90);

  const jsonAAAA = buildDohJsonSinkholeResponse('ads.example.com.', DNS_TYPE.AAAA, 'zero_ip', 60);
  assert.equal(jsonAAAA.Answer[0]?.data, '::');

  const jsonTxt = buildDohJsonSinkholeResponse('ads.example.com', DNS_TYPE.TXT, 'zero_ip', 60);
  assert.equal(jsonTxt.Status, DNS_RCODE.NOERROR);
  assert.equal(jsonTxt.Answer.length, 0);

  const jsonNx = buildDohJsonSinkholeResponse('ads.example.com', DNS_TYPE.A, 'nxdomain');
  assert.equal(jsonNx.Status, DNS_RCODE.NXDOMAIN);
  assert.equal(jsonNx.Answer.length, 0);
});

test('dns: rejects malformed, truncated, and oversized packets cleanly', () => {
  // Too short (< 12 bytes)
  assert.throws(() => parseDnsQuery(new Uint8Array(11)), isDnsFormatError);

  // Oversized (> 512 bytes)
  const oversized = new Uint8Array(MAX_DNS_PACKET_BYTES + 1);
  oversized.set(encodeDnsQuery('example.com', DNS_TYPE.A), 0);
  assert.throws(() => parseDnsQuery(oversized), isDnsFormatError);

  // QR=1 (response packet sent as query)
  const qrResponse = encodeDnsQuery('example.com', DNS_TYPE.A);
  qrResponse[2] = 0x81;
  assert.throws(() => parseDnsQuery(qrResponse), isDnsFormatError);

  // QDCOUNT != 1
  const twoQuestions = encodeDnsQuery('example.com', DNS_TYPE.A);
  twoQuestions[5] = 2;
  assert.throws(() => parseDnsQuery(twoQuestions), isDnsFormatError);

  // Compression pointer in query QNAME (0xc0)
  const compressed = new Uint8Array(18);
  compressed[5] = 1;
  compressed[12] = 0xc0;
  compressed[13] = 0x0c;
  assert.throws(() => parseDnsQuery(compressed), isDnsFormatError);

  // Truncated label (declared length 63 with fewer bytes remaining)
  const badLen = new Uint8Array(20);
  badLen[5] = 1;
  badLen[12] = 63;
  assert.throws(() => parseDnsQuery(badLen), isDnsFormatError);

  // Empty root QNAME (0x00 at offset 12)
  const rootQuery = new Uint8Array(17);
  rootQuery[5] = 1;
  rootQuery[12] = 0;
  rootQuery[14] = 1;
  rootQuery[16] = 1;
  assert.throws(() => parseDnsQuery(rootQuery), isDnsFormatError);

  // Non-IN QCLASS
  const nonIn = encodeDnsQuery('example.com', DNS_TYPE.A);
  nonIn[nonIn.length - 1] = 3; // CHAOS
  assert.throws(() => parseDnsQuery(nonIn), isDnsFormatError);

  // Truncated QTYPE/QCLASS
  const truncatedMeta = encodeDnsQuery('example.com', DNS_TYPE.A).slice(0, -2);
  assert.throws(() => parseDnsQuery(truncatedMeta), isDnsFormatError);

  // Invalid or oversized base64url query parameter
  assert.throws(() => decodeBase64Url(''), isDnsFormatError);
  assert.throws(() => decodeBase64Url('bad=padding=='), isDnsFormatError);
  assert.throws(() => decodeBase64Url('A'.repeat(690)), isDnsFormatError);
});

test('policy: domain normalization, validation, and rule precedence', () => {
  assert.equal(normalizeDomain('  Sub.Example.COM.  '), 'sub.example.com');
  assert.equal(normalizeDomain('xn--nxasmq6b.example'), 'xn--nxasmq6b.example');
  for (const invalid of ['', 'localhost', '127.0.0.1', 'a..b.com', '-bad.com', 'https://evil.com', 'a'.repeat(64) + '.com']) {
    assert.equal(normalizeDomain(invalid), null, `expected invalid: ${invalid}`);
  }
  assert.throws(() => requireValidDomain('127.0.0.1'), isUserError);
  assert.equal(validateFirewallMode('STRICT'), 'strict');
  assert.throws(() => validateFirewallMode('turbo'), isUserError);
  assert.equal(validateSinkholeMode('nxdomain'), 'nxdomain');
  assert.throws(() => validateSinkholeMode('drop'), isUserError);

  // Subdomain label-boundary matching
  assert.equal(domainMatchesRule('a.b.ads.example.com', 'ads.example.com', true), true);
  assert.equal(domainMatchesRule('notads.example.com', 'ads.example.com', true), false);
  assert.equal(domainMatchesRule('sub.exact.example.com', 'exact.example.com', false), false);
  assert.equal(domainMatchesRule('exact.example.com', 'exact.example.com', false), true);

  const baseSnapshot: PolicySnapshot = {
    mode: 'normal',
    sinkholeMode: 'zero_ip',
    rules: [
      { domain: 'bad.example.com', action: 'block', category: 'malware', matchSubdomains: true },
      { domain: 'safe.bad.example.com', action: 'allow', category: 'custom-allow', matchSubdomains: true },
      { domain: 'exact-only.example.org', action: 'block', category: 'phishing', matchSubdomains: false },
    ],
  };

  // Invalid domain fails closed
  assert.equal(evaluatePolicy('http://127.0.0.1', baseSnapshot).decision, 'DENY');

  // Blocklist + subdomain match
  const blocked = evaluatePolicy('c2.bad.example.com', baseSnapshot);
  assert.equal(blocked.decision, 'SINKHOLE');
  assert.equal(blocked.matchedRule, 'bad.example.com');

  // Allowlist overrides blocklist
  const allowed = evaluatePolicy('api.safe.bad.example.com', baseSnapshot);
  assert.equal(allowed.decision, 'ALLOW');
  assert.equal(allowed.matchedRule, 'safe.bad.example.com');

  // Exact-only block rule does not block subdomain
  assert.equal(evaluatePolicy('exact-only.example.org', baseSnapshot).decision, 'SINKHOLE');
  assert.equal(evaluatePolicy('ok.exact-only.example.org', baseSnapshot).decision, 'ALLOW');

  // Strict mode catches tracker patterns that normal mode allows
  assert.equal(evaluatePolicy('telemetry.service.example', baseSnapshot).decision, 'ALLOW');
  const strictVerdict = evaluatePolicy('telemetry.service.example', { ...baseSnapshot, mode: 'strict' });
  assert.equal(strictVerdict.decision, 'SINKHOLE');
  assert.equal(strictVerdict.category, 'strict-tracker');

  // Lockdown mode default-denies with configured sinkhole mode, while allowlist still passes
  const lockdownZero = evaluatePolicy('unknown.example.net', { ...baseSnapshot, mode: 'lockdown', sinkholeMode: 'zero_ip' });
  assert.equal(lockdownZero.decision, 'SINKHOLE');
  assert.equal(lockdownZero.matchedRule, 'mode:lockdown');

  const lockdownNx = evaluatePolicy('unknown.example.net', { ...baseSnapshot, mode: 'lockdown', sinkholeMode: 'nxdomain' });
  assert.equal(lockdownNx.decision, 'NXDOMAIN');

  const lockdownAllowed = evaluatePolicy('safe.bad.example.com', { ...baseSnapshot, mode: 'lockdown', sinkholeMode: 'nxdomain' });
  assert.equal(lockdownAllowed.decision, 'ALLOW');
});

test('feeds: enforces SSRF isPublicTarget + host allowlist and bounded parsing', async () => {
  for (const feed of CURATED_FEEDS) {
    assert.equal(isAllowedFeedUrl(feed.url), true, `curated feed should be allowed: ${feed.url}`);
  }

  const badUrls = [
    'http://urlhaus.abuse.ch/downloads/hostfile/', // plaintext HTTP
    'https://user:pass@urlhaus.abuse.ch/downloads/hostfile/', // embedded credentials
    'https://127.0.0.1/hosts',
    'https://10.0.0.1/hosts',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]/hosts',
    'https://localhost/hosts',
    'https://internal.corp/hosts',
    'https://untrusted.example.com/hosts', // public but NOT allowlisted
  ];
  for (const url of badUrls) {
    assert.equal(isAllowedFeedUrl(url), false, `expected URL to be rejected: ${url}`);
  }

  let fetchCalls = 0;
  await assert.rejects(
    () =>
      fetchThreatFeed(
        { id: 'evil', name: 'Evil', category: 'test', url: 'https://169.254.169.254/latest/meta-data/' },
        {
          fetcher: (async () => {
            fetchCalls += 1;
            return new Response('0.0.0.0 evil.example');
          }) as unknown as typeof fetch,
        },
      ),
    isFeedSecurityError,
  );
  assert.equal(fetchCalls, 0);

  const sampleHosts = [
    '# comment header',
    '127.0.0.1 localhost',
    '0.0.0.0 malware-one.example',
    '127.0.0.1 tracker-two.example # inline comment',
    '0.0.0.0 malware-one.example', // duplicate
    '||adblock-three.example^',
    'plain-four.example',
    'invalid_host',
  ].join('\n');

  const parsed = parseThreatFeed(sampleHosts, { maxDomains: 3 });
  assert.deepEqual(parsed.domains, ['malware-one.example', 'tracker-two.example', 'adblock-three.example']);
  assert.equal(parsed.truncated, true);

  const fetched = await fetchThreatFeed(CURATED_FEEDS[0]!, {
    fetcher: (async (_input: RequestInfo | URL, init?: RequestInit) => {
      assert.equal(init?.redirect, 'manual');
      return new Response('0.0.0.0 c2.bad.example\n0.0.0.0 drop.bad.example\n');
    }) as unknown as typeof fetch,
  });
  assert.deepEqual(fetched.domains, ['c2.bad.example', 'drop.bad.example']);

  await assert.rejects(
    () =>
      fetchThreatFeed(CURATED_FEEDS[0]!, {
        fetcher: (async () => new Response(null, { status: 302, headers: { location: 'https://127.0.0.1/' } })) as unknown as typeof fetch,
      }),
    isFeedSecurityError,
  );
});
