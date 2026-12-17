import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_BATCH_BYTES,
  readBodyWithLimit,
  validateRawBatch,
  type AuthDiffBatch,
  type BatchRecord,
} from '../batch';
import { diff } from '../diff';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { join } from 'node:path';

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const HASH_C = 'c'.repeat(64);
const EMPTY_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

function makeRec(overrides: Partial<BatchRecord> = {}): BatchRecord {
  return {
    req: 'basket-1',
    method: 'GET',
    url: 'http://192.168.56.10:3000/rest/basket/1',
    path_template: '/rest/basket/{id}',
    owner: 'user_a',
    admin_only: false,
    public: false,
    self: false,
    role: 'user_b',
    status: 200,
    body_len: 500,
    json_keys: ['data.id', 'data.userId', 'data.items[].name'],
    body_sha256: HASH_A,
    denied_hint: false,
    sensitive_keys: [],
    ...overrides,
  };
}

function makeBatch(records: BatchRecord[], roles = ['anon', 'user_a', 'user_b', 'admin']): AuthDiffBatch {
  return {
    version: 1,
    agent: 'authdiff-agent/1.0',
    label: 'lab-test',
    roles,
    admin_roles: roles.includes('admin') ? ['admin'] : [],
    created_at: '2026-12-15T10:00:00Z',
    records,
  };
}

// --- Diff engine tests (all 9 verdicts + edge cases + pass-2 verb bypass) ---

test('diff: BOLA_CONFIRMED when non-owner gets 200 and same body_sha256 as owner', () => {
  const batch = makeBatch([
    makeRec({ role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ role: 'user_b', status: 200, body_sha256: HASH_A }),
    makeRec({ role: 'admin', status: 200, body_sha256: HASH_A }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.BASELINE, 2);
  assert.equal(res.counts.BOLA_CONFIRMED, 1);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0]!.verdict, 'BOLA_CONFIRMED');
  assert.equal(res.findings[0]!.severity, 'high');
  assert.equal(res.findings[0]!.owasp, 'API1:2023');
  assert.equal(res.findings[0]!.evidence.hash_match, true);
  assert.equal(res.findings[0]!.evidence.jaccard, 1);
});

test('diff: BOLA_LIKELY when hashes differ but jaccard >= 0.8 and len within 10%', () => {
  const batch = makeBatch([
    makeRec({
      role: 'user_a',
      status: 200,
      body_len: 1000,
      json_keys: ['id', 'userId', 'items', 'total', 'currency'],
      body_sha256: HASH_A,
    }),
    makeRec({
      role: 'user_b',
      status: 200,
      body_len: 1080,
      json_keys: ['id', 'userId', 'items', 'total', 'updatedAt'],
      body_sha256: HASH_B,
    }),
  ]);
  // |intersection|=4, |union|=6 -> jaccard=0.67 (NOT likely); test exact >= 0.8:
  const batchLikely = makeBatch([
    makeRec({
      role: 'user_a',
      status: 200,
      body_len: 1000,
      json_keys: ['id', 'userId', 'items', 'total', 'currency'],
      body_sha256: HASH_A,
    }),
    makeRec({
      role: 'user_b',
      status: 200,
      body_len: 1080,
      json_keys: ['id', 'userId', 'items', 'total'],
      body_sha256: HASH_B,
    }),
  ]);
  const resLow = diff(batch);
  assert.equal(resLow.counts.BOLA_LIKELY, 0);
  assert.equal(resLow.counts.INCONCLUSIVE, 1);

  const res = diff(batchLikely);
  assert.equal(res.counts.BOLA_LIKELY, 1);
  assert.equal(res.findings[0]!.verdict, 'BOLA_LIKELY');
  assert.equal(res.findings[0]!.severity, 'medium');
  assert.equal(res.findings[0]!.owasp, 'API1:2023');
  assert.equal(res.findings[0]!.evidence.jaccard, 0.8);
  assert.equal(res.findings[0]!.evidence.hash_match, false);
});

test('diff: BFLA when admin_only endpoint returns ok for non-admin', () => {
  const batch = makeBatch([
    makeRec({
      req: 'users-list',
      path_template: '/api/Users',
      owner: null,
      admin_only: true,
      role: 'user_a',
      status: 200,
      body_sha256: HASH_A,
    }),
    makeRec({
      req: 'users-list',
      path_template: '/api/Users',
      owner: null,
      admin_only: true,
      role: 'admin',
      status: 200,
      body_sha256: HASH_A,
    }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.BFLA, 1);
  assert.equal(res.counts.BASELINE, 1);
  assert.equal(res.findings[0]!.verdict, 'BFLA');
  assert.equal(res.findings[0]!.severity, 'high');
  assert.equal(res.findings[0]!.owasp, 'API5:2023');
});

test('diff: FIELD_LEAK medium for email and high for passwordHash', () => {
  const batch = makeBatch([
    makeRec({
      req: 'whoami',
      path_template: '/rest/user/whoami',
      owner: null,
      role: 'user_a',
      status: 200,
      sensitive_keys: ['email'],
    }),
    makeRec({
      req: 'profile',
      path_template: '/api/Profile',
      owner: null,
      role: 'user_b',
      status: 200,
      sensitive_keys: ['passwordHash'],
    }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.FIELD_LEAK, 2);
  assert.equal(res.findings[0]!.severity, 'medium');
  assert.equal(res.findings[0]!.owasp, 'API3:2023');
  assert.equal(res.findings[1]!.severity, 'high');
  assert.equal(res.findings[1]!.owasp, 'API3:2023');
});

test('diff: ENFORCED for 401/403/404 and soft-deny 200 + denied_hint', () => {
  const batch = makeBatch([
    makeRec({ role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ role: 'anon', status: 401, body_sha256: HASH_B }),
    makeRec({ role: 'user_b', status: 200, denied_hint: true, body_sha256: HASH_A }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.BASELINE, 1);
  assert.equal(res.counts.ENFORCED, 2);
  assert.equal(res.findings.length, 0);
});

test('diff: PUBLIC and BASELINE verdicts', () => {
  const batch = makeBatch([
    makeRec({
      req: 'products',
      path_template: '/api/Products',
      public: true,
      owner: null,
      role: 'anon',
      status: 200,
    }),
    makeRec({
      req: 'basket-1',
      owner: 'user_a',
      role: 'user_a',
      status: 200,
    }),
    makeRec({
      req: 'basket-1',
      owner: 'user_a',
      role: 'admin',
      status: 200,
    }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.PUBLIC, 1);
  assert.equal(res.counts.BASELINE, 2);
  assert.equal(res.findings.length, 0);
});

test('diff: INCONCLUSIVE for 500, timeout (0), missing baseline, and failed baseline', () => {
  const batch = makeBatch([
    // 500 and timeout 0
    makeRec({ req: 'err-req', owner: null, role: 'user_a', status: 500 }),
    makeRec({ req: 'err-req', owner: null, role: 'user_b', status: 0 }),
    // missing owner baseline
    makeRec({ req: 'missing-base', owner: 'user_a', role: 'user_b', status: 200 }),
    // non-ok owner baseline (403)
    makeRec({ req: 'bad-base', owner: 'user_a', role: 'user_a', status: 403 }),
    makeRec({ req: 'bad-base', owner: 'user_a', role: 'user_b', status: 200 }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.INCONCLUSIVE, 4);
  assert.equal(res.counts.BASELINE, 1);
  assert.equal(res.findings.length, 0);
});

test('diff: HEAD-only 200 probe with owner set does NOT create a cell or BOLA finding', () => {
  const batch = makeBatch([
    makeRec({ req: 'basket-1', method: 'GET', role: 'user_a', status: 200, body_len: 0, body_sha256: EMPTY_HASH }),
    makeRec({
      req: 'basket-1:head',
      method: 'HEAD',
      role: 'user_b',
      status: 200,
      body_len: 0,
      json_keys: [],
      body_sha256: EMPTY_HASH,
    }),
  ]);
  const res = diff(batch);
  assert.equal(res.cells.length, 1);
  assert.equal(res.counts.BOLA_CONFIRMED, 0);
  assert.equal(res.findings.length, 0);
});

test('diff: GET 403 + :override 200 -> VERB_BYPASS, while GET 403 + :head 403 stays ENFORCED', () => {
  const batch = makeBatch([
    makeRec({ req: 'r-bypass', role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ req: 'r-bypass', role: 'user_b', status: 403, body_sha256: HASH_B }),
    makeRec({ req: 'r-bypass:override', method: 'POST', role: 'user_b', status: 200, body_sha256: HASH_C }),
    makeRec({ req: 'r-safe', role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ req: 'r-safe', role: 'user_b', status: 403, body_sha256: HASH_B }),
    makeRec({ req: 'r-safe:head', method: 'HEAD', role: 'user_b', status: 403, body_sha256: EMPTY_HASH }),
  ]);
  const res = diff(batch);
  assert.equal(res.counts.VERB_BYPASS, 1);
  assert.equal(res.counts.ENFORCED, 1);
  assert.equal(res.findings.length, 1);
  const f = res.findings[0]!;
  assert.equal(f.verdict, 'VERB_BYPASS');
  assert.equal(f.req, 'r-bypass');
  assert.equal(f.owasp, 'API5:2023');
  assert.equal(f.evidence.base_status, 403);
  assert.equal(f.evidence.probe_method, 'POST + X-HTTP-Method-Override: GET');
  assert.equal(f.evidence.probe_status, 200);
});

test('diff: Pass 2 does not alter PUBLIC/BASELINE/INCONCLUSIVE and isolates probes by base req id', () => {
  const batch = makeBatch([
    // Same path_template, different base req IDs
    makeRec({ req: 'item-1', path_template: '/api/Items/{id}', owner: 'user_a', role: 'user_a', status: 200 }),
    makeRec({ req: 'item-1', path_template: '/api/Items/{id}', owner: 'user_a', role: 'user_b', status: 403 }),
    makeRec({ req: 'item-2', path_template: '/api/Items/{id}', owner: 'user_a', role: 'user_a', status: 200 }),
    makeRec({ req: 'item-2', path_template: '/api/Items/{id}', owner: 'user_a', role: 'user_b', status: 403 }),
    // Probe only for item-2
    makeRec({ req: 'item-2:head', method: 'HEAD', path_template: '/api/Items/{id}', owner: 'user_a', role: 'user_b', status: 200 }),
    // PUBLIC and INCONCLUSIVE cells with a 200 :head probe must stay PUBLIC/INCONCLUSIVE
    makeRec({ req: 'pub-1', public: true, owner: null, role: 'anon', status: 403 }),
    makeRec({ req: 'pub-1:head', method: 'HEAD', public: true, owner: null, role: 'anon', status: 200 }),
    makeRec({ req: 'inc-1', owner: null, role: 'user_b', status: 500 }),
    makeRec({ req: 'inc-1:head', method: 'HEAD', owner: null, role: 'user_b', status: 200 }),
  ]);
  const res = diff(batch);
  const cellItem1 = res.cells.find((c) => c.req === 'item-1' && c.role === 'user_b');
  const cellItem2 = res.cells.find((c) => c.req === 'item-2' && c.role === 'user_b');
  const cellPub = res.cells.find((c) => c.req === 'pub-1');
  const cellInc = res.cells.find((c) => c.req === 'inc-1');
  assert.equal(cellItem1?.verdict, 'ENFORCED');
  assert.equal(cellItem2?.verdict, 'VERB_BYPASS');
  assert.equal(cellPub?.verdict, 'PUBLIC');
  assert.equal(cellInc?.verdict, 'INCONCLUSIVE');
});

// --- Batch validation tests ---

test('batch: valid payload accepted across exact host, host:port, and wildcard scope', () => {
  const batch = makeBatch([
    makeRec({ url: 'http://api.lab.local:8080/rest/basket/1' }),
  ]);
  const raw = JSON.stringify(batch);
  const resWildcard = validateRawBatch(raw, ['*.lab.local:8080']);
  assert.equal(resWildcard.ok, true);
  if (resWildcard.ok) assert.equal(resWildcard.targetHost, 'api.lab.local:8080');

  const resExact = validateRawBatch(raw, ['api.lab.local:8080']);
  assert.equal(resExact.ok, true);
});

test('batch: TOO_LARGE checked before JSON parsing', () => {
  const oversized = '{not-valid-json' + 'x'.repeat(MAX_BATCH_BYTES);
  const res = validateRawBatch(oversized, ['192.168.56.10:3000']);
  assert.equal(res.ok, false);
  if (!res.ok) assert.equal(res.code, 'TOO_LARGE');
});

test('batch: readBodyWithLimit rejects oversized Content-Length and oversized stream', async () => {
  const reqHeader = new Request('https://example.com/ingest', {
    method: 'POST',
    headers: { 'content-length': String(MAX_BATCH_BYTES + 1) },
    body: '{}',
  });
  const r1 = await readBodyWithLimit(reqHeader);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, 'TOO_LARGE');

  const bigChunk = new Uint8Array(MAX_BATCH_BYTES + 10);
  const stream = new ReadableStream<Uint8Array>({
    start(ctrl) {
      ctrl.enqueue(bigChunk);
      ctrl.close();
    },
  });
  const reqStream = new Request('https://example.com/ingest', {
    method: 'POST',
    body: stream,
    duplex: 'half',
  } as RequestInit);
  const r2 = await readBodyWithLimit(reqStream);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, 'TOO_LARGE');

  const okStream = new ReadableStream<Uint8Array>({
    start(ctrl) {
      ctrl.enqueue(new TextEncoder().encode('{"ok":true}'));
      ctrl.close();
    },
  });
  const reqOk = new Request('https://example.com/ingest', {
    method: 'POST',
    body: okStream,
    duplex: 'half',
  } as RequestInit);
  const r3 = await readBodyWithLimit(reqOk);
  assert.equal(r3.ok, true);
  if (r3.ok) assert.equal(new TextDecoder().decode(r3.bytes), '{"ok":true}');
});

test('batch: BAD_JSON and BAD_VERSION', () => {
  const badJson = validateRawBatch('{broken', ['192.168.56.10:3000']);
  assert.equal(badJson.ok, false);
  if (!badJson.ok) assert.equal(badJson.code, 'BAD_JSON');

  const badVer = validateRawBatch(JSON.stringify({ ...makeBatch([makeRec()]), version: 2 }), ['192.168.56.10:3000']);
  assert.equal(badVer.ok, false);
  if (!badVer.ok) assert.equal(badVer.code, 'BAD_VERSION');
});

test('batch: BAD_SCHEMA for unknown role, bad owner, bad method, bad sha256, >6 roles', () => {
  const unknownRole = validateRawBatch(
    JSON.stringify(makeBatch([makeRec({ role: 'ghost' })])),
    ['192.168.56.10:3000'],
  );
  assert.equal(unknownRole.ok, false);
  if (!unknownRole.ok) assert.equal(unknownRole.code, 'BAD_SCHEMA');

  const unknownOwner = validateRawBatch(
    JSON.stringify(makeBatch([makeRec({ owner: 'nobody' })])),
    ['192.168.56.10:3000'],
  );
  assert.equal(unknownOwner.ok, false);
  if (!unknownOwner.ok) assert.equal(unknownOwner.code, 'BAD_SCHEMA');

  const badSha = validateRawBatch(
    JSON.stringify(makeBatch([makeRec({ body_sha256: 'not-a-sha' })])),
    ['192.168.56.10:3000'],
  );
  assert.equal(badSha.ok, false);
  if (!badSha.ok) assert.equal(badSha.code, 'BAD_SCHEMA');

  const tooManyRoles = validateRawBatch(
    JSON.stringify(makeBatch([makeRec()], ['r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7'])),
    ['192.168.56.10:3000'],
  );
  assert.equal(tooManyRoles.ok, false);
  if (!tooManyRoles.ok) assert.equal(tooManyRoles.code, 'BAD_SCHEMA');
});

test('batch: TOKEN_LIKE rejects JWT, long secret-like run, and sensitive query params', () => {
  const jwtBatch = {
    ...makeBatch([makeRec()]),
    label: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig123456',
  };
  const rJwt = validateRawBatch(JSON.stringify(jwtBatch), ['192.168.56.10:3000']);
  assert.equal(rJwt.ok, false);
  if (!rJwt.ok) assert.equal(rJwt.code, 'TOKEN_LIKE');

  const longRunBatch = makeBatch([
    makeRec({ json_keys: ['AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd'] }),
  ]);
  const rLong = validateRawBatch(JSON.stringify(longRunBatch), ['192.168.56.10:3000']);
  assert.equal(rLong.ok, false);
  if (!rLong.ok) assert.equal(rLong.code, 'TOKEN_LIKE');

  const queryBatch = makeBatch([
    makeRec({ url: 'http://192.168.56.10:3000/rest/basket/1?token=abc' }),
  ]);
  const rQuery = validateRawBatch(JSON.stringify(queryBatch), ['192.168.56.10:3000']);
  assert.equal(rQuery.ok, false);
  if (!rQuery.ok) assert.equal(rQuery.code, 'TOKEN_LIKE');
});

test('batch: SCOPE_EMPTY and OUT_OF_SCOPE (one bad record rejects whole batch)', () => {
  const batch = makeBatch([
    makeRec({ req: 'ok-1', url: 'http://192.168.56.10:3000/rest/basket/1' }),
    makeRec({ req: 'bad-1', url: 'https://evil.example.org/admin' }),
  ]);

  const rEmpty = validateRawBatch(JSON.stringify(batch), []);
  assert.equal(rEmpty.ok, false);
  if (!rEmpty.ok) assert.equal(rEmpty.code, 'SCOPE_EMPTY');

  const rOut = validateRawBatch(JSON.stringify(batch), ['192.168.56.10:3000']);
  assert.equal(rOut.ok, false);
  if (!rOut.ok) {
    assert.equal(rOut.code, 'OUT_OF_SCOPE');
    assert.equal(rOut.target, 'evil.example.org:443');
  }

  // Apex does not match *.domain and wrong port is rejected
  const apexBatch = makeBatch([makeRec({ url: 'http://lab.local:3000/api' })]);
  const rApex = validateRawBatch(JSON.stringify(apexBatch), ['*.lab.local']);
  assert.equal(rApex.ok, false);
  if (!rApex.ok) assert.equal(rApex.code, 'OUT_OF_SCOPE');

  const portBatch = makeBatch([makeRec({ url: 'http://192.168.56.10:9000/api' })]);
  const rPort = validateRawBatch(JSON.stringify(portBatch), ['192.168.56.10:3000']);
  assert.equal(rPort.ok, false);
  if (!rPort.ok) assert.equal(rPort.code, 'OUT_OF_SCOPE');
});

// --- Shared fixtures (same file is run by tgcloud/tests/bot.test.mjs) ---

interface SharedCases {
  recordDefaults: Omit<BatchRecord, 'req' | 'role'>;
  diffCases: {
    name: string;
    roles?: string[];
    admin_roles?: string[];
    records: (Partial<BatchRecord> & { req: string; role: string })[];
    expect: Record<string, string>;
    findings: string[];
  }[];
  batchCases: { name: string; scope: string[]; url: string; code: string | null; self?: boolean; owner?: string }[];
  rawCases: {
    name: string;
    code: string;
    patch?: Record<string, unknown>;
    recordPatch?: Record<string, unknown>;
    duplicate?: boolean;
    second?: Record<string, unknown>;
  }[];
}

const shared = JSON.parse(
  readFileSync(join(process.cwd(), 'bots/authdiff/tgcloud/tests/fixtures/cases.json'), 'utf8'),
) as SharedCases;

for (const tc of shared.diffCases) {
  test(`shared diff: ${tc.name}`, () => {
    const records = tc.records.map((r) => ({ ...shared.recordDefaults, ...r }) as BatchRecord);
    const batch = makeBatch(records, tc.roles);
    if (tc.admin_roles) batch.admin_roles = tc.admin_roles;
    const result = diff(batch);
    const got = Object.fromEntries(result.cells.map((c) => [`${c.req}/${c.role}`, c.verdict]));
    assert.deepEqual(got, tc.expect);
    assert.deepEqual(result.findings.map((f) => f.verdict).sort(), [...tc.findings].sort());
  });
}

for (const tc of shared.batchCases) {
  test(`shared batch: ${tc.name}`, () => {
    const rec = {
      ...shared.recordDefaults,
      req: 'r1',
      role: 'user_a',
      url: tc.url,
      ...(tc.self !== undefined ? { self: tc.self } : {}),
      ...(tc.owner !== undefined ? { owner: tc.owner } : {}),
    };
    const result = validateRawBatch(JSON.stringify(makeBatch([rec as BatchRecord])), tc.scope);
    assert.equal(result.ok ? null : result.code, tc.code);
  });
}

for (const tc of shared.rawCases) {
  test(`shared raw: ${tc.name}`, () => {
    const rec: Record<string, unknown> = { ...shared.recordDefaults, req: 'r1', role: 'user_a', ...(tc.recordPatch ?? {}) };
    const records: Record<string, unknown>[] = [rec];
    if (tc.duplicate) records.push({ ...rec });
    if (tc.second) records.push({ ...rec, ...tc.second });
    const body: Record<string, unknown> = { ...makeBatch([]), records, ...(tc.patch ?? {}) };
    if (!tc.patch || !('admin_roles' in tc.patch)) delete body.admin_roles;
    const result = validateRawBatch(JSON.stringify(body), ['192.168.56.10:3000']);
    assert.equal(result.ok ? null : result.code, tc.code);
  });
}

test('batch bytes: invalid UTF-8 is BAD_JSON, a leading BOM is accepted', () => {
  const ok = JSON.stringify({ ...makeBatch([{ ...shared.recordDefaults, req: 'r1', role: 'user_a' } as BatchRecord]), admin_roles: undefined });
  const okBytes = new TextEncoder().encode(ok);
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...okBytes]);
  assert.equal(validateRawBatch(bom, ['192.168.56.10:3000']).ok, true);
  const overlong = new Uint8Array([...okBytes.slice(0, 10), 0xc0, 0xaf, ...okBytes.slice(10)]);
  const bad = validateRawBatch(overlong, ['192.168.56.10:3000']);
  assert.equal(bad.ok ? null : bad.code, 'BAD_JSON');
});
