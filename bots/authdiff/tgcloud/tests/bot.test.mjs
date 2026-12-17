import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { adRuns, adFindings, adAudit, adScope } = await import('../tgcloud/schema.js');
const { default: upload } = await import('../tgcloud/endpoints/ad_upload.js');
const { default: matrix } = await import('../tgcloud/endpoints/ad_matrix.js');
const { default: triage } = await import('../tgcloud/endpoints/ad_triage.js');
const { default: runsEp } = await import('../tgcloud/endpoints/ad_runs.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: digest } = await import('../tgcloud/tasks/digest.js');
const { MAX_BATCH_BYTES, validateRawBatch } = await import('../tgcloud/lib/batch.js');
const { diff } = await import('../tgcloud/lib/diff.js');
const { kv } = await import('../../../../workers-engine-tgcloud/testing/register.mjs');

beforeEach(reset);

const ADMIN = 7;
const HOST = '192.168.56.10:3000';
const msg = (text, chat = { id: ADMIN, type: 'private' }, from = { id: ADMIN, first_name: '<Ada>' }) => ({ text, from, chat });
const ep = (id) => ({ initData: { user: { id, first_name: 'x' } } });
const asAdmin = async (ids = [ADMIN]) => kv.set('admin:ids', ids);
const lab = (o) => ({
  method: 'GET', url: `http://${HOST}/rest/basket/1`, path_template: '/rest/basket/{id}', owner: 'user_a', status: 200,
  body_len: 120, json_keys: ['data.id', 'data.Products[].name'], body_sha256: 'a'.repeat(64), denied_hint: false, sensitive_keys: [], ...o,
});
const labBatch = () => ({
  version: 1, agent: 'authdiff-agent/1.0', label: '<b>lab</b>', roles: ['anon', 'user_a', 'user_b'],
  records: [lab({ req: 'b1', role: 'user_a' }), lab({ req: 'b1', role: 'user_b' }), lab({ req: 'b1', role: 'anon', status: 401, body_len: 20, json_keys: ['error'], body_sha256: 'c'.repeat(64) })],
});

test('tgcloud: nothing works for non-admins, and nothing is stored', async () => {
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  assert.match(sent().at(-1).text, /Admins only/);
  await assert.rejects(upload({ batch: labBatch() }, ep(ADMIN)), /Admins only/);
  assert.equal(await db.$count(adScope), 0);
});

test('tgcloud: empty scope refuses the upload (fail-closed) and only the refusal is audited', async () => {
  await asAdmin();
  const r = await upload({ batch: labBatch() }, ep(ADMIN));
  assert.equal(r.code, 'SCOPE_EMPTY');
  assert.equal(await db.$count(adRuns), 0);
  assert.equal((await db.select().from(adAudit).all())[0].result, 'SCOPE_EMPTY');
});

test('tgcloud: scope add, upload, one notification, matrix and triage', async () => {
  await asAdmin();
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  const r = await upload({ batch: labBatch() }, ep(ADMIN));
  assert.equal(r.ok, true);
  assert.equal(r.counts.BOLA_CONFIRMED, 1);
  const notes = sent().filter((m) => /AuthDiff run/.test(m.text));
  assert.equal(notes.length, 1, 'one message per batch');
  assert.ok(!notes[0].text.includes('<b>lab</b>'), 'labels are escaped');

  const m = await matrix({ run: r.run }, ep(ADMIN));
  assert.equal(m.findings[0].req, 'b1');
  assert.equal(m.findings[0].verdict, 'BOLA_CONFIRMED');
  await triage({ id: m.findings[0].id, triage: 'confirmed' }, ep(ADMIN));
  assert.equal((await db.select().from(adFindings).all())[0].triage, 'confirmed');
  assert.equal((await runsEp({}, ep(ADMIN))).runs.length, 1);
});

test('tgcloud: another admin cannot read or triage my run; findings never go to a group', async () => {
  await asAdmin([ADMIN, 8]);
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  const r = await upload({ batch: labBatch() }, ep(ADMIN));
  await assert.rejects(matrix({ run: r.run }, ep(8)), /Run not found/);
  const fid = (await db.select().from(adFindings).all())[0].id;
  await assert.rejects(triage({ id: fid, triage: 'public' }, ep(8)), /Finding not found/);
  await bot.callbackQuery({ id: 'q', data: `ad:dy:${r.run}`, from: { id: 8 }, message: { chat: { id: 8, type: 'private' } } });
  assert.equal(await db.$count(adRuns), 1);

  const before = sent().length;
  await bot.message(msg('/runs', { id: -100, type: 'group' }));
  const replies = sent().slice(before);
  assert.ok(replies.every((x) => /private chat/.test(x.text)));
});

test('tgcloud: crafted triage code is ignored; delete callback works for the owner', async () => {
  await asAdmin();
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  const r = await upload({ batch: labBatch() }, ep(ADMIN));
  const fid = (await db.select().from(adFindings).all())[0].id;
  const cb = (data) => bot.callbackQuery({ id: 'q', data, from: { id: ADMIN }, message: { chat: { id: ADMIN, type: 'private' } } });
  await cb(`ad:t:${fid}:toString`);
  assert.equal((await db.select().from(adFindings).all())[0].triage, 'new');
  await cb(`ad:dy:${r.run}`);
  assert.equal(await db.$count(adRuns), 0);
  assert.equal(await db.$count(adFindings), 0);
});

test('tgcloud: /compare and the retest button show the fixed BOLA; /fix gives reviewed advice', async () => {
  await asAdmin();
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  await bot.message(msg('/compare'));
  assert.match(sent().at(-1).text, /at least two runs/);
  const first = await upload({ batch: labBatch() }, ep(ADMIN));
  const fixedBatch = labBatch();
  fixedBatch.records[1] = lab({ req: 'b1', role: 'user_b', status: 403, body_len: 30, json_keys: ['error'], body_sha256: 'd'.repeat(64) });
  const second = await upload({ batch: fixedBatch }, ep(ADMIN));
  // both arrive in the same second in a test: make the order explicit
  const rows = await db.select().from(adRuns).all();
  for (const r of rows) {
    await db.insert(adRuns).values({ ...r, createdAt: r.id === first.run ? 100 : 200 }).onConflictDoUpdate({ target: adRuns.id, set: { createdAt: r.id === first.run ? 100 : 200 } }).run();
  }

  await bot.message(msg('/compare'));
  const text = sent().at(-1).text;
  assert.match(text, new RegExp(`${first.run}</code> → <code>${second.run}`));
  assert.match(text, /fixed 1 · 🆕 new 0 · ⚠️ still open 0/);
  await bot.message(msg(`/compare ${second.run} ${first.run}`));
  assert.equal(sent().at(-1).text, text);
  const cb = (data) => bot.callbackQuery({ id: 'q', data, from: { id: ADMIN }, message: { chat: { id: ADMIN, type: 'private' } } });
  await cb(`ad:r:${second.run}`);
  assert.equal(sent().at(-1).text, text);

  const fid = (await db.select().from(adFindings).all()).find((f) => f.runId === first.run).id;
  await bot.message(msg(`/fix ${fid}`));
  assert.match(sent().at(-1).text, /owner_id/);
  assert.match(sent().at(-1).text, /API1:2023/);
  await cb(`ad:x:${fid}`);
  assert.match(sent().at(-1).text, /How to fix/);
  await bot.message(msg('/fix nope'));
  assert.match(sent().at(-1).text, /Usage/);
});

test('tgcloud: /compare never shows another admin\'s runs', async () => {
  await asAdmin([ADMIN, 8]);
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  const a = await upload({ batch: labBatch() }, ep(ADMIN));
  const b = await upload({ batch: labBatch() }, ep(ADMIN));
  await bot.message(msg(`/compare ${a.run} ${b.run}`, { id: 8, type: 'private' }, { id: 8, first_name: 'Eve' }));
  assert.match(sent().at(-1).text, /Run not found/);
});

test('tgcloud: /forget, 30-day cleanup and the daily digest', async () => {
  await asAdmin();
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  await upload({ batch: labBatch() }, ep(ADMIN));
  const before = sent().length;
  await digest();
  assert.equal(sent().length - before, 1);
  assert.match(sent().at(-1).text, /1 high/);

  await db.insert(adRuns).values({ id: 'old000000000', adminId: 9, label: 'x', targetHosts: HOST, agent: 'a', rolesJson: '[]', countsJson: '{}', cellsJson: '[]', source: 'x', createdAt: 1 }).run();
  await cleanup();
  assert.equal(await db.$count(adRuns), 1);

  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: ADMIN } });
  for (const t of [adRuns, adFindings, adScope]) assert.equal(await db.$count(t), 0);
});

test('tgcloud: upload rate limit is 10 per hour', async () => {
  await asAdmin();
  await bot.message(msg('/scope add 192.168.56.10:3000'));
  for (let i = 0; i < 10; i++) assert.equal((await upload({ batch: labBatch() }, ep(ADMIN))).ok, true);
  await assert.rejects(upload({ batch: labBatch() }, ep(ADMIN)), /10 batches per hour/);
});

const HASH_A = 'a'.repeat(64);
const HASH_B = 'b'.repeat(64);
const HASH_C = 'c'.repeat(64);
const EMPTY_HASH = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

function makeRec(overrides = {}) {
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

function makeBatch(records, roles = ['anon', 'user_a', 'user_b', 'admin']) {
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

test('tgcloud diff: BOLA_CONFIRMED, BOLA_LIKELY, BFLA, FIELD_LEAK, ENFORCED, PUBLIC, BASELINE, INCONCLUSIVE', () => {
  const batch = makeBatch([
    makeRec({ req: 'bola-c', role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ req: 'bola-c', role: 'user_b', status: 200, body_sha256: HASH_A }),
    makeRec({
      req: 'bola-l',
      role: 'user_a',
      status: 200,
      body_len: 1000,
      json_keys: ['id', 'userId', 'items', 'total', 'currency'],
      body_sha256: HASH_A,
    }),
    makeRec({
      req: 'bola-l',
      role: 'user_b',
      status: 200,
      body_len: 1080,
      json_keys: ['id', 'userId', 'items', 'total'],
      body_sha256: HASH_B,
    }),
    makeRec({ req: 'bfla', owner: null, admin_only: true, role: 'user_a', status: 200 }),
    makeRec({ req: 'bfla', owner: null, admin_only: true, role: 'admin', status: 200 }),
    makeRec({ req: 'leak-m', owner: null, role: 'user_a', status: 200, sensitive_keys: ['email'] }),
    makeRec({ req: 'leak-h', owner: null, role: 'user_b', status: 200, sensitive_keys: ['passwordHash'] }),
    makeRec({ req: 'enf', owner: 'user_a', role: 'user_a', status: 200 }),
    makeRec({ req: 'enf', owner: 'user_a', role: 'anon', status: 403 }),
    makeRec({ req: 'enf', owner: 'user_a', role: 'user_b', status: 200, denied_hint: true }),
    makeRec({ req: 'pub', owner: null, public: true, role: 'anon', status: 200 }),
    makeRec({ req: 'inc-500', owner: null, role: 'user_a', status: 500 }),
    makeRec({ req: 'inc-miss', owner: 'user_a', role: 'user_b', status: 200 }),
  ]);

  const res = diff(batch);
  assert.equal(res.counts.BOLA_CONFIRMED, 1);
  assert.equal(res.counts.BOLA_LIKELY, 1);
  assert.equal(res.counts.BFLA, 1);
  assert.equal(res.counts.FIELD_LEAK, 2);
  assert.equal(res.counts.ENFORCED, 2);
  assert.equal(res.counts.PUBLIC, 1);
  assert.equal(res.counts.BASELINE, 4);
  assert.equal(res.counts.INCONCLUSIVE, 2);

  const leakMed = res.findings.find((f) => f.req === 'leak-m');
  const leakHigh = res.findings.find((f) => f.req === 'leak-h');
  assert.equal(leakMed.severity, 'medium');
  assert.equal(leakHigh.severity, 'high');
});

test('tgcloud diff: HEAD-only probe ignored and VERB_BYPASS only flips matching GET ENFORCED cell', () => {
  const batch = makeBatch([
    makeRec({ req: 'head-only', role: 'user_a', status: 200, body_len: 0, body_sha256: EMPTY_HASH }),
    makeRec({ req: 'head-only:head', method: 'HEAD', role: 'user_b', status: 200, body_len: 0, json_keys: [], body_sha256: EMPTY_HASH }),
    makeRec({ req: 'r-bypass', role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ req: 'r-bypass', role: 'user_b', status: 403, body_sha256: HASH_B }),
    makeRec({ req: 'r-bypass:override', method: 'POST', role: 'user_b', status: 200, body_sha256: HASH_C }),
    makeRec({ req: 'r-safe', role: 'user_a', status: 200, body_sha256: HASH_A }),
    makeRec({ req: 'r-safe', role: 'user_b', status: 403, body_sha256: HASH_B }),
    makeRec({ req: 'r-safe:head', method: 'HEAD', role: 'user_b', status: 403, body_sha256: EMPTY_HASH }),
  ]);

  const res = diff(batch);
  assert.equal(res.counts.BOLA_CONFIRMED, 0);
  assert.equal(res.counts.VERB_BYPASS, 1);
  assert.equal(res.counts.ENFORCED, 1);
  assert.equal(res.findings.length, 1);
  assert.equal(res.findings[0].verdict, 'VERB_BYPASS');
  assert.equal(res.findings[0].evidence.base_status, 403);
  assert.equal(res.findings[0].evidence.probe_method, 'POST + X-HTTP-Method-Override: GET');
  assert.equal(res.findings[0].evidence.probe_status, 200);
});

test('tgcloud batch: TOO_LARGE, BAD_JSON, BAD_VERSION, BAD_SCHEMA, TOKEN_LIKE, SCOPE_EMPTY, OUT_OF_SCOPE', () => {
  const tooLarge = validateRawBatch('{broken' + 'x'.repeat(MAX_BATCH_BYTES), ['192.168.56.10:3000']);
  assert.equal(tooLarge.ok, false);
  assert.equal(tooLarge.code, 'TOO_LARGE');

  const badJson = validateRawBatch('{broken', ['192.168.56.10:3000']);
  assert.equal(badJson.code, 'BAD_JSON');

  const badVer = validateRawBatch(JSON.stringify({ ...makeBatch([makeRec()]), version: 2 }), ['192.168.56.10:3000']);
  assert.equal(badVer.code, 'BAD_VERSION');

  const badRole = validateRawBatch(JSON.stringify(makeBatch([makeRec({ role: 'ghost' })])), ['192.168.56.10:3000']);
  assert.equal(badRole.code, 'BAD_SCHEMA');

  const rJwt = validateRawBatch(
    JSON.stringify({ ...makeBatch([makeRec()]), label: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.sig123456' }),
    ['192.168.56.10:3000'],
  );
  assert.equal(rJwt.code, 'TOKEN_LIKE');

  const rLong = validateRawBatch(
    JSON.stringify(makeBatch([makeRec({ json_keys: ['AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd'] })])),
    ['192.168.56.10:3000'],
  );
  assert.equal(rLong.code, 'TOKEN_LIKE');

  const rQuery = validateRawBatch(
    JSON.stringify(makeBatch([makeRec({ url: 'http://192.168.56.10:3000/rest/basket/1?token=abc' })])),
    ['192.168.56.10:3000'],
  );
  assert.equal(rQuery.code, 'TOKEN_LIKE');

  const mixedBatch = JSON.stringify(
    makeBatch([
      makeRec({ url: 'http://192.168.56.10:3000/rest/basket/1' }),
      makeRec({ req: 'evil-1', url: 'https://evil.example.org/admin' }),
    ]),
  );
  assert.equal(validateRawBatch(mixedBatch, []).code, 'SCOPE_EMPTY');
  const outRes = validateRawBatch(mixedBatch, ['192.168.56.10:3000']);
  assert.equal(outRes.code, 'OUT_OF_SCOPE');
  assert.equal(outRes.target, 'evil.example.org:443');

  const valid = validateRawBatch(
    JSON.stringify(makeBatch([makeRec({ url: 'http://api.lab.local:8080/rest/basket/1' })])),
    ['*.lab.local:8080'],
  );
  assert.equal(valid.ok, true);
  assert.equal(valid.targetHost, 'api.lab.local:8080');
});

// --- Shared fixtures (same file is run by workers/tests/authdiff.test.ts) ---

const { readFileSync } = await import('node:fs');
const shared = JSON.parse(readFileSync(new URL('./fixtures/cases.json', import.meta.url), 'utf8'));

for (const tc of shared.diffCases) {
  test(`shared diff: ${tc.name}`, () => {
    const records = tc.records.map((r) => ({ ...shared.recordDefaults, ...r }));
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
    const rec = { ...shared.recordDefaults, req: 'r1', role: 'user_a', url: tc.url };
    if (tc.self !== undefined) rec.self = tc.self;
    if (tc.owner !== undefined) rec.owner = tc.owner;
    const result = validateRawBatch(JSON.stringify(makeBatch([rec])), tc.scope);
    assert.equal(result.ok ? null : result.code, tc.code);
  });
}

for (const tc of shared.rawCases) {
  test(`shared raw: ${tc.name}`, () => {
    const rec = { ...shared.recordDefaults, req: 'r1', role: 'user_a', ...(tc.recordPatch ?? {}) };
    const records = [rec];
    if (tc.duplicate) records.push({ ...rec });
    if (tc.second) records.push({ ...rec, ...tc.second });
    const body = { ...makeBatch([]), records, ...(tc.patch ?? {}) };
    if (!tc.patch || !('admin_roles' in tc.patch)) delete body.admin_roles;
    const result = validateRawBatch(JSON.stringify(body), ['192.168.56.10:3000']);
    assert.equal(result.ok ? null : result.code, tc.code);
  });
}

test('batch bytes: invalid UTF-8 is BAD_JSON, a leading BOM is accepted', () => {
  const ok = JSON.stringify({ ...makeBatch([{ ...shared.recordDefaults, req: 'r1', role: 'user_a' }]), admin_roles: undefined });
  const okBytes = new TextEncoder().encode(ok);
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...okBytes]);
  assert.equal(validateRawBatch(bom, ['192.168.56.10:3000']).ok, true);
  const overlong = new Uint8Array([...okBytes.slice(0, 10), 0xc0, 0xaf, ...okBytes.slice(10)]);
  const bad = validateRawBatch(overlong, ['192.168.56.10:3000']);
  assert.equal(bad.ok ? null : bad.code, 'BAD_JSON');
});
