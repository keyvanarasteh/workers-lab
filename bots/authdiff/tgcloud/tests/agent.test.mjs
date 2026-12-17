// Tests for the local os-lab agent (lives in bots/authdiff/agent/; the runner only scans tests/ folders).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, createHash } from 'node:crypto';
import {
  buildPlan, canonicalJson, checkConfig, collectJsonKeys, harToConfig, isLabHost, parseArgs, parseEnv, runPlan, signBatch, summarizeBody,
  templateOf,
} from '../../agent/authdiff-agent.mjs';
import { validateParsedBatch, validateRawBatch } from '../tgcloud/lib/batch.js';
import { diff } from '../tgcloud/lib/diff.js';

const cfg = () => ({
  base_url: 'http://192.168.56.10:3000',
  scope: ['192.168.56.10:3000'],
  roles: ['anon', 'user_a', 'user_b'],
  delay_ms: 100,
  verb_probe: false,
  sensitive_keys: ['email', 'passwordHash'],
  deny_patterns: ['unauthori[sz]ed', 'forbidden'],
  requests: [{ req: 'basket-a', path: '/rest/basket/1', path_template: '/rest/basket/{id}', owner: 'user_a' }],
});

test('agent: refuses an empty scope, an out-of-scope request and non-lab targets (fail-closed)', () => {
  assert.match(checkConfig({ ...cfg(), scope: [] }), /scope is empty/);
  assert.match(checkConfig({ ...cfg(), base_url: 'http://192.168.56.11:3000' }), /OUT OF SCOPE/);
  assert.match(checkConfig({ ...cfg(), base_url: 'http://evil.example', scope: ['evil.example'] }), /not a lab address/);
  assert.match(checkConfig({ ...cfg(), scope: ['192.168.56.10:3000', 'example.com'] }), /not a lab address/);
  assert.match(checkConfig({ ...cfg(), base_url: 'http://192.168.56.10:3000?a=1' }), /query string/);
  assert.match(checkConfig({ ...cfg(), scope: 'oops' }), /scope must be a list/);
  assert.match(checkConfig({ ...cfg(), roles: ['user_a', 'user_a'] }), /unique/);
  assert.match(checkConfig({ ...cfg(), roles: ['constructor'] }), /role names/);
  assert.match(checkConfig({ ...cfg(), delay_ms: 0 }), /delay_ms/);
  assert.match(checkConfig({ ...cfg(), max_requests: 100000 }), /max_requests/);
  assert.match(checkConfig({ ...cfg(), requests: [{ req: 'x', path: '/a' }] }), /path_template is required/);
  assert.match(checkConfig({ ...cfg(), requests: [{ req: 'x', path: 'a', path_template: '/a' }] }), /start with/);
  assert.match(checkConfig({ ...cfg(), requests: [{ req: 'x', path: '/a', path_template: '/a', public: true, admin_only: true }] }), /at most one/);
  assert.equal(checkConfig(cfg()), null);
  assert.equal(isLabHost('192.168.56.10'), true);
  assert.equal(isLabHost('juice.lab.local'), true);
  assert.equal(isLabHost('8.8.8.8'), false);
});

test('agent: refuses DELETE without --allow-destructive', () => {
  const c = { ...cfg(), requests: [{ req: 'del', method: 'DELETE', path: '/api/Users/2', path_template: '/api/Users/{id}' }] };
  assert.throws(() => buildPlan(c), /--allow-destructive/);
  assert.throws(() => buildPlan({ ...c, requests: [{ ...c.requests[0], method: 'POST' }] }), /--allow-destructive/);
  assert.equal(buildPlan(c, { allowDestructive: true }).length, 3);
});

test('agent: verb probes add HEAD and OPTIONS; the override POST needs opt-in AND --allow-destructive', () => {
  const safe = buildPlan({ ...cfg(), verb_probe: true, override_probe: true });
  assert.equal(safe.length, 9);
  assert.ok(!safe.some((p) => p.method === 'POST'));
  const lab = buildPlan({ ...cfg(), verb_probe: true, override_probe: true }, { allowDestructive: true });
  assert.equal(lab.length, 12);
  const override = lab.find((p) => p.req === 'basket-a:override');
  assert.equal(override.method, 'POST');
  assert.equal(override.headers['X-HTTP-Method-Override'], 'GET');
  const nonGet = buildPlan({ ...cfg(), verb_probe: true, requests: [{ req: 'o', method: 'OPTIONS', path: '/a', path_template: '/a' }] });
  assert.equal(nonGet.length, 3);
});

test('agent: --plan sends nothing and flags need values', () => {
  assert.equal(parseArgs(['--config', 'c.json', '--plan']).plan, true);
  assert.equal(parseArgs(['--config', 'c.json', '--dry-run']).plan, true);
  assert.throws(() => parseArgs(['--config', '--send']), /needs a value/);
  assert.throws(() => parseArgs(['--out']), /needs a value/);
});

test('agent: JSON keys are names only, canonical hash ignores key order', () => {
  assert.deepEqual(collectJsonKeys({ data: { id: 1, items: [{ name: 'x' }] } }), ['data', 'data.id', 'data.items', 'data.items[].name']);
  assert.equal(canonicalJson({ b: 1, a: [2, { d: 3, c: 4 }] }), '{"a":[2,{"c":4,"d":3}],"b":1}');
  const s1 = summarizeBody('{"a":1,"b":"secret-value"}', 200, cfg());
  const s2 = summarizeBody('{"b":"secret-value","a":1}', 200, cfg());
  assert.equal(s1.body_sha256, s2.body_sha256);
  assert.ok(!JSON.stringify(s1).includes('secret-value'));
});

test('agent: denied hint and sensitive key names', () => {
  assert.equal(summarizeBody('{"error":"Unauthorized"}', 200, cfg()).denied_hint, true);
  assert.equal(summarizeBody('<h1>Forbidden</h1>', 200, cfg()).denied_hint, true);
  assert.equal(summarizeBody('{"data":{"id":1},"error":null}', 200, cfg()).denied_hint, false);
  assert.equal(summarizeBody('{"data":{"id":1},"error":false}', 200, cfg()).denied_hint, false);
  const longData = JSON.stringify({ items: Array.from({ length: 100 }, (_, i) => ({ id: i, note: 'forbidden fruit' })) });
  assert.equal(summarizeBody(longData, 200, cfg()).denied_hint, false);
  assert.deepEqual(collectJsonKeys({ '': 1, a: 1 }), ['a']);
  assert.deepEqual(collectJsonKeys({ b: 1, a: 2 }), collectJsonKeys({ a: 2, b: 1 }));
  const s = summarizeBody('{"data":{"email":"a@b.c","password_hash":"x"}}', 200, { ...cfg(), sensitive_keys: ['email', 'passwordHash'] });
  assert.deepEqual(s.sensitive_keys, ['email', 'passwordHash']);
  assert.equal(s.denied_hint, false);
});

test('agent: .env parsing and the signature the bot verifies', () => {
  assert.deepEqual(parseEnv('# c\nAUTHDIFF_TOKEN_USER_A="abc"\nBAD LINE\nX=1'), { AUTHDIFF_TOKEN_USER_A: 'abc', X: '1' });
  assert.deepEqual(parseEnv("export A=b64==\nB=tok # note\nC='x # y'"), { A: 'b64==', B: 'tok', C: 'x # y' });
  assert.throws(() => signBatch('{}', 'k', 'not-a-number'), /numeric/);
  const h = signBatch('{"x":1}', 'k3y', '42', 1700000000, 'ab'.repeat(16));
  const expected = createHmac('sha256', 'k3y')
    .update(`1700000000.${'ab'.repeat(16)}.42.${createHash('sha256').update('{"x":1}').digest('hex')}`)
    .digest('hex');
  assert.equal(h['X-AuthDiff-Signature'], expected);
  assert.equal(h['X-AuthDiff-Admin'], '42');
});

test('agent end-to-end: fake lab with a basket IDOR -> valid batch -> BOLA_CONFIRMED', async () => {
  const basket = JSON.stringify({ status: 'success', data: { id: 1, UserId: 1, Products: [{ name: 'Apple Juice' }] } });
  const seen = [];
  const fakeFetch = async (url, init) => {
    seen.push(init);
    const auth = init.headers.Authorization;
    if (!auth) return new Response('{"error":"Unauthorized"}', { status: 401 });
    return new Response(basket, { status: 200 }); // both users get user_a's basket: the IDOR
  };
  const c = cfg();
  const batch = await runPlan(c, buildPlan(c), new Map([['user_a', 'ta'], ['user_b', 'tb']]), fakeFetch);
  assert.ok(!JSON.stringify(batch).includes('Apple Juice'));
  assert.ok(!JSON.stringify(batch).includes('Bearer'));
  assert.ok(seen.every((init) => init.redirect === 'manual' && init.signal));
  assert.equal(seen.filter((init) => init.headers.Authorization).length, 2);
  assert.equal(validateRawBatch(JSON.stringify(batch), c.scope).ok, true);
  const check = validateParsedBatch(batch, c.scope);
  assert.equal(check.ok, true);
  const cells = Object.fromEntries(diff(check.batch).cells.map((x) => [`${x.req}/${x.role}`, x.verdict]));
  assert.deepEqual(cells, { 'basket-a/anon': 'ENFORCED', 'basket-a/user_a': 'BASELINE', 'basket-a/user_b': 'BOLA_CONFIRMED' });
});

test('agent: a timeout becomes status 0 (INCONCLUSIVE), never a crash', async () => {
  const c = cfg();
  const batch = await runPlan(c, buildPlan(c), new Map([['user_a', 'ta']]), async () => {
    throw new Error('timeout');
  });
  assert.ok(batch.records.every((r) => r.status === 0));
  assert.equal(validateParsedBatch(batch, c.scope).ok, true);
});

test('agent: runPlan re-checks scope for every call, even if a caller skips checkConfig', async () => {
  const c = cfg();
  const plan = [{ req: 'x', method: 'GET', url: 'http://evil.example/a', role: 'anon', headers: {}, path_template: '/a', owner: null, admin_only: false, public: false, self: false }];
  let called = false;
  await assert.rejects(runPlan(c, plan, new Map(), async () => { called = true; return new Response(''); }), /out-of-scope/);
  assert.equal(called, false);
  await assert.rejects(runPlan({ ...c, scope: [] }, buildPlan(c), new Map(), async () => new Response('')), /scope is empty/);
});

test('agent: a stalled request is aborted after timeout_ms', async () => {
  const c = { ...cfg(), timeout_ms: 1000, roles: ['anon'] };
  const stalled = (url, init) => new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(new Error('aborted'))));
  const t0 = Date.now();
  const batch = await runPlan(c, buildPlan(c), new Map(), stalled);
  assert.equal(batch.records[0].status, 0);
  assert.ok(Date.now() - t0 < 3000);
});

// ── HAR import ──────────────────────────────────────────────────────────────────────────────────────────────

const entry = (url, mimeType = 'application/json', method = 'GET', extra = {}) => ({
  request: {
    method, url,
    headers: [{ name: 'Authorization', value: 'Bearer SECRET-TOKEN-VALUE' }, { name: 'Cookie', value: 'token=SECRET-COOKIE' }],
    ...extra,
  },
  response: { status: 200, content: { mimeType, text: '{"email":"jim@juice-sh.op","password":"hash"}' } },
});

test('har: ids become {id}, at most two objects per template, only same-origin JSON GETs to a lab host', () => {
  assert.equal(templateOf('/rest/basket/6'), '/rest/basket/{id}');
  assert.equal(templateOf('/api/Users/0c2e4b1a-1f2d-4c3b-9a8e-123456789abc/cards'), '/api/Users/{id}/cards');
  const har = { log: { entries: [
    entry('http://192.168.56.103:3000/rest/basket/2'),
    entry('http://192.168.56.103:3000/rest/basket/3'),
    entry('http://192.168.56.103:3000/rest/basket/4'),
    entry('http://192.168.56.103:3000/api/Products?q=apple&token=abc'),
    entry('http://192.168.56.103:3000/main.js', 'application/javascript'),
    entry('http://192.168.56.103:3000/rest/user/login', 'application/json', 'POST'),
    entry('http://192.168.56.103:3000/assets/i18n/en.json'),
    entry('https://cdn.example.com/api/x'),
    entry('http://192.168.56.104:3000/api/Other'),
  ] } };
  const { config, todo } = harToConfig(har);
  assert.equal(config.base_url, 'http://192.168.56.103:3000');
  assert.deepEqual(config.scope, ['192.168.56.103:3000']);
  assert.deepEqual(config.requests.map((r) => r.path), ['/rest/basket/2', '/rest/basket/3', '/api/Products']);
  assert.ok(config.requests.every((r) => r.owner === undefined && !r.admin_only && !r.public), 'labels stay the tester\'s decision');
  assert.equal(todo.length, 2);
  assert.equal(checkConfig(config), null, 'the draft passes the same fail-closed config check');
  assert.equal(config.requests.length, new Set(config.requests.map((r) => r.req)).size);
});

test('har: no header, cookie, query value or body from the HAR reaches the draft', () => {
  const { config } = harToConfig({ log: { entries: [entry('http://192.168.56.103:3000/rest/basket/2?token=QUERY-SECRET')] } });
  const out = JSON.stringify(config);
  for (const secret of ['SECRET-TOKEN-VALUE', 'SECRET-COOKIE', 'QUERY-SECRET', 'jim@juice-sh.op', 'Authorization']) {
    assert.ok(!out.includes(secret), secret);
  }
});

test('har: a file with no lab JSON request, or not a HAR at all, is refused', () => {
  assert.throws(() => harToConfig({}), /not a HAR/);
  assert.throws(() => harToConfig({ log: { entries: [entry('https://api.example.com/users/1')] } }), /no same-origin JSON GET/);
  assert.throws(() => parseArgs(['--from-har', 'a.har', '--config', 'd.json', '--send']), /only writes a draft/);
  assert.equal(parseArgs(['--from-har', 'a.har', '--config', 'd.json']).har, 'a.har');
});