// Tests for the local os-lab agent (lives in bots/authdiff/agent/; the runner only scans tests/ folders).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac, createHash } from 'node:crypto';
import {
  buildPlan, canonicalJson, checkConfig, collectJsonKeys, parseEnv, runPlan, signBatch, summarizeBody,
} from '../../agent/authdiff-agent.mjs';
import { validateParsedBatch } from '../tgcloud/lib/batch.js';
import { diff } from '../tgcloud/lib/diff.js';

const cfg = () => ({
  base_url: 'http://192.168.56.10:3000',
  scope: ['192.168.56.10:3000'],
  roles: ['anon', 'user_a', 'user_b'],
  delay_ms: 0,
  verb_probe: false,
  sensitive_keys: ['email', 'passwordHash'],
  deny_patterns: ['unauthori[sz]ed', 'forbidden'],
  requests: [{ req: 'basket-a', path: '/rest/basket/1', path_template: '/rest/basket/{id}', owner: 'user_a' }],
});

test('agent: refuses an empty scope and an out-of-scope request (fail-closed)', () => {
  assert.match(checkConfig({ ...cfg(), scope: [] }), /scope is empty/);
  assert.match(checkConfig({ ...cfg(), base_url: 'http://evil.example' }), /OUT OF SCOPE/);
  assert.equal(checkConfig(cfg()), null);
});

test('agent: refuses DELETE without --allow-destructive', () => {
  const c = { ...cfg(), requests: [{ req: 'del', method: 'DELETE', path: '/api/Users/2' }] };
  assert.throws(() => buildPlan(c), /--allow-destructive/);
  assert.equal(buildPlan(c, { allowDestructive: true }).length, 3);
});

test('agent: verb probes add HEAD, OPTIONS and a GET override per role', () => {
  const plan = buildPlan({ ...cfg(), verb_probe: true });
  assert.equal(plan.length, 12);
  const override = plan.find((p) => p.req === 'basket-a:override');
  assert.equal(override.method, 'POST');
  assert.equal(override.headers['X-HTTP-Method-Override'], 'GET');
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
  const s = summarizeBody('{"data":{"email":"a@b.c","password_hash":"x"}}', 200, { ...cfg(), sensitive_keys: ['email', 'passwordHash'] });
  assert.deepEqual(s.sensitive_keys, ['email', 'passwordHash']);
  assert.equal(s.denied_hint, false);
});

test('agent: .env parsing and the signature the bot verifies', () => {
  assert.deepEqual(parseEnv('# c\nAUTHDIFF_TOKEN_USER_A="abc"\nBAD LINE\nX=1'), { AUTHDIFF_TOKEN_USER_A: 'abc', X: '1' });
  const h = signBatch('{"x":1}', 'k3y', '42', 1700000000, 'ab'.repeat(16));
  const expected = createHmac('sha256', 'k3y')
    .update(`1700000000.${'ab'.repeat(16)}.42.${createHash('sha256').update('{"x":1}').digest('hex')}`)
    .digest('hex');
  assert.equal(h['X-AuthDiff-Signature'], expected);
  assert.equal(h['X-AuthDiff-Admin'], '42');
});

test('agent end-to-end: fake lab with a basket IDOR -> valid batch -> BOLA_CONFIRMED', async () => {
  const basket = JSON.stringify({ status: 'success', data: { id: 1, UserId: 1, Products: [{ name: 'Apple Juice' }] } });
  const fakeFetch = async (url, init) => {
    const auth = init.headers.Authorization;
    if (!auth) return new Response('{"error":"Unauthorized"}', { status: 401 });
    return new Response(basket, { status: 200 }); // both users get user_a's basket: the IDOR
  };
  const c = cfg();
  const batch = await runPlan(c, buildPlan(c), { user_a: 'ta', user_b: 'tb' }, fakeFetch);
  assert.ok(!JSON.stringify(batch).includes('Apple Juice'));
  assert.ok(!JSON.stringify(batch).includes('Bearer'));
  const check = validateParsedBatch(batch, c.scope);
  assert.equal(check.ok, true);
  const cells = Object.fromEntries(diff(check.batch).cells.map((x) => [`${x.req}/${x.role}`, x.verdict]));
  assert.deepEqual(cells, { 'basket-a/anon': 'ENFORCED', 'basket-a/user_a': 'BASELINE', 'basket-a/user_b': 'BOLA_CONFIRMED' });
});

test('agent: a timeout becomes status 0 (INCONCLUSIVE), never a crash', async () => {
  const c = cfg();
  const batch = await runPlan(c, buildPlan(c), { user_a: 'ta', user_b: 'tb' }, async () => {
    throw new Error('timeout');
  });
  assert.ok(batch.records.every((r) => r.status === 0));
  assert.equal(validateParsedBatch(batch, c.scope).ok, true);
});
