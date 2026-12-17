import { test } from 'node:test';
import assert from 'node:assert/strict';
import { compareCells, compareText, fixFacts, fixText, FIX_ADVICE } from '../compare';
import { answerText } from '../ai';
import type { DiffCell } from '../diff';
import type { FindingRow, RunRow } from '../store';

const cell = (req: string, role: string, verdict: DiffCell['verdict'], method: DiffCell['method'] = 'GET'): DiffCell => ({
  req, role, verdict, method, path_template: `/rest/${req}/{id}`,
});

const run = (id: string, cells: DiffCell[], created_at: number): RunRow => ({
  id, admin_id: 42, label: 'lab', target_hosts: '192.168.56.10:3000', agent: 'a', roles_json: '["user_a","user_b"]',
  counts_json: '{}', cells_json: JSON.stringify(cells), source: 'agent', created_at,
});

test('compare: fixed, new, still open and not retested are told apart cell by cell', () => {
  const before = [
    cell('basket', 'user_b', 'BOLA_CONFIRMED'), // fixed below
    cell('users', 'user_a', 'BFLA'), // still open
    cell('card', 'user_b', 'FIELD_LEAK'), // not in the retest
    cell('products', 'user_a', 'PUBLIC'),
    cell('orders', 'user_b', 'ENFORCED'), // becomes a finding
  ];
  const after = [
    cell('basket', 'user_b', 'ENFORCED'),
    cell('users', 'user_a', 'BFLA'),
    cell('products', 'user_a', 'PUBLIC'),
    cell('orders', 'user_b', 'BOLA_LIKELY'),
  ];
  const r = compareCells(before, after);
  assert.deepEqual(r.fixed.map((i) => [i.role, i.before, i.after]), [['user_b', 'BOLA_CONFIRMED', 'ENFORCED']]);
  assert.deepEqual(r.still.map((i) => i.after), ['BFLA']);
  assert.deepEqual(r.added.map((i) => [i.path_template, i.before, i.after]), [['/rest/orders/{id}', 'ENFORCED', 'BOLA_LIKELY']]);
  assert.deepEqual(r.untested.map((i) => i.before), ['FIELD_LEAK'], 'a missing cell is never counted as fixed');
});

test('compare: the same request with another method or role is another cell', () => {
  const r = compareCells([cell('basket', 'user_b', 'BOLA_CONFIRMED')], [
    cell('basket', 'user_b', 'BOLA_CONFIRMED', 'HEAD'),
    cell('basket', 'anon', 'ENFORCED'),
  ]);
  assert.equal(r.fixed.length, 0);
  assert.equal(r.untested.length, 1);
  assert.equal(r.added.length, 1);
});

test('compare text: counts line, sections, and every stored string is escaped', () => {
  const evil = cell('x', '<b>r</b>', 'BFLA');
  const text = compareText(run('aaaaaaaaaaaa', [cell('basket', 'user_b', 'BOLA_CONFIRMED'), evil], 1), run('bbbbbbbbbbbb', [cell('basket', 'user_b', 'ENFORCED'), evil], 2));
  assert.match(text, /aaaaaaaaaaaa<\/code> → <code>bbbbbbbbbbbb/);
  assert.match(text, /fixed 1 · 🆕 new 0 · ⚠️ still open 1/);
  assert.match(text, /BOLA_CONFIRMED → 🟩 ENFORCED/);
  assert.ok(!text.includes('<b>r</b>') && text.includes('&lt;b&gt;r&lt;/b&gt;'));
  assert.match(compareText(run('aaaaaaaaaaaa', [], 1), run('bbbbbbbbbbbb', [], 2)), /No findings in either run/);
});

const finding = (o: Partial<FindingRow> = {}): FindingRow => ({
  id: 7, run_id: 'aaaaaaaaaaaa', admin_id: 42, req: 'basket-a', verdict: 'BOLA_CONFIRMED', severity: 'high', owasp: 'API1:2023',
  method: 'GET', path_template: '/rest/basket/{id}', role: 'user_b', owner_role: 'user_a',
  evidence_json: JSON.stringify({ status: 200, body_len: 793, hash_match: true }), triage: 'new', created_at: 1, ...o,
});

test('fix advice: every finding verdict has reviewed advice in both languages with its OWASP reference', () => {
  for (const v of ['BOLA_CONFIRMED', 'BOLA_LIKELY', 'BFLA', 'FIELD_LEAK', 'VERB_BYPASS']) {
    const a = FIX_ADVICE[v]!;
    assert.ok(a.en && a.tr && /^OWASP API[0-9]:2023/.test(a.ref), v);
  }
  const en = fixText(finding(), 'en', null);
  assert.match(en, /How to fix #7/);
  assert.match(en, /owner_id/);
  assert.match(en, /API1:2023/);
  assert.ok(!en.includes('Workers AI'), 'no AI section without an AI answer');
  const tr = fixText(finding(), 'tr', 'Sahiplik <kontrolü> ekle.');
  assert.match(tr, /Nasıl düzeltilir #7/);
  assert.match(tr, /Workers AI/);
  assert.ok(tr.includes('&lt;kontrolü&gt;'), 'the model answer is escaped like any untrusted text');
});

test('fix facts: the model sees verdict, request template and roles only, never evidence values or hashes', () => {
  const facts = fixFacts(finding({ evidence_json: JSON.stringify({ body_sha256: 'f'.repeat(64), body_len: 793 }) }));
  assert.match(facts, /BOLA_CONFIRMED \(API1:2023\)/);
  assert.match(facts, /GET \/rest\/basket\/\{id\}/);
  assert.match(facts, /caller role: user_b/);
  assert.ok(!facts.includes('793') && !facts.includes('ffff'), facts);
});

test('ai answer: both the old { response } and the OpenAI-style shapes are read', () => {
  assert.equal(answerText({ response: ' a ' }), 'a');
  assert.equal(answerText({ choices: [{ message: { content: 'b' } }] }), 'b');
  assert.equal(answerText(null), '');
  assert.equal(answerText({ response: 3 }), '');
});
