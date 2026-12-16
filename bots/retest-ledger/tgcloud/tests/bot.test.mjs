import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { audit, findings, runs, scope } = await import('../tgcloud/schema.js');
const { default: retestSweep } = await import('../tgcloud/tasks/retestSweep.js');
const { default: alertRegression } = await import('../tgcloud/tasks/alertRegression.js');
const { default: dashboard } = await import('../tgcloud/endpoints/dashboard.js');
const { default: act } = await import('../tgcloud/endpoints/act.js');

beforeEach(reset);

const msg = (text, id = 99) => ({ text, from: { id, first_name: 'Eren' }, chat: { id, type: 'private' } });

test('empty scope, out-of-scope, and private URLs fail closed with zero fetch calls', async () => {
  await kv.set('admin:ids', [99]);
  let fetched = 0;
  onFetch(() => { fetched += 1; return { status: 200, headers: {} }; });

  await bot.message(msg('/finding_add high hsts https://portal.example.com/ Missing HSTS'));
  assert.match(sent().at(-1).text, /scope is empty/i);

  await bot.message(msg('/scope_add portal.example.com authorized'));
  await bot.message(msg('/finding_add high hsts https://evil.example/login Out of scope'));
  assert.match(sent().at(-1).text, /outside the authorized engagement scope/i);

  await bot.message(msg('/finding_add high hsts http://127.0.0.1/admin Private'));
  assert.match(sent().at(-1).text, /valid public/i);

  assert.equal(fetched, 0);
  assert.equal(await db.$count(findings), 0);
  assert.equal(await db.$count(audit), 4);
});

test('non-admin is refused on confidential commands, callbacks, and Mini App endpoints', async () => {
  await kv.set('admin:ids', [99]);

  await bot.message(msg('/roe', 42));
  assert.match(sent()[0].text, /Rules of Engagement/i);

  await bot.message(msg('/scope_list', 42));
  await bot.message(msg('/findings', 42));
  await bot.message(msg('/retest f-1', 42));
  await bot.message(msg('/attest f-1', 42));
  await bot.callbackQuery({ id: 'q1', data: 'retest:f-1', from: { id: 42 }, message: { chat: { id: 42 } } });

  for (const m of sent().slice(1)) assert.equal(m.text, 'Admins only.');

  await assert.rejects(() => dashboard({}, { initData: { user: { id: 42 } } }), /Admins only/);
  await assert.rejects(() => act({ action: 'retest', id: 'f-1' }, { initData: { user: { id: 42 } } }), /Admins only/);
});

test('passive retest, regression sweep alert, SHA-256 attestation, and /forget work end-to-end', async () => {
  await kv.set('admin:ids', [99]);
  await bot.message(msg('/scope_add portal.example.com'));
  await bot.message(msg('/finding_add high hsts https://portal.example.com/ Missing HSTS'));

  const [created] = await db.select().from(findings).all();
  assert.ok(created && created.status === 'open');

  let posture = { status: 200, headers: { 'strict-transport-security': 'max-age=31536000' } };
  onFetch(() => posture);

  await bot.message(msg(`/retest ${created.id}`));
  assert.match(sent().at(-1).text, /fixed/i);
  assert.equal(await db.$count(runs), 1);

  // Simulate regression -> scheduled sweep queues alertRegression
  posture = { status: 200, headers: {} };
  await retestSweep();
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'alertRegression');

  await alertRegression(queued[0].input);
  assert.match(sent().at(-1).text, /Security Regression Detected/);

  // Mini App dashboard & attest endpoint
  const dash = await dashboard({}, { initData: { user: { id: 99 } } });
  assert.equal(dash.findings[0].status, 'regressed');

  const att = await act({ action: 'attest', id: created.id }, { initData: { user: { id: 99 } } });
  assert.match(att.markdown, /Remediation Attestation/);
  assert.match(att.markdown, /regressed/);

  // /forget deletes all user scope, findings, runs, and audit rows
  await bot.callbackQuery({ id: 'qf', data: 'forget:confirm', from: { id: 99 } });
  assert.equal(await db.$count(scope), 0);
  assert.equal(await db.$count(findings), 0);
  assert.equal(await db.$count(runs), 0);
  assert.equal(await db.$count(audit), 0);
});
