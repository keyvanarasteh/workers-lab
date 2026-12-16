import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import wrk03 from '../module';
import { diffDnsRecords, validatePublicDomain } from '../posture';

test('wrk-03: validates public domains and rejects invalid/private targets', () => {
  assert.equal(validatePublicDomain('Example.COM'), 'example.com');
  assert.throws(() => validatePublicDomain('127.0.0.1'), /Invalid or non-public/);
  assert.throws(() => validatePublicDomain('localhost'), /Invalid or non-public/);
});

test('wrk-03: diffDnsRecords detects added and removed records', () => {
  const diff = diffDnsRecords(
    { A: ['1.2.3.4'], TXT: ['v=spf1 -all'] },
    { A: ['1.2.3.4'], MX: ['10 mail.example.com'] },
  );
  assert.equal(diff.added.length, 1);
  assert.equal(diff.removed.length, 1);
  assert.equal(diff.summary, '+1/-1');
});

test('wrk-03: /posture fails closed when allow-list is empty and /allow blocks non-admin', async () => {
  const bot = createBot([basics, wrk03]);
  const { core, api } = fakeCore();
  await handleMessage(bot.registry, fakeMessage('/posture example.com', { chat: { id: 1, type: 'private' }, from: { id: 1, is_bot: false, first_name: 'Kadir' } }), {
    ...core, bot, env: { ...core.env, ADMIN_CHAT_IDS: '1' },
  });
  assert.match(String(api.sent()[0]?.text ?? ''), /empty/i);

  await handleMessage(bot.registry, fakeMessage('/allow add example.com', { chat: { id: 2, type: 'private' }, from: { id: 2, is_bot: false, first_name: 'Guest' } }), {
    ...core, bot, env: { ...core.env, ADMIN_CHAT_IDS: '1' },
  });
  assert.match(String(api.sent()[1]?.text ?? ''), /admin/i);
});

test('wrk-03: forget deletes posture_domains and posture_history', async () => {
  const db = fakeCore().db;
  await wrk03.forget?.(db as unknown as D1Database, 42);
  assert.ok(db.statements.some((s) => /DELETE FROM posture_domains/.test(s.sql) && s.binds[0] === 42));
  assert.ok(db.statements.some((s) => /DELETE FROM posture_history/.test(s.sql) && s.binds[0] === 42));
});
