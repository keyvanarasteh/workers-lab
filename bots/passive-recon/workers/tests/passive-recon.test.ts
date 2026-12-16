import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import passiveRecon from '../module';
import { isDomainInScope, normalizeScopeDomain } from '../recon';

test('passive-recon: rejects private/invalid targets and accepts valid public domains', () => {
  assert.equal(normalizeScopeDomain('Example.COM'), 'example.com');
  assert.throws(() => normalizeScopeDomain('127.0.0.1'), /IP literals/);
  assert.throws(() => normalizeScopeDomain('localhost'), /valid public domain/);
  assert.throws(() => normalizeScopeDomain('https://example.com'), /without scheme/);
});

test('passive-recon: fail-closed when scope is empty and rejects out-of-scope domains', () => {
  assert.equal(isDomainInScope('example.com', []), false);
  assert.equal(isDomainInScope('api.example.com', ['example.com']), true);
  assert.equal(isDomainInScope('evil.com', ['example.com']), false);
});

test('passive-recon: /recon fails closed when scope allow-list is empty', async () => {
  const bot = createBot([basics, passiveRecon]);
  const { core, api } = fakeCore();
  const msg = fakeMessage('/recon example.com', {
    chat: { id: 1, type: 'private' },
    from: { id: 1, is_bot: false, first_name: 'Kadir' },
  });
  await handleMessage(bot.registry, msg, {
    ...core,
    bot,
    env: { ...core.env, ADMIN_CHAT_IDS: '1' },
  });
  const text = String(api.sent()[0]?.text ?? '');
  assert.match(text, /empty|fail-closed/i);
});

test('passive-recon: /scope refuses non-admin users', async () => {
  const bot = createBot([basics, passiveRecon]);
  const { core, api } = fakeCore();
  const msg = fakeMessage('/scope add example.com', {
    chat: { id: 2, type: 'private' },
    from: { id: 2, is_bot: false, first_name: 'Guest' },
  });
  await handleMessage(bot.registry, msg, {
    ...core,
    bot,
    env: { ...core.env, ADMIN_CHAT_IDS: '1' },
  });
  assert.match(String(api.sent()[0]?.text ?? ''), /admin/i);
});

test('passive-recon: forget deletes recon_targets and recon_runs', async () => {
  const db = fakeCore().db;
  await passiveRecon.forget?.(db as unknown as D1Database, 42);
  assert.ok(db.statements.some((s) => /DELETE FROM recon_targets/.test(s.sql) && s.binds[0] === 42));
  assert.ok(db.statements.some((s) => /DELETE FROM recon_runs/.test(s.sql) && s.binds[0] === 42));
});
