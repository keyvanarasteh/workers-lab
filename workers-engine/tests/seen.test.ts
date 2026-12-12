import { test } from 'node:test';
import assert from 'node:assert/strict';
import { handleWebhook } from '../src/bot/webhook';
import { claimUpdate, sweepUpdates } from '../src/lib/seen';
import type { Env } from '../src/env';
import { fakeCore } from './fixtures/telegram';

function database() {
  const rows = new Map<number, number>();
  const db = {
    rows,
    prepare: (sql: string) => ({
      bind: (...args: unknown[]) => ({
        run: async () => {
          if (sql.includes('INSERT INTO seen_updates')) {
            const [id, seenAt] = args as [number, number];
            if (rows.has(id)) return { meta: { changes: 0 } };
            rows.set(id, seenAt);
            return { meta: { changes: 1 } };
          }
          if (sql.includes('DELETE FROM seen_updates')) {
            const [cutoff] = args as [number];
            let changes = 0;
            for (const [id, seenAt] of rows) {
              if (seenAt < cutoff) {
                rows.delete(id);
                changes++;
              }
            }
            return { meta: { changes } };
          }
          return { meta: { changes: 0 } };
        },
      }),
    }),
  };
  return { rows, db: db as unknown as D1Database };
}

test('seen: an update id is claimed once in D1', async () => {
  const { db } = database();
  assert.equal(await claimUpdate(db, 1), true);
  assert.equal(await claimUpdate(db, 1), false);
  assert.equal(await claimUpdate(db, 2), true);
});

test('seen: a database error does not silence the bot', async () => {
  const broken = { prepare: () => { throw new Error('D1 down'); } } as unknown as D1Database;
  assert.equal(await claimUpdate(broken, 1), true);
});

test('seen: sweep keeps one day', async () => {
  const { rows, db } = database();
  rows.set(1, 0);
  await claimUpdate(db, 2);
  assert.equal(await sweepUpdates(db), 1);
  assert.equal(await claimUpdate(db, 2), false);
});

test('seen: handleWebhook deduplicates via D1 without touching KV', async () => {
  const { db } = database();
  const { core, pending } = fakeCore();
  let kvUsed = false;
  const cache = {
    get: async () => { kvUsed = true; return null; },
    put: async () => { kvUsed = true; },
  } as unknown as KVNamespace;

  const env = {
    ...core.env,
    DB: db,
    CACHE: cache,
    TELEGRAM_WEBHOOK_SECRET: 'hook-secret',
  } as Env;
  const ctx = {
    waitUntil: (p: Promise<unknown>) => { pending.push(p); },
    passThroughOnException: () => {},
  } as unknown as ExecutionContext;

  const makeReq = () => new Request('https://example.com/tg/webhook', {
    method: 'POST',
    headers: { 'x-telegram-bot-api-secret-token': 'hook-secret' },
    body: JSON.stringify({ update_id: 99, message: { message_id: 1, date: 0, chat: { id: 42, type: 'private' }, text: '/start' } }),
  });

  const first = await handleWebhook(makeReq(), env, ctx, {});
  assert.deepEqual(await first.json(), { ok: true });

  const second = await handleWebhook(makeReq(), env, ctx, {});
  assert.deepEqual(await second.json(), { ok: true, duplicate: true });
  assert.equal(kvUsed, false);
  await Promise.allSettled(pending);
});
