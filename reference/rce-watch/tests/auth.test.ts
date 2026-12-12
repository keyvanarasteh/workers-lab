import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/index';
import type { Env } from '../src/types';

function makeEnv(ADMIN_TOKEN?: string): Env {
  return {
    STATE: {} as KVNamespace,
    TELEGRAM_BOT_TOKEN: 'test-token',
    TELEGRAM_CHAT_ID: '-100',
    ...(ADMIN_TOKEN !== undefined ? { ADMIN_TOKEN } : {}),
  };
}

test('reference/rce-watch refuses admin routes when ADMIN_TOKEN is unset', async () => {
  for (const [method, path] of [['GET', '/status'], ['POST', '/run'], ['POST', '/test-telegram']] as const) {
    const res = await worker.fetch(new Request(`https://example.com${path}`, { method }), makeEnv(undefined));
    assert.equal(res.status, 401, `${method} ${path} should return 401 when ADMIN_TOKEN is unset`);
  }
});
