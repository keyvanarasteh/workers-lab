import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { Env } from '@workers-lab/engine';
import worker from '../worker';
import { fakeCore } from '../../../../workers-engine/tests/fixtures/telegram';

test('setup titles the menu button from MENU_BUTTON_TEXT', async () => {
  const titles: string[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    if (String(url).endsWith('/setChatMenuButton')) titles.push(JSON.parse(String(init?.body)).menu_button.text);
    return Response.json({ ok: true, result: { username: 'qworkersbot' } });
  }) as typeof fetch;
  try {
    for (const MENU_BUTTON_TEXT of ['Workers Lab', undefined]) {
      const { core } = fakeCore({
        TELEGRAM_BOT_TOKEN: 'test-token-not-real', ADMIN_TOKEN: 'test-admin', PUBLIC_URL: 'https://workers.qrofessor.com',
        ASSETS: {} as Fetcher, MENU_BUTTON_TEXT,
      });
      const res = await worker.fetch(
        new Request('https://workers.qrofessor.com/admin/tg/setup', { method: 'POST', headers: { authorization: 'Bearer test-admin' } }),
        core.env as Env,
        { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
      );
      assert.equal(res.status, 200);
    }
  } finally {
    globalThis.fetch = real;
  }
  assert.deepEqual(titles, ['Workers Lab', 'App']);
});
