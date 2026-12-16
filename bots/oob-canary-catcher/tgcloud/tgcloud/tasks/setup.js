import { api, kv } from 'sdk';
import { commands } from '../lib/config.js';
import { runSetup } from '../lib/engine/setup.js';
import { isValidHttpsBase } from '../lib/scope.js';

// npx tgcloud run tasks/setup '{ adminIds: [123], appUrl: "https://app123.tgcloud.ai/", catcherUrl: "https://worker.example/m/oob-canary-catcher" }'
export default async function (input = {}) {
  await runSetup(input, commands);
  const appUrl = String(input.appUrl ?? '').trim();
  if (isValidHttpsBase(appUrl)) await kv.set('oob:app_url', appUrl);
  const catcherUrl = String(input.catcherUrl ?? '').trim();
  if (isValidHttpsBase(catcherUrl)) await kv.set('oob:catcher_url', catcherUrl);
  try {
    const me = await api.getMe();
    if (me?.username) await kv.set('oob:bot_username', String(me.username));
  } catch {
    // Offline or local runner without getMe
  }
}
