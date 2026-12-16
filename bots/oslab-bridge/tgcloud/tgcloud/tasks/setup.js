import { kv } from 'sdk';
import { commands, SCOPE_KEY } from '../lib/config.js';
import { normalizeScope } from '../lib/security.js';
import { runSetup } from '../lib/engine/setup.js';

// npx tgcloud run tasks/setup '{ adminIds: [123], scopeAllowed: ["oslab-linux-01","oslab-android-01"], appUrl: "https://app123.tgcloud.ai/" }'
export default async function (input) {
  await runSetup(input, commands);
  if (input?.scopeAllowed) {
    await kv.set(SCOPE_KEY, normalizeScope(input.scopeAllowed));
  }
}
