import { kv } from 'sdk';
import { commands } from '../lib/config.js';
import { runSetup } from '../lib/engine/setup.js';
import { settings, SETTINGS_KEY } from '../lib/store.js';

/**
 * npx tgcloud run tasks/setup '{ adminIds: [123], appUrl: "https://app123.tgcloud.ai/",
 *   threshold: 20, windowSec: 300, escalateAfter: 900, trusted: ["198.51.100.0/24"] }'
 * Settings are optional; anything left out keeps its current value (defaults: 20 hits / 300 s / 900 s / none).
 */
export default async function (input = {}) {
  await runSetup(input, commands);
  const current = await settings();
  const next = { ...current };
  for (const k of ['threshold', 'windowSec', 'escalateAfter', 'trusted']) if (input[k] !== undefined) next[k] = input[k];
  await kv.set(SETTINGS_KEY, next);
  console.log('settings', await settings());
}
