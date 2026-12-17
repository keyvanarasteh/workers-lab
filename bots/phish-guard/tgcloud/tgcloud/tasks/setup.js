import { kv } from 'sdk';
import { commands } from '../lib/config.js';
import { runSetup } from '../lib/engine/setup.js';

// npx tgcloud run tasks/setup '{ adminIds: [123], appUrl: "https://app123.tgcloud.ai/" }'
export default async function (input) {
  await runSetup(input, commands);
  const appUrl = String(input?.appUrl ?? '');
  if (appUrl.startsWith('https://')) await kv.set('app:url', appUrl); // the /breach Mini App button
}
