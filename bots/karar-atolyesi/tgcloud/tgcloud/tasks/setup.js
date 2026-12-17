import { kv } from 'sdk';
import { commands } from '../lib/config.js';
import { runSetup } from '../lib/engine/setup.js';

export default async function setup(input = {}) {
  if (input.appUrl && !/^https:\/\/app[0-9]+\.tgcloud\.ai\/?$/.test(input.appUrl)) throw Error('Invalid Mini App URL');
  await runSetup(input, commands);
  if (input.appUrl) await kv.set('workshop:url', input.appUrl);
  else await kv.delete('workshop:url');
}
