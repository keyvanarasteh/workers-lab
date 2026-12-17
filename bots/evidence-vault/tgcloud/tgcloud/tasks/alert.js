import { send } from '../lib/engine/bot.js';
import { adminIds } from '../lib/config.js';

// Queue task: a tamper finding goes to every admin. The text was built and escaped by the bot.
export default async function (input) {
  const text = String(input?.text ?? '').slice(0, 3500);
  if (!text) return;
  for (const id of await adminIds()) await send(id, text).catch(() => null);
}
