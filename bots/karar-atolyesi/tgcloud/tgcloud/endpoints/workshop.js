import { EndpointError } from 'sdk';
import { rateLimit } from '../lib/engine/ratelimit.js';
import { validUser, deck, parseAction } from '../lib/lesson.js';
import { read, record } from '../lib/store.js';

// Telegram Serverless verifies initData before dispatch. Never take identity from input.
export default async function workshop(input, ctx) {
  const user = ctx?.initData?.user;
  if (!validUser(user?.id) || user.is_bot) throw new EndpointError('Telegram oturumu gerekli.');
  if (!await rateLimit('app:' + user.id, 20, 60)) throw new EndpointError('Bir dakika bekle.');
  const op = parseAction(input);
  if (!op) throw new EndpointError('Geçersiz istek.');
  if (op.action === 'deck') return { cards: deck((await read('focus'))?.value) };
  return { ...op.result, counted: await record(user.id, op.result) };
}
