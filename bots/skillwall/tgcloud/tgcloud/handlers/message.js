import { bot, handleDocument } from '../lib/config.js';

export default async function (msg) {
  if (msg?.document && msg.from) return handleDocument(msg);
  return bot.message(msg);
}
