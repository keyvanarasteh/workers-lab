import { db } from 'sdk';
import { subs } from '../schema.js';
import { escapeHtml } from '../lib/engine/format.js';
import { send } from '../lib/engine/bot.js';
import { TIPS } from '../lib/phish.js';

// Daily schedule: today's security tip to every /tips on subscriber.
export default async function () {
  const tip = TIPS[Math.floor(Date.now() / 86_400_000) % TIPS.length];
  for (const s of await db.select().from(subs).all()) {
    await send(s.chatId, `💡 <b>Günün güvenlik ipucu</b>\n${escapeHtml(tip.tr)}`).catch(() => null);
  }
}
