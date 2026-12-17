import { api, db } from 'sdk';
import { eq } from 'sdk/db';
import { ctDomains } from '../schema.js';
import { escapeHtml } from '../lib/engine/format.js';

export default async function notifySubdomains(input) {
  if (!input || !input.chatId || !input.rootDomain || !Array.isArray(input.subdomains) || !input.subdomains.length) return;
  const domain = await db.select().from(ctDomains).where(eq(ctDomains.id, `${input.chatId}:${input.rootDomain}`)).get();
  if (!domain) return;
  const lines = input.subdomains.map((s) => `• <code>${escapeHtml(s)}</code>`);
  const keyboard = (input.ids || []).slice(0, 4).map((id, i) => [
    { text: `Ack #${i + 1}`, callback_data: `ct:ack:${id}` },
    { text: `Flag #${i + 1}`, callback_data: `ct:flag:${id}` },
  ]);
  await api.sendMessage({
    chat_id: input.chatId,
    text: `<b>New CT Subdomains Detected</b> (<code>${escapeHtml(input.rootDomain)}</code>)\n\n${lines.join('\n')}`,
    parse_mode: 'HTML',
    ...(keyboard.length ? { reply_markup: { inline_keyboard: keyboard } } : {}),
  });
}
