import { api } from 'sdk';
import { escapeHtml } from '../lib/engine/format.js';

export default async function notifySubdomains(input) {
  if (!input || !input.chatId || !input.rootDomain || !Array.isArray(input.subdomains) || !input.subdomains.length) return;
  const lines = input.subdomains.slice(0, 10).map((s) => `• <code>${escapeHtml(s)}</code>`);
  await api.sendMessage({
    chat_id: input.chatId,
    text: `<b>New CT Subdomains Detected</b> (<code>${escapeHtml(input.rootDomain)}</code>)\n\n${lines.join('\n')}`,
    parse_mode: 'HTML',
  });
}
