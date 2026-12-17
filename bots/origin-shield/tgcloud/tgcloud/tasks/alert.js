import { kv } from 'sdk';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { escapeHtml } from '../lib/engine/format.js';
import { inlineKeyboard } from '../lib/engine/keyboard.js';

export default async function (input = {}) {
  const admins = normalizeIds(await kv.get(ADMIN_KEY));
  if (!admins.length) return;

  let text = '';
  let extra = {};
  if (input.kind === 'cidr_drift') {
    text =
      `<b>⚠️ Cloudflare Edge CIDR Drift Detected</b>\n` +
      `Previous: <code>${escapeHtml(input.previousSha ?? 'n/a')}</code>\n` +
      `Current: <code>${escapeHtml(input.currentSha ?? 'n/a')}</code>\n` +
      `Ranges: ${input.ipv4Count ?? 0} IPv4 · ${input.ipv6Count ?? 0} IPv6`;
  } else if (input.kind === 'cloaking_regression' && input.domain) {
    text =
      `<b>🚨 Origin Cloaking Regression — ${escapeHtml(input.domain)}</b>\n` +
      `Score: <b>${input.score ?? 0}/100 (${escapeHtml(input.grade ?? 'F')})</b>\n` +
      `Top finding: ${escapeHtml(input.topFinding ?? 'Exposure detected')}`;
    const d = String(input.domain).slice(0, 48);
    extra = {
      reply_markup: inlineKeyboard([
        [
          { text: 'UFW Rules', data: `os:gen:ufw:${d}` },
          { text: 'Nginx mTLS', data: `os:gen:nginx:${d}` },
        ],
        [
          { text: 'Acknowledge', data: `os:ack:${d}` },
          { text: 'Mute 24h', data: `os:mute:${d}` },
        ],
      ]),
    };
  } else {
    return;
  }

  for (const chatId of admins) {
    await send(chatId, text, extra);
  }
}
