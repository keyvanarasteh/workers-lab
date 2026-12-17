import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { sent, reset } from '../../../workers-engine-tgcloud/testing/register.mjs';

// Token'ı .dev.vars.local dosyasından veya ortam değişkeninden oku
let token = process.env.TELEGRAM_BOT_TOKEN;
if (!token) {
  try {
    const raw = readFileSync(resolve('bots/artifact-vault/tgcloud/.dev.vars.local'), 'utf8');
    const m = raw.match(/TELEGRAM_BOT_TOKEN\s*=\s*["']?([^"'\r\n]+)["']?/);
    if (m) token = m[1].trim();
  } catch {}
}
if (!token) {
  console.error('Hata: TELEGRAM_BOT_TOKEN bulunamadı (.dev.vars.local veya export kontrol et).');
  process.exit(1);
}

const { bot } = await import('./tgcloud/lib/config.js');
const API = `https://api.telegram.org/bot${token}`;

async function tg(method, body = {}) {
  const res = await fetch(`${API}/${method}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return res.json();
}

async function flushSent() {
  for (const m of sent()) {
    const payload = {
      chat_id: m.chat_id ?? m.chatId,
      text: m.text,
      parse_mode: m.parse_mode ?? 'HTML',
    };
    if (m.reply_markup) payload.reply_markup = m.reply_markup;
    await tg('sendMessage', payload);
  }
  reset();
}

console.log('Local tgcloud runner ready. Telegram test botuna /ping yaz. Durdurmak için Ctrl+C.');

let offset = 0;
while (true) {
  try {
    const res = await fetch(`${API}/getUpdates?timeout=25&offset=${offset}`);
    const data = await res.json();
    if (!data.ok || !Array.isArray(data.result)) continue;

    for (const u of data.result) {
      offset = u.update_id + 1;
      if (u.message) {
        console.log('<- message:', u.message.text ?? '(dosya)');
        await bot.message(u.message);
        await flushSent();
      } else if (u.callback_query) {
        console.log('<- callback:', u.callback_query.data);
        await bot.callbackQuery(u.callback_query);
        await tg('answerCallbackQuery', { callback_query_id: u.callback_query.id });
        await flushSent();
      }
    }
  } catch (err) {
    console.error('Polling hatası:', err.message);
    await new Promise((r) => setTimeout(r, 2000));
  }
}
