import { kv } from 'sdk';
import { createBot } from './engine/bot.js';
import { requireAdmin } from './engine/admin.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { menu, question, grade, repeat, formatResult, build, buildHelp, remindHelp, privacy, weekdays } from './lesson.js';
import { read, save, remove, summary, record, forget } from './store.js';

const show = (reply, page) => reply(page.text, { reply_markup: inlineKeyboard(page.rows) });
const choose = async reply => show(reply, menu((await read('focus'))?.value));
const privateOnly = 'Alıştırmalar ve sonuçlar için botun özel sohbetini kullan.';

export const commands = {
  scenarios: { description: 'Bir olay seç ve güvenli adımı bul', run: ({message, reply}) =>
    message.chat.type === 'private' ? choose(reply) : reply(privateOnly) },
  app: { description: 'Mini App’i aç', async run({message, reply}) {
    if (message.chat.type !== 'private') return reply(privateOnly);
    const url = await kv.get('workshop:url');
    if (!url) return reply('Yerel testte Mini App kapalı. Aynı kartlar için /scenarios yaz.');
    return reply('Karar Atölyesi', {reply_markup: {inline_keyboard: [[{text:'Kartları aç', web_app:{url}}]]}});
  }},
  readiness: { description: 'Ekip özeti · yönetici', async run({userId, message, reply}) {
    await requireAdmin(userId);
    return message.chat.type === 'private' ? reply(await summary()) : reply(privateOnly);
  }},
  build: { description: 'Konu ve ekip seç · yönetici', async run({userId, message, args, reply}) {
    await requireAdmin(userId);
    if (message.chat.type !== 'private') return reply(privateOnly);
    const c = build(args);
    if (!c) return reply(buildHelp);
    await save('focus', userId, 0, c.id);
    return reply('İlk kart güncellendi · ' + c.team + ' / ' + c.title + '\n\n' + c.story);
  }},
  remind_team: { description: 'Haftalık hatırlatma · yönetici', async run({userId, chatId, message, args, reply}) {
    await requireAdmin(userId);
    if (!['private','group','supergroup'].includes(message.chat.type)) return reply(privateOnly);
    if (args === 'off') { await remove('reminder'); return reply('Hatırlatma kapatıldı.'); }
    if (!/^[1-7]$/.test(args)) return reply(remindHelp);
    await save('reminder', userId, chatId, args);
    return reply('Bu sohbet için her ' + weekdays[Number(args)-1] + ' 09.00 (Türkiye). İptal /remind_team off');
  }},
  ping: {description: 'Bağlantıyı doğrula', run: ({reply}) => reply('Karar Atölyesi hazır. /scenarios ile başla.')},
};

export const bot = createBot({
  title: 'Karar Atölyesi · MYO062', commands, privacyLines: [privacy], forgetHooks: [forget],
  callbacks: {
    'case:': async ({query, userId, chatId, rest, reply}) => {
      if (query.message?.chat.type !== 'private' || chatId !== userId) return reply(privateOnly);
      if (rest === 'list') return choose(reply);
      const page = question(rest);
      return page ? show(reply, page) : reply('Geçersiz kart.');
    },
    'pick:': async ({query, userId, chatId, rest, reply}) => {
      if (query.message?.chat.type !== 'private' || chatId !== userId) return reply(privateOnly);
      const match = /^([a-z]+\.[a-z]+):([0-2])$/.exec(rest);
      const result = match && grade(match[1], Number(match[2]));
      if (!result) return reply('Geçersiz karar.');
      return show(reply, { text: formatResult(result, await record(userId, result)), rows: repeat });
    },
  },
});
