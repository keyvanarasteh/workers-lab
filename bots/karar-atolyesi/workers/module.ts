import {
  defineModule, guarded, ownerOnly, rateLimit, HttpError, list, parseCommand,
  type AppContext, type Endpoint, type Schedule,
} from '@workers-lab/engine';
import {
  build, buildHelp, day, deck, formatResult, grade, intro, menu, parseAction, privacy,
  question, remindHelp, repeat, tip, validUser, weekday, weekdays,
} from '../tgcloud/tgcloud/lib/lesson.js';
import { read, record, save, summary, forget, cleanup } from './store';

const privateOnly = 'Alıştırmalar ve sonuçlar için botun özel sohbetini kullan.';
const choose = async (c:AppContext) => {
  if (!c.isPrivate) return c.reply(privateOnly);
  const page = menu((await read(c.env.DB, 'focus'))?.value);
  return c.replyWithKeyboard(page.text, page.rows);
};

export const workshop:Endpoint = async (input,c) => {
  if (c.via !== 'miniapp' || !validUser(c.user?.id) || c.user.is_bot) throw new HttpError(401,'Telegram oturumu gerekli.');
  const db = c.env.DB;
  if (!await rateLimit(db,'app:'+c.user.id,20,60)) throw new HttpError(429,'Bir dakika bekle.');
  const op = parseAction(input);
  if (!op) throw new HttpError(400,'Geçersiz istek.');
  if (op.action === 'deck') return { cards: deck((await read(db, 'focus'))?.value) };
  return { ...op.result, counted: await record(db,c.user.id,op.result,'app') };
};

export const remind:Schedule = async c => {
  const db = c.env.DB;
  const job = await read(db, 'reminder');
  if (!job || job.updated <= day()-90 || job.value !== String(weekday())) return;
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(job.owner))) return;
  const claim = await db.prepare('INSERT OR IGNORE INTO ka_dispatch(day) VALUES(?)').bind(day()).run();
  if (claim.meta.changes !== 1) return;
  const current = await read(db, 'reminder');
  if (!current || current.target !== job.target || current.owner !== job.owner || current.value !== job.value) return;
  await c.api.sendMessage({chat_id: job.target, text: tip});
};

const allowed = new Set(['start','help','app','privacy','forget','scenarios','readiness','build','remind_team','ping']);
export default defineModule({
  name:'karar-atolyesi',
  commands:[
    {command:'scenarios',description:{tr:'Bir olay seç ve karar ver',en:'Practise a scenario'}},
    {command:'ping',description:{tr:'Bağlantıyı doğrula',en:'Check connection'}},
    {command:'readiness',admin:true,description:{tr:'Ekip özeti',en:'Team readiness'}},
    {command:'build',admin:true,description:{tr:'İlk kartı oluştur',en:'Build a scenario'}},
    {command:'remind_team',admin:true,description:{tr:'Haftalık tekrar',en:'Weekly reminder'}},
  ],
  privacy:{tr:privacy, en:privacy},
  locales: {
    tr: { privacy_basics: 'Telegram yönlendirme kimliği ve son kullanım günü 30 gün tutulur. Hız sayaçları ve tekrar denetimi kısa sürelidir. Ad, kullanıcı adı, e-posta ve parola saklanmaz.' },
    en: { privacy_basics: 'Routing ID and last activity for 30 days, short-lived rate and replay controls. No names, emails or passwords.' },
  },
  register(r) {
    // Keep the engine's identity, rate limit, privacy and deletion pipeline. No signup or broadcast.
    r.use(async (c,next) => {
      if (!c.userId) return;
      if (c.kind === 'message') {
        const cmd = parseCommand(c.text, c.env.BOT_USERNAME);
        if (cmd?.name === 'forget' && (!c.isPrivate || c.userId !== c.chatId)) {
          await c.reply(privateOnly);
          return;
        }
        if (!cmd || !allowed.has(cmd.name)) {
          if (c.isPrivate) await c.reply('Bu işlem desteklenmiyor. /scenarios ile başla.');
          return;
        }
      } else if (c.kind === 'callback_query') {
        if (!c.isPrivate || c.userId !== c.chatId || !/^(case:|pick:|forget:(yes|no)$)/.test(c.data)) {
          await c.answer('Geçersiz işlem.'); return;
        }
      } else return;
      await next();
    });
    r.onCommand('start', c=>c.replyWithKeyboard(intro, [[{text:'Senaryoları aç',data:'case:list'}]]));
    r.onCommand('help', c=>c.reply(intro));
    r.onCommand('ping', c=>c.reply('Karar Atölyesi hazır. /scenarios ile başla.'));
    r.onCommand('scenarios', choose);
    r.onCallbackPrefix('case:', async (c,{rest})=>{
      if (rest === 'list') return choose(c);
      const page = question(rest);
      if (!page) return c.answer('Geçersiz kart.');
      return c.replyWithKeyboard(page.text, page.rows);
    });
    r.onCallbackPrefix('pick:', async (c,{rest})=>{
      const m = /^([a-z]+\.[a-z]+):([0-2])$/.exec(rest);
      const result = m && grade(m[1],Number(m[2]));
      if (!result || !c.userId) return c.answer('Geçersiz karar.');
      const counted = await record(c.env.DB,c.userId,result,'callback_query');
      return c.replyWithKeyboard(formatResult(result,counted),repeat);
    });
    r.onCommand('readiness', guarded(ownerOnly(), async c =>
      c.reply(c.isPrivate ? await summary(c.env.DB) : privateOnly)));
    r.onCommand('build', guarded(ownerOnly(), async (c,{args})=>{
      if (!c.isPrivate || !c.userId) return c.reply(privateOnly);
      const item = build(args);
      if (!item) return c.reply(buildHelp);
      await save(c.env.DB, 'focus', c.userId, 0, item.id);
      return c.reply('İlk kart güncellendi · ' + item.team + ' / ' + item.title + '\n\n' + item.story);
    }));
    r.onCommand('remind_team', guarded(ownerOnly(), async (c,{args})=>{
      if ((!c.isPrivate && !c.isGroup) || !c.chatId || !c.userId) return c.reply(privateOnly);
      if (args === 'off') {
        await c.env.DB.prepare("DELETE FROM ka_settings WHERE name='reminder'").run();
        return c.reply('Hatırlatma kapatıldı.');
      }
      if (!/^[1-7]$/.test(args)) return c.reply(remindHelp);
      await save(c.env.DB,'reminder',c.userId,c.chatId,args);
      return c.reply('Bu sohbet için her ' + weekdays[Number(args)-1] + ' 09.00 (Türkiye). İptal /remind_team off');
    }));
  },
  endpoints:{ workshop },
  schedules:{ '0 6 * * *':remind, '15 3 * * *':async c=>cleanup(c.env.DB) },
  forget,
});
