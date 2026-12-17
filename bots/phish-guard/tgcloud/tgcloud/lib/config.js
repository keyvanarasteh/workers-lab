import { api, db, kv, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { checks, lists, quiz, reports, subs } from '../schema.js';
import { ADMIN_KEY, normalizeIds } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  answerQuiz, checkLink, fetchRange, fileReport, limit, now, randomIndex, renderCheck, requireAdmin, upsertList,
} from './guard.js';
import { matchRange, parseHost, parseLink, parseSha1, QUIZ } from './phish.js';

const words = (args) => String(args ?? '').trim().split(/\s+/).filter(Boolean);

async function report(userId, host, reply) {
  await limit('report', userId);
  const r = await fileReport(userId, host, tasks.enqueue);
  return reply(r === 'sent'
    ? `🚩 Bildirildi: <code>${escapeHtml(host)}</code>. Bir yönetici inceleyecek. Teşekkürler!`
    : 'Bu alan adı zaten listede veya bildirilmiş.');
}

const listCmd = (name, kind) => ({
  description: `Admin: ${kind === 'block' ? 'block' : 'allow-list'} a domain: /${name} <domain> [note]`,
  run: async ({ userId, args, reply }) => {
    await requireAdmin(userId);
    const [raw, ...note] = words(args);
    let host;
    try {
      host = parseHost(raw ?? '');
    } catch {
      return reply(`Kullanım: /${name} &lt;alan-adı&gt; [not]`);
    }
    await upsertList(host, kind, note.join(' ').slice(0, 200) || null, userId);
    return reply(`${kind === 'block' ? '⛔' : '✅'} <code>${escapeHtml(host)}</code> → ${kind} listesi.`);
  },
});

export const commands = {
  check: {
    description: 'Check a link without opening it: /check <link>',
    run: async ({ userId, args, reply }) => {
      if (!String(args ?? '').trim()) return reply('Kullanım: /check &lt;link&gt; — linki AÇMAM, yalnızca adresini incelerim.');
      await limit('check', userId);
      const { a, id } = await checkLink(userId, args);
      const extra = a.reasons.includes('blocked') ? {} : { reply_markup: inlineKeyboard([[{ text: '🚩 Oltalama olarak bildir', data: `pg:r:${id}` }]]) };
      return reply(renderCheck(a), { ...extra, link_preview_options: { is_disabled: true } });
    },
  },
  report: {
    description: 'Report a link as phishing: /report <link>',
    run: async ({ userId, args, reply }) => {
      let host;
      try {
        host = parseLink(args).hostname.toLowerCase();
      } catch {
        return reply('Kullanım: /report &lt;link&gt;');
      }
      return report(userId, host, reply);
    },
  },
  breach: {
    description: 'Was my password leaked? (k-anonymity, Mini App)',
    run: async ({ reply }) => {
      const url = await kv.get('app:url');
      const text = '🔑 <b>Şifrem sızdı mı?</b>\nŞifreni bana ASLA gönderme.\n\n1) Mini App şifreni <b>kendi telefonunda</b> SHA-1 ile özetler ve yalnızca ilk 5 karakteri gönderir (k-anonimlik).\n2) Ya da SHA-1 özetini kendin hesapla: /breach_sha1 &lt;40 karakter&gt;';
      return reply(text, url ? { reply_markup: { inline_keyboard: [[{ text: '🛡️ Mini App', web_app: { url } }]] } } : {});
    },
  },
  breach_sha1: {
    description: 'Breach check by SHA-1 hash: /breach_sha1 <40 hex>',
    run: async ({ message, userId, chatId, args, reply }) => {
      await api.deleteMessage({ chat_id: chatId, message_id: message.message_id }).catch(() => null);
      const sha1 = parseSha1(args);
      if (!sha1) return reply('⛔ Reddedildi: bu bir SHA-1 özeti değil. Şifreni asla düz metin gönderme! Mesajını silmeye çalıştım. /breach');
      await limit('breach', userId);
      let body;
      try {
        body = await fetchRange(sha1.slice(0, 5));
      } catch {
        return reply('Sızıntı servisine şu an ulaşılamıyor. Biraz sonra tekrar dene.');
      }
      const n = matchRange(body, sha1);
      return reply(`${n ? `🚨 Bu şifre bilinen sızıntılarda <b>${n}</b> kez görülmüş. Hemen değiştir.` : '✅ Bilinen sızıntılarda bulunamadı.'}\n<i>Dışarı giden: yalnızca <code>${sha1.slice(0, 5)}</code>.</i>`);
    },
  },
  quiz: {
    description: 'Phishing awareness quiz',
    run: async ({ userId, reply }) => {
      await limit('quiz', userId);
      const i = randomIndex(QUIZ.length);
      return reply(`🎣 <b>Oltalama mı, gerçek mi?</b> (${i + 1}/${QUIZ.length})\n\n${escapeHtml(QUIZ[i].text.tr)}`, {
        reply_markup: inlineKeyboard([[{ text: '🎣 Oltalama', data: `pg:q:${i}:p` }, { text: '✅ Gerçek', data: `pg:q:${i}:l` }]]),
      });
    },
  },
  tips: {
    description: 'Daily security tip: /tips on | off',
    run: async ({ userId, chatId, args, reply }) => {
      const mode = words(args)[0];
      if (mode === 'on') {
        await db.insert(subs).values({ chatId, userId, createdAt: now() }).onConflictDoUpdate({ target: subs.chatId, set: { userId } }).run();
        return reply('🔔 Günlük güvenlik ipucu açıldı. Kapatmak için /tips off');
      }
      if (mode === 'off') {
        await db.delete(subs).where(eq(subs.chatId, chatId)).run();
        return reply('🔕 Günlük ipucu kapatıldı.');
      }
      return reply('Kullanım: /tips on | off');
    },
  },
  block: listCmd('block', 'block'),
  allow: listCmd('allow', 'allow'),
  unblock: {
    description: 'Admin: remove a domain from the lists',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      let host;
      try {
        host = parseHost(words(args)[0] ?? '');
      } catch {
        return reply('Kullanım: /unblock &lt;alan-adı&gt;');
      }
      await db.delete(lists).where(eq(lists.host, host)).run();
      return reply(`<code>${escapeHtml(host)}</code> listelerden çıkarıldı.`);
    },
  },
  stats: {
    description: 'Admin: statistics',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const since = now() - 7 * 86_400;
      const recent = (await db.select().from(checks).all()).filter((c) => c.at >= since);
      const n = (v) => recent.filter((c) => c.verdict === v).length;
      const open = (await db.select().from(reports).all()).filter((r) => r.status === 'open').length;
      const listed = await db.select().from(lists).all();
      return reply(`📊 <b>Phish Guard (son 7 gün)</b>\nKontrol: ${recent.length} · 🚨 ${n('danger')} · ⚠️ ${n('suspicious')} · ✅ ${n('clean')}\nAçık bildirim: ${open}\nKara liste: ${listed.filter((l) => l.kind === 'block').length} · Güvenli liste: ${listed.filter((l) => l.kind === 'allow').length}`);
    },
  },
  feed_refresh: {
    description: 'Admin: refresh the phishing feed now',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      await tasks.enqueue('feed', {});
      return reply('🔄 Oltalama akışı güncellemesi kuyruğa alındı.');
    },
  },
};

/** UserErrors from a button press are shown to the presser, like the router does for commands. */
const safely = (fn) => async (ctx) => {
  try {
    return await fn(ctx);
  } catch (e) {
    if (e instanceof UserError) return ctx.reply(escapeHtml(e.message));
    throw e;
  }
};

async function decide(userId, id, block, reply) {
  await requireAdmin(userId);
  const r = /^[0-9a-f]{12}$/.test(id) ? await db.select().from(reports).where(eq(reports.id, id)).get() : null;
  if (!r || r.status !== 'open') return reply('Bu bildirim artık açık değil.');
  await db.insert(reports).values({ ...r, status: block ? 'blocked' : 'ignored', decidedBy: userId })
    .onConflictDoUpdate({ target: reports.id, set: { status: block ? 'blocked' : 'ignored', decidedBy: userId } }).run();
  if (block) await upsertList(r.host, 'block', 'user report', userId);
  return reply(block ? `⛔ <code>${escapeHtml(r.host)}</code> kara listeye alındı.` : `<code>${escapeHtml(r.host)}</code> bildirimi yoksayıldı.`);
}

const callbacks = {
  'pg:r:': safely(async ({ userId, rest, reply }) => {
    const row = /^[0-9a-f]{12}$/.test(rest) ? await db.select().from(checks).where(eq(checks.id, rest)).get() : null;
    if (!row || row.userId !== userId) return reply('Bu bildirim artık açık değil.');
    return report(userId, row.host, reply);
  }),
  'pg:b:': safely(({ userId, rest, reply }) => decide(userId, rest, true, reply)),
  'pg:i:': safely(({ userId, rest, reply }) => decide(userId, rest, false, reply)),
  'pg:q:': safely(async ({ userId, rest, reply }) => {
    await limit('quiz', userId);
    const [idx, said] = rest.split(':');
    const r = await answerQuiz(userId, Number(idx), said === 'p');
    return reply(`${r.right ? '✅ Doğru!' : '❌ Yanlış.'} ${escapeHtml(r.scenario.why.tr)}\n\nSkorun: <b>${r.correct}/${r.total}</b>. Yeni soru: /quiz`);
  }),
};

/** /forget: this user's checks, reports, quiz score and tip subscription. */
export async function forgetGuard(userId) {
  await db.delete(checks).where(eq(checks.userId, userId)).run();
  await db.delete(reports).where(eq(reports.reporter, userId)).run();
  await db.delete(quiz).where(eq(quiz.userId, userId)).run();
  await db.delete(subs).where(eq(subs.userId, userId)).run();
}

export const adminIds = async () => normalizeIds(await kv.get(ADMIN_KEY));

export const bot = createBot({
  title: 'Phish Guard (WRK-07)',
  commands,
  callbacks,
  privacyLines: [
    'Only the host, verdict and score of links you check (30 days), hosts you report, your quiz score and your tip subscription.',
    'No full link, password or password hash is ever stored; a breach check sends only the first 5 characters of a SHA-1 hash out.',
  ],
  forgetHooks: [forgetGuard],
});
