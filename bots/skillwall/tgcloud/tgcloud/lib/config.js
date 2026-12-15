import { api } from 'sdk';
import { db, desc, eq } from 'sdk/db';
import { allowlist, inspections } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { rateLimit } from './engine/ratelimit.js';
import { UserError } from './engine/validate.js';
import { inspect, MAX_BYTES } from './scanner.js';
import {
  alertAdmins, decodeUtf8, formatFindings, formatResult, ICON,
  loadPolicy, nowSec, parseHost, recordInspection, savePolicy,
} from './store.js';

const TOGGLES = {
  bi: 'blockInvisible',
  br: 'blockRemoteExec',
  be: 'blockExfil',
  bj: 'blockInjection',
};

const TOGGLE_LABELS = {
  bi: 'Görünmez karakter / benzer harf → BLOCK',
  br: 'Uzaktan kod çalıştırma → BLOCK',
  be: 'Gizli dosya okuyup dışarı gönderme → BLOCK',
  bj: 'Prompt injection → BLOCK',
};

const ERROR_TEXT = {
  BAD_KIND: 'Tür skill ya da mcp olmalı.',
  EMPTY_CONTENT: 'Boş içerik taranamaz.',
  BAD_JSON: 'MCP dosyası geçerli bir JSON değil.',
  TOO_LARGE: 'Dosya 64 KB sınırını aşıyor.',
  BAD_REQUEST: 'Boş içerik taranamaz.',
};

const INSPECT_HELP =
  'Bir <code>SKILL.md</code> veya MCP <code>tools.json</code> dosyasını <b>belge olarak</b> gönder ya da kısa metni <code>/inspect metin</code> şeklinde yaz. En fazla 64 KB.';

function policyText(p) {
  const on = (b) => (b ? '🟢' : '⚪');
  return [
    '<b>SkillWall politikası</b>',
    `${on(p.blockInvisible)} ${TOGGLE_LABELS.bi}`,
    `${on(p.blockRemoteExec)} ${TOGGLE_LABELS.br}`,
    `${on(p.blockExfil)} ${TOGGLE_LABELS.be}`,
    `${on(p.blockInjection)} ${TOGGLE_LABELS.bj}`,
    `Risk ≥ ${p.warnScore} → WARN, risk ≥ ${p.blockScore} → BLOCK`,
    `İzinli adresler: ${p.egressDomains.map((h) => `<code>${escapeHtml(h)}</code>`).join(', ')}`,
  ].join('\n');
}

const policyKeyboard = (p) =>
  inlineKeyboard(Object.keys(TOGGLES).map((k) => [{ text: `${p[TOGGLES[k]] ? '🟢' : '⚪'} ${TOGGLE_LABELS[k]}`, data: `sw:p:${k}` }]));

async function inspectAndReply(userId, reply, name, content) {
  if (!(await rateLimit(`sw:tg:${userId}`, 20, 3600))) {
    return reply('Çok fazla tarama yaptın, biraz sonra tekrar dene.');
  }
  const kind = /\.json$/i.test(name) || /^\s*[{[]/.test(content) ? 'mcp' : 'skill';
  const policy = await loadPolicy();
  const r = inspect({ name, kind, content }, policy);
  if (!r.ok) {
    return reply(ERROR_TEXT[r.error] ?? ERROR_TEXT.EMPTY_CONTENT);
  }
  const id = await recordInspection(r, 'telegram', userId);
  await reply(formatResult(r), {
    reply_markup: inlineKeyboard([[{ text: 'Bulguları gör', data: `sw:f:${id}` }]]),
  });
  if (r.decision === 'BLOCK') {
    await alertAdmins(r, 'telegram', id, userId);
  }
}

export async function handleDocument(msg, opts = {}) {
  const doc = msg?.document;
  if (!doc || !msg.from) return;
  const chatId = msg.chat.id;
  const userId = msg.from.id;
  const { send } = await import('./engine/bot.js');
  const reply = (text, extra) => send(chatId, text, extra);

  const name = String(doc.file_name ?? 'file').slice(0, 100);
  if (!/\.(md|markdown|txt|json)$/i.test(name)) {
    return reply('Sadece .md, .txt ve .json dosyaları taranır.');
  }
  if ((doc.file_size ?? 0) > MAX_BYTES) {
    return reply(ERROR_TEXT.TOO_LARGE);
  }

  let bytes;
  try {
    const readFile = opts.readFile ?? ((fileId) => api.getFileContent(fileId));
    bytes = await readFile(doc.file_id);
  } catch {
    return reply('Dosya indirilemedi.');
  }

  if (!bytes || bytes.byteLength > MAX_BYTES) {
    return reply(ERROR_TEXT.TOO_LARGE);
  }
  return inspectAndReply(userId, reply, name, decodeUtf8(bytes));
}

export const commands = {
  inspect: {
    description: 'Bir skill / MCP dosyasını tara',
    run: async ({ userId, args, reply }) => {
      if (!args.trim()) return reply(INSPECT_HELP);
      return inspectAndReply(userId, reply, 'pasted-text', args);
    },
  },
  policy: {
    description: 'Güvenlik politikası (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const p = await loadPolicy();
      return reply(policyText(p), { reply_markup: policyKeyboard(p) });
    },
  },
  allowlist: {
    description: 'İzinli dış adresler (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [action, value] = args.trim().split(/\s+/);
      if (action === 'add' && value) {
        const host = parseHost(value);
        const now = nowSec();
        await db
          .insert(allowlist)
          .values({ host, addedBy: userId, addedAt: now })
          .onConflictDoUpdate({ target: allowlist.host, set: { addedBy: userId, addedAt: now } })
          .run();
        return reply(`<code>${escapeHtml(host)}</code> izin listesine eklendi.`);
      }
      if (action === 'remove' && value) {
        const host = parseHost(value);
        await db.delete(allowlist).where(eq(allowlist.host, host)).run();
        return reply(`<code>${escapeHtml(host)}</code> izin listesinden çıkarıldı.`);
      }
      const p = await loadPolicy();
      return reply(
        `İzinli adresler: ${p.egressDomains.map((h) => `<code>${escapeHtml(h)}</code>`).join(', ')}\n\n` +
          'Ekle: <code>/allowlist add docs.example.com</code>\nÇıkar: <code>/allowlist remove docs.example.com</code>',
      );
    },
  },
  logs: {
    description: 'Son taramalar (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await db.select().from(inspections).orderBy(desc(inspections.createdAt)).limit(10).all();
      if (!rows.length) return reply('Henüz tarama yok.');
      const lines = rows.map(
        (r) => `${ICON[r.decision] ?? '⚠️'} #${escapeHtml(r.id)} <code>${escapeHtml(r.name)}</code> — ${escapeHtml(r.decision)} ${r.risk} (${escapeHtml(r.source)})`,
      );
      return reply(`<b>Son taramalar</b>\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(rows.slice(0, 5).map((r) => [{ text: `#${r.id} Bulguları gör`, data: `sw:f:${r.id}` }])),
      });
    },
  },
};

export const bot = createBot({
  title: 'SkillWall',
  commands,
  privacyLines: [
    'SkillWall taranan dosyaların içeriğini saklamaz; yalnızca dosya adı, karar, risk puanı ve bulgu kodlarını 30 gün tutar.',
  ],
  forgetHooks: [(userId) => db.delete(inspections).where(eq(inspections.userId, userId)).run()],
  callbacks: {
    'sw:f:': async ({ userId, rest, reply }) => {
      const id = String(rest ?? '').trim();
      if (!id) return;
      const row = await db.select().from(inspections).where(eq(inspections.id, id)).get();
      if (!row || (row.userId !== userId && !(await isAdmin(userId)))) {
        return reply('Kayıt bulunamadı.');
      }
      return reply(formatFindings(row));
    },
    'sw:p:': async ({ userId, rest, reply }) => {
      if (!(await isAdmin(userId))) return reply('Admins only.');
      const key = TOGGLES[rest];
      if (!key) return;
      const p = await loadPolicy();
      p[key] = !p[key];
      await savePolicy(p, userId);
      return reply(`Kaydedildi.\n\n${policyText(p)}`, { reply_markup: policyKeyboard(p) });
    },
  },
});
