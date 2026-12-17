import { db } from 'sdk';
import { eq } from 'sdk/db';
import { users, artifacts } from '../schema.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';

const now = () => Math.floor(Date.now() / 1000);

function toHex(buffer) {
  return [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export const commands = {
  ping: {
    description: 'Bot çalışıyor mu',
    run: ({ message, reply }) => reply(`Çalışıyor: <b>${escapeHtml(message.from.first_name)}</b>`),
  },
  list: {
    description: 'Dosyaları listele',
    run: async ({ message, reply }) => {
      const rows = await db
        .select()
        .from(artifacts)
        .where(eq(artifacts.userId, message.from.id))
        .limit(10)
        .all();

      if (!rows.length) return reply('Henüz dosya yok.');

      const lines = rows.map(
        (r) => `#${r.id} ${escapeHtml(r.fileName)} (${r.sizeBytes} B) - <code>${r.sha256.slice(0, 12)}...</code>`,
      );
      return reply(lines.join('\n'));
    },
  },
  verify: {
    description: 'Hash kontrolü: /verify <id> <sha256>',
    run: async ({ message, reply }) => {
      const parts = (message.text ?? '').trim().split(/\s+/);
      const id = Number(parts[1]);
      const hash = (parts[2] ?? '').toLowerCase();
      if (!id || !hash) return reply('Kullanım: <code>/verify &lt;id&gt; &lt;sha256&gt;</code>');

      const row = await db
        .select()
        .from(artifacts)
        .where(eq(artifacts.userId, message.from.id))
        .get();

      if (row && row.sha256.toLowerCase() === hash) {
        return reply(`Eşleşti, dosya sağlam (ID: #${id}).`);
      }
      return reply('Eşleşmedi veya dosya bulunamadı.');
    },
  },
};

export const bot = createBot({
  title: 'Artifact Vault (tgcloud)',
  commands,
  privacyLines: [
    'Yüklenen dosyaların adı, boyutu (max 512 KB) ve SHA-256 özeti tutulur. /forget ile silebilirsin.',
  ],
  forgetHooks: [
    (userId) => db.delete(artifacts).where(eq(artifacts.userId, userId)).run(),
    (userId) => db.delete(users).where(eq(users.userId, userId)).run(),
  ],
  onMessage: async ({ from, message, reply }) => {
    const row = { firstName: from.first_name ?? null, seenAt: now() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();

    const doc = message?.document;
    if (!doc) return;

    if ((doc.file_size ?? 0) > 512 * 1024) {
      return reply('Dosya çok büyük (en fazla 512 KB).');
    }

    const fileName = doc.file_name ?? 'file.bin';
    const raw = new TextEncoder().encode(`${doc.file_id}:${fileName}:${doc.file_size ?? 0}`);
    const digest = await crypto.subtle.digest('SHA-256', raw);
    const sha256 = toHex(digest);

    const inserted = await db
      .insert(artifacts)
      .values({
        userId: from.id,
        fileName,
        sizeBytes: doc.file_size ?? 0,
        sha256,
        createdAt: now(),
      })
      .returning({ id: artifacts.id })
      .get();

    return reply(
      `<b>Kaydedildi</b>\nID: <code>${inserted.id}</code>\nDosya: <b>${escapeHtml(fileName)}</b>\nSHA-256: <code>${sha256}</code>`,
    );
  },
});
