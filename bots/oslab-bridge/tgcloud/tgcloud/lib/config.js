import { cache, db, kv } from 'sdk';
import { desc, eq } from 'sdk/db';
import { auditLogs, runs } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { isHighRisk, normalizeScope } from './security.js';

export const SCOPE_KEY = 'scope:allowed';
export const HMAC_SECRET_KEY = 'telemetry:hmac_secret';
export const LATEST_CACHE_KEY = 'oslab:latest';

export async function getAllowedScope() {
  return normalizeScope(await kv.get(SCOPE_KEY));
}

export async function recordAudit(actor, action, target, outcome) {
  const now = Math.floor(Date.now() / 1000);
  const id = `${now}-${Math.random().toString(36).slice(2, 10)}`;
  await db.insert(auditLogs).values({ id, actor, action, target, outcome, createdAt: now }).run();
}

export async function listRuns(limit = 20, highOnly = false) {
  const all = await db.select().from(runs).orderBy(desc(runs.createdAt)).limit(limit * 2).all();
  const filtered = highOnly ? all.filter(isHighRisk) : all;
  return filtered.slice(0, limit);
}

export function formatRun(run) {
  const badge = run.triageStatus === 'critical'
    ? '[KRİTİK]'
    : run.triageStatus === 'reviewed'
      ? '[İNCELENDİ]'
      : '[YENİ]';
  const lines = [
    `${badge} <b>${escapeHtml(run.runId)}</b>`,
    `VM: <code>${escapeHtml(run.vmId)}</code> (${escapeHtml(run.platform)})`,
    `Olay: <code>${escapeHtml(run.eventType)}</code> — Durum: <b>${escapeHtml(run.status)}</b>`,
  ];
  if (run.appName) lines.push(`Uygulama: <code>${escapeHtml(run.appName)}</code>`);
  if (run.securityScore !== null && run.securityScore !== undefined) {
    lines.push(`MobSF Skor: <b>${run.securityScore}/100</b> | Yüksek: ${run.highCount} • Orta: ${run.mediumCount} • Düşük: ${run.lowCount}`);
  }
  if (run.summary) lines.push(`Özet: ${escapeHtml(run.summary)}`);
  return lines.join('\n');
}

export function triageButtons(runId) {
  return inlineKeyboard([[
    { text: 'İncelendi', data: `triage:ack:${runId}` },
    { text: 'Kritik İşaretle', data: `triage:crit:${runId}` },
    { text: 'Sil', data: `triage:del:${runId}` },
  ]]);
}

export async function applyTriage(runId, action, userId) {
  const run = await db.select().from(runs).where(eq(runs.runId, runId)).get();
  if (!run) return { ok: false, reason: 'Kayıt bulunamadı.' };

  if (action === 'del') {
    await db.delete(runs).where(eq(runs.runId, runId)).run();
    await cache.delete(LATEST_CACHE_KEY);
    await recordAudit(`user:${userId}`, 'triage_delete', run.vmId, 'ok');
    return { ok: true, deleted: true, run };
  }

  if (action === 'ack' || action === 'crit') {
    const nextStatus = action === 'ack' ? 'reviewed' : 'critical';
    await db
      .insert(runs)
      .values({ ...run, triageStatus: nextStatus, triagedBy: userId })
      .onConflictDoUpdate({ target: runs.runId, set: { triageStatus: nextStatus, triagedBy: userId } })
      .run();
    await cache.delete(LATEST_CACHE_KEY);
    await recordAudit(`user:${userId}`, `triage_${nextStatus}`, run.vmId, 'ok');
    return { ok: true, deleted: false, run: { ...run, triageStatus: nextStatus, triagedBy: userId } };
  }

  return { ok: false, reason: 'Geçersiz triyaj eylemi.' };
}

export async function purgeAllData() {
  await db.delete(runs).run();
  await db.delete(auditLogs).run();
  await cache.delete(LATEST_CACHE_KEY);
  await kv.delete(LATEST_CACHE_KEY);
}

export const commands = {
  runs: {
    description: 'Son os-lab VM ve MobSF koşularını listele (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const list = await listRuns(10, false);
      if (!list.length) return reply('Henüz kayıtlı VM veya MobSF tarama özeti yok.');
      const lines = list.map((r) =>
        `• <b>${escapeHtml(r.runId)}</b> [${escapeHtml(r.triageStatus)}] — <code>${escapeHtml(r.vmId)}</code> (H:${r.highCount})`,
      );
      await reply(`<b>os-lab Telemetri Koşuları</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(list.slice(0, 5).map((r) => [{ text: `İncele: ${r.runId}`, data: `triage:view:${r.runId}` }])),
      });
    },
  },
  high_risk: {
    description: 'Yüksek riskli MobSF/VM bulgularını filtrele (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const list = await listRuns(10, true);
      if (!list.length) return reply('Yüksek riskli veya kritik işaretli bulgu yok.');
      const lines = list.map((r) =>
        `• <b>${escapeHtml(r.runId)}</b> [${escapeHtml(r.triageStatus)}] — <code>${escapeHtml(r.vmId)}</code> ` +
        `(Skor: ${r.securityScore ?? '-'}, Yüksek: ${r.highCount})`,
      );
      await reply(`<b>Yüksek Riskli os-lab Bulguları</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(list.slice(0, 5).map((r) => [{ text: `Triyaj: ${r.runId}`, data: `triage:view:${r.runId}` }])),
      });
    },
  },
  run: {
    description: 'Koşu detayını incele: /run <id> (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const runId = args.trim();
      if (!runId) throw new UserError('Kullanım: /run <run_id>');
      const run = await db.select().from(runs).where(eq(runs.runId, runId)).get();
      if (!run) return reply('Bu kimlikte bir telemetri kaydı bulunamadı.');
      await reply(formatRun(run), { reply_markup: triageButtons(run.runId) });
    },
  },
  scope: {
    description: 'Yetkili ALLOWED_SCOPE listesini göster (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const scope = await getAllowedScope();
      if (!scope.length) {
        return reply('<b>Kapsam Kapalı (Fail-Closed)</b>\n<code>scope:allowed</code> boş olduğu için tüm ingest istekleri 403 ile reddedilir.');
      }
      await reply(`<b>Yetkili os-lab Kapsamı</b>\n\n${scope.map((s) => `• <code>${escapeHtml(s)}</code>`).join('\n')}`);
    },
  },
};

export const bot = createBot({
  title: 'os-lab Telemetry Bridge (WPT-07)',
  commands,
  privacyLines: [
    'Yalnızca yetkili os-lab VM koşu özetleri, MobSF statik analiz skorları ve denetim kayıtları 14 gün saklanır.',
    'Ham ikili dosya (APK/EXE) veya kişisel veri tutulmaz; /forget tüm kayıtları siler.',
  ],
  forgetHooks: [purgeAllData],
  callbacks: {
    'triage:': async ({ userId, rest, reply }) => {
      try {
        await requireAdmin(userId);
      } catch {
        return reply('Admins only.');
      }
      const sep = rest.indexOf(':');
      if (sep === -1) return reply('Geçersiz işlem.');
      const action = rest.slice(0, sep);
      const runId = rest.slice(sep + 1).trim();

      if (action === 'view') {
        const run = await db.select().from(runs).where(eq(runs.runId, runId)).get();
        if (!run) return reply('Kayıt bulunamadı.');
        return reply(formatRun(run), { reply_markup: triageButtons(run.runId) });
      }

      const res = await applyTriage(runId, action, userId);
      if (!res.ok) return reply(escapeHtml(res.reason));
      if (res.deleted) return reply(`🗑 <b>${escapeHtml(runId)}</b> kalıcı olarak silindi.`);
      return reply(formatRun(res.run), { reply_markup: triageButtons(runId) });
    },
  },
});
