import {
  BotApi,
  HttpError,
  PRIVATE_CIDRS,
  defineModule,
  envOf,
  escapeHtml,
  inAnyCidr,
  json,
  nowSec,
  parseIp,
  readJson,
  safeEqual,
  type BotContext,
  type Env,
} from '@workers-lab/engine';

interface ShieldEnv {
  IDS_WEBHOOK_SECRET?: string;
}

interface BlockedRow {
  ip: string;
  reason: string;
  source: string;
  expires_at: number;
}

interface AuditRow {
  action: string;
  ip: string;
  detail: string;
}

function getArgs(c: unknown): string {
  const anyCtx = c as unknown as { args?: string; text?: string };
  if (typeof anyCtx.args === 'string') return anyCtx.args.trim();
  if (typeof anyCtx.text === 'string') return anyCtx.text.replace(/^\/\S+\s*/, '').trim();
  return '';
}

function getAdminIds(env: Env): number[] {
  return String(env.ADMIN_CHAT_IDS ?? '')
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isSafeInteger(n) && n > 0);
}

function isAuthorizedAdmin(env: Env, userId: number): boolean {
  const admins = getAdminIds(env);
  return admins.length > 0 && admins.includes(userId);
}

function validateTargetIp(raw: string): string {
  const parsed = parseIp(raw.trim());
  if (!parsed) throw new HttpError(400, 'Gecersiz IP adresi.');
  if (inAnyCidr(raw.trim(), PRIVATE_CIDRS)) throw new HttpError(400, 'Yerel/ozel ag adresleri engellenemez.');
  return raw.trim();
}

async function refreshKvSnapshot(env: Env, ownerId: number): Promise<string[]> {
  const now = nowSec();
  const res = await env.DB.prepare(
    'SELECT ip, reason, source, expires_at FROM fw_blocked_ips WHERE owner_id = ? AND (expires_at = 0 OR expires_at > ?) ORDER BY created_at DESC',
  )
    .bind(ownerId, now)
    .all<BlockedRow>();
  const rows = res.results ?? [];
  const ips = rows.map((r) => r.ip);
  try {
    await env.CACHE.put(`fw:blocklist:${ownerId}`, JSON.stringify({ updatedAt: now, count: ips.length, rules: rows }), {
      expirationTtl: 3600,
    });
  } catch {
    // KV kota asiminda D1 calismaya devam eder
  }
  return ips;
}

async function logAudit(db: D1Database, ownerId: number, action: string, ip: string, detail: string): Promise<void> {
  await db
    .prepare('INSERT INTO fw_audit_logs (owner_id, action, ip, detail, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(ownerId, action, ip, detail.slice(0, 200), nowSec())
    .run();
}

export default defineModule({
  name: 'nft-shield-sync',
  commands: [
    { command: 'status', description: { tr: 'Aktif nftables blok listesini goster', en: 'Show active nftables blocklist' } },
    { command: 'block', description: { tr: 'IP adresini dinamik engelle', en: 'Dynamically block an IP address' } },
    { command: 'unblock', description: { tr: 'IP adresinin engelini kaldir', en: 'Remove an IP from blocklist' } },
    { command: 'sync', description: { tr: 'nftables set kural ciktisini uret', en: 'Generate nftables set sync commands' } },
  ],
  locales: {
    tr: {
      unauthorized: 'Yetkisiz erisim: Bu komut yalnizca ADMIN_CHAT_IDS listesindeki yoneticilere aciktir.',
      invalid_ip: 'Gecersiz veya yerel/ozel ag IP adresi. Ornek: <code>/block 203.0.113.45 60 ssh-brute</code>',
      blocked_ok: '<b>Engellendi:</b> <code>{ip}</code>\nSure: <b>{ttl}</b> | Sebep: {reason}\n<code>nft add element inet filter blackhole &#123; {ip} &#125;</code>',
      unblocked_ok: '<b>Engel Kaldirildi:</b> <code>{ip}</code>\n<code>nft delete element inet filter blackhole &#123; {ip} &#125;</code>',
      empty_list: 'Aktif engelli IP bulunmuyor.',
    },
    en: {
      unauthorized: 'Unauthorized: Admin ID required in ADMIN_CHAT_IDS.',
      invalid_ip: 'Invalid or private IP. Example: <code>/block 203.0.113.45 60 ssh-brute</code>',
      blocked_ok: '<b>Blocked:</b> <code>{ip}</code>\nTTL: <b>{ttl}</b> | Reason: {reason}',
      unblocked_ok: '<b>Unblocked:</b> <code>{ip}</code>',
      empty_list: 'No active blocked IPs.',
    },
  },
  register(r) {
    r.onCommand('status', async (c) => {
      const userId = c.from?.id ?? 0;
      if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const now = nowSec();
      const active = await c.env.DB.prepare(
        'SELECT ip, reason, source, expires_at FROM fw_blocked_ips WHERE owner_id = ? AND (expires_at = 0 OR expires_at > ?) ORDER BY created_at DESC LIMIT 15',
      ).bind(userId, now).all<BlockedRow>();
      const audits = await c.env.DB.prepare(
        'SELECT action, ip, detail FROM fw_audit_logs WHERE owner_id = ? ORDER BY created_at DESC LIMIT 5',
      ).bind(userId).all<AuditRow>();
      const rows = active.results ?? [];
      const lines = ['<b>NFT Shield Sync — Durum</b>', `Aktif Kural Sayisi: <b>${rows.length}</b>`, ''];
      if (rows.length === 0) lines.push(c.t('empty_list'));
      for (const row of rows) {
        const exp = row.expires_at === 0 ? 'Kalici' : `${Math.max(1, Math.round((row.expires_at - now) / 60))} dk kaldi`;
        lines.push(`• <code>${escapeHtml(row.ip)}</code> [${escapeHtml(row.source)}] (${exp}) — ${escapeHtml(row.reason)}`);
      }
      if ((audits.results ?? []).length > 0) {
        lines.push('', '<b>Son Denetim Kayitlari:</b>');
        for (const a of audits.results ?? []) {
          lines.push(`• <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.ip)}</code> — ${escapeHtml(a.detail)}`);
        }
      }
      return c.reply(lines.join('\n'));
    });

    r.onCommand('block', async (c) => {
      const userId = c.from?.id ?? 0;
      if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const parts = getArgs(c).split(/\s+/).filter(Boolean);
      let ip: string;
      try { ip = validateTargetIp(parts[0] ?? ''); } catch { return c.reply(c.t('invalid_ip')); }
      const mins = parts[1] && /^\d+$/.test(parts[1]) ? Number(parts[1]) : 0;
      const reason = ((mins > 0 ? parts.slice(2) : parts.slice(1)).join(' ') || 'manual-block').slice(0, 120);
      const now = nowSec();
      const expiresAt = mins > 0 ? now + Math.min(mins, 43200) * 60 : 0;
      await c.env.DB.prepare(
        `INSERT INTO fw_blocked_ips (owner_id, ip, reason, source, expires_at, created_at)
         VALUES (?, ?, ?, 'telegram', ?, ?)
         ON CONFLICT(owner_id, ip) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at, created_at = excluded.created_at`,
      ).bind(userId, ip, reason, expiresAt, now).run();
      await logAudit(c.env.DB, userId, 'BLOCK', ip, reason);
      await refreshKvSnapshot(c.env, userId);
      return c.reply(c.t('blocked_ok', { ip: escapeHtml(ip), ttl: mins > 0 ? `${mins} dakika` : 'Kalici', reason: escapeHtml(reason) }));
    });

    r.onCommand('unblock', async (c) => {
      const userId = c.from?.id ?? 0;
      if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const rawIp = getArgs(c).split(/\s+/)[0] ?? '';
      if (!parseIp(rawIp)) return c.reply(c.t('invalid_ip'));
      await c.env.DB.prepare('DELETE FROM fw_blocked_ips WHERE owner_id = ? AND ip = ?').bind(userId, rawIp).run();
      await logAudit(c.env.DB, userId, 'UNBLOCK', rawIp, 'manual-unblock');
      await refreshKvSnapshot(c.env, userId);
      return c.reply(c.t('unblocked_ok', { ip: escapeHtml(rawIp) }));
    });

    r.onCommand('sync', async (c) => {
      const userId = c.from?.id ?? 0;
      if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const ips = await refreshKvSnapshot(c.env, userId);
      if (ips.length === 0) return c.reply(c.t('empty_list'));
      return c.reply(`<b>nftables Senkronizasyon Komutu:</b>\n<pre>nft flush set inet filter blackhole\nnft add element inet filter blackhole { ${ips.map(escapeHtml).join(', ')} }</pre>`);
    });
  },
  routes: [
    {
      method: 'POST',
      path: '/ingest',
      async handler(req, env) {
        const ext = envOf<ShieldEnv>({ env });
        const expected = ext.IDS_WEBHOOK_SECRET || env.TELEGRAM_WEBHOOK_SECRET;
        const provided = req.headers.get('X-Webhook-Secret') ?? '';
        if (!expected || !provided || !safeEqual(provided, expected)) throw new HttpError(401, 'Invalid webhook secret');
        const body = await readJson<{ ip?: string; signature?: string; ttl_minutes?: number }>(req);
        const ip = validateTargetIp(String(body.ip ?? ''));
        const sig = String(body.signature ?? 'ids-alert').slice(0, 120);
        const ttlMin = Number.isFinite(body.ttl_minutes) && Number(body.ttl_minutes) > 0 ? Math.min(Number(body.ttl_minutes), 10080) : 60;
        const admins = getAdminIds(env);
        if (admins.length === 0) throw new HttpError(503, 'No admin configured');
        const now = nowSec();
        const expiresAt = now + ttlMin * 60;
        for (const adminId of admins) {
          await env.DB.prepare(
            `INSERT INTO fw_blocked_ips (owner_id, ip, reason, source, expires_at, created_at)
             VALUES (?, ?, ?, 'ids-webhook', ?, ?)
             ON CONFLICT(owner_id, ip) DO UPDATE SET reason = excluded.reason, source = 'ids-webhook', expires_at = excluded.expires_at`,
          ).bind(adminId, ip, sig, expiresAt, now).run();
          await logAudit(env.DB, adminId, 'IDS_AUTO_BLOCK', ip, `${sig} (${ttlMin}m)`);
          await refreshKvSnapshot(env, adminId);
          if (env.TELEGRAM_BOT_TOKEN) {
            const api = new BotApi(env.TELEGRAM_BOT_TOKEN);
            await api.sendMessage({
              chat_id: adminId,
              parse_mode: 'HTML',
              text: `<b>IDS / nftables Uyarisi</b>\nSaldirgan IP: <code>${escapeHtml(ip)}</code>\nImza: ${escapeHtml(sig)}\nSure: <b>${ttlMin} dk</b>`,
            }).catch(() => {});
          }
        }
        return json({ ok: true, blocked: ip, expires_at: expiresAt });
      },
    },
    {
      method: 'GET',
      path: '/feed',
      async handler(req, env) {
        const ext = envOf<ShieldEnv>({ env });
        const expected = ext.IDS_WEBHOOK_SECRET || env.TELEGRAM_WEBHOOK_SECRET;
        const provided = req.headers.get('X-Webhook-Secret') ?? '';
        if (!expected || !provided || !safeEqual(provided, expected)) throw new HttpError(401, 'Invalid webhook secret');
        const primaryAdmin = getAdminIds(env)[0] ?? 0;
        const ips = primaryAdmin ? await refreshKvSnapshot(env, primaryAdmin) : [];
        return json({ ok: true, count: ips.length, ips });
      },
    },
  ],
  schedules: {
    '0 3 * * *': async (c) => {
      await c.env.DB.prepare('DELETE FROM fw_blocked_ips WHERE expires_at > 0 AND expires_at <= ?').bind(nowSec()).run();
    },
  },
  async cleanup(c) {
    const res = await c.env.DB.prepare('DELETE FROM fw_blocked_ips WHERE expires_at > 0 AND expires_at <= ?').bind(nowSec()).run();
    return { expired_rules_removed: res.meta?.changes ?? 0 };
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM fw_blocked_ips WHERE owner_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM fw_audit_logs WHERE owner_id = ?').bind(userId).run();
  },
  privacy: {
    tr: 'Engellenen genel IP adresleri ve denetim kayitlari D1 veritabaninda, aktif blok listesi ozeti KV onbelleginde (1 saat TTL) tutulur; /forget tum kayitlari kalici siler.',
    en: 'Blocked public IPs and audit logs are stored in D1, and an active blocklist snapshot is cached in KV (1h TTL); /forget deletes all stored records.',
  },
});
