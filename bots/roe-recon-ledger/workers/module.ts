import { BotApi, HttpError, defineModule, envOf, escapeHtml, isPublicTarget, json, nowSec, readJson, safeEqual, type Env } from '@workers-lab/engine';
interface RoeEnv { ROE_WEBHOOK_SECRET?: string; }
interface ScopeRow { domain: string; note: string; created_at: number; }
interface FindingRow { domain: string; severity: string; title: string; source: string; created_at: number; }
const VALID_SEVERITIES = new Set(['info', 'low', 'medium', 'high', 'critical']);
function getArgs(c: unknown): string { const a = c as { args?: string; text?: string }; if (typeof a.args === 'string') return a.args.trim(); if (typeof a.text === 'string') return a.text.replace(/^\/\S+\s*/, '').trim(); return ''; }
function getAdminIds(env: Env): number[] { return String(env.ADMIN_CHAT_IDS ?? '').split(',').map((s) => Number(s.trim())).filter((n) => Number.isSafeInteger(n) && n > 0); }
function isAuthorizedAdmin(env: Env, userId: number): boolean { const admins = getAdminIds(env); return admins.length > 0 && admins.includes(userId); }
function normalizeDomain(raw: string): string | null { const d = raw.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^\*\./, ''); if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(d)) return null; return isPublicTarget(`https://${d}/`) ? d : null; }
async function isDomainInScope(db: D1Database, ownerId: number, domain: string): Promise<boolean> { const res = await db.prepare('SELECT domain FROM roe_scopes WHERE owner_id = ?').bind(ownerId).all<{ domain: string }>(); return (res.results ?? []).some((r) => { const s = r.domain.toLowerCase(); return domain === s || domain.endsWith(`.${s}`); }); }
export default defineModule({
  name: 'roe-recon-ledger',
  commands: [
    { command: 'scope', description: { tr: 'Izinli RoE hedef alan adlarini yonet', en: 'Manage authorized RoE target domains' } },
    { command: 'recon', description: { tr: 'Kapsam ici pasif CT log kesfi yap', en: 'Run passive CT log recon on in-scope domain' } },
    { command: 'finding', description: { tr: 'Pentest bulgusunu deftere kaydet', en: 'Record a pentest finding in ledger' } },
    { command: 'ledger', description: { tr: 'RoE kapsam ve bulgu defterini listele', en: 'List RoE scopes and recorded findings' } },
  ],
  locales: {
    tr: {
      unauthorized: 'Yetkisiz erisim: Yalnizca ADMIN_CHAT_IDS listesindeki yoneticiler islem yapabilir.',
      bad_domain: 'Gecersiz veya yerel/ozel alan adi. Ornek: <code>example.com</code>',
      out_of_scope: '<b>RoE Kapsam Reddi (Fail-Closed):</b> <code>{domain}</code> izinli kapsam listesinde degil.\nOnce <code>/scope add {domain} izin-notu</code> komutuyla ekleyin.',
      scope_usage: 'Kullanim:\n• <code>/scope add example.com pentest-izni</code>\n• <code>/scope remove example.com</code>\n• <code>/scope list</code>',
      finding_usage: 'Kullanim: <code>/finding example.com high SQL Injection in login</code>\nSeviyeler: info, low, medium, high, critical',
    },
    en: {
      unauthorized: 'Unauthorized: Admin ID required in ADMIN_CHAT_IDS.',
      bad_domain: 'Invalid or private domain. Example: <code>example.com</code>',
      out_of_scope: '<b>RoE Scope Denied (Fail-Closed):</b> <code>{domain}</code> is not in authorized scope.',
      scope_usage: 'Usage: /scope add example.com auth-note | /scope remove example.com | /scope list',
      finding_usage: 'Usage: /finding example.com high SQL Injection in login',
    },
  },
  register(r) {
    r.onCommand('scope', async (c) => {
      const userId = c.from?.id ?? 0; if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const parts = getArgs(c).split(/\s+/).filter(Boolean); const action = (parts[0] ?? 'list').toLowerCase();
      if (action === 'add') { const d = normalizeDomain(parts[1] ?? ''); if (!d) return c.reply(c.t('bad_domain')); const note = (parts.slice(2).join(' ') || 'authorized-roe-target').slice(0, 140); await c.env.DB.prepare('INSERT INTO roe_scopes (owner_id, domain, note, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(owner_id, domain) DO UPDATE SET note = excluded.note, created_at = excluded.created_at').bind(userId, d, note, nowSec()).run(); return c.reply(`<b>RoE Kapsamina Eklendi:</b> <code>${escapeHtml(d)}</code>\nNot: ${escapeHtml(note)}`); }
      if (action === 'remove' || action === 'del') { const d = normalizeDomain(parts[1] ?? ''); if (!d) return c.reply(c.t('bad_domain')); await c.env.DB.prepare('DELETE FROM roe_scopes WHERE owner_id = ? AND domain = ?').bind(userId, d).run(); return c.reply(`<b>RoE Kapsamindan Cikarildi:</b> <code>${escapeHtml(d)}</code>`); }
      if (action === 'list') { const res = await c.env.DB.prepare('SELECT domain, note FROM roe_scopes WHERE owner_id = ? ORDER BY created_at DESC LIMIT 20').bind(userId).all<ScopeRow>(); const rows = res.results ?? []; if (rows.length === 0) return c.reply(`<b>RoE Kapsam Listesi Bos</b>\n${c.t('scope_usage')}`); return c.reply(['<b>Yetkili RoE Hedef Kapsami:</b>', '', ...rows.map((x) => `• <code>${escapeHtml(x.domain)}</code> — ${escapeHtml(x.note)}`)].join('\n')); }
      return c.reply(c.t('scope_usage'));
    });
    r.onCommand('recon', async (c) => {
      const userId = c.from?.id ?? 0; if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const d = normalizeDomain(getArgs(c).split(/\s+/)[0] ?? ''); if (!d) return c.reply(c.t('bad_domain'));
      if (!(await isDomainInScope(c.env.DB, userId, d))) return c.reply(c.t('out_of_scope', { domain: escapeHtml(d) }));
      const key = `roe:ct:${userId}:${d}`; let subs: string[] | null = null; let cached = false;
      try { const hit = await c.env.CACHE.get(key); if (hit) { subs = JSON.parse(hit) as string[]; cached = true; } } catch {}
      if (!subs) { try { const resp = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(d)}&output=json`, { headers: { 'User-Agent': 'workers-lab-roe-recon/1.0' } }); if (!resp.ok) return c.reply(`<b>Pasif CT Kaynagi Yanit Vermedi:</b> HTTP ${resp.status}`); const data = (await resp.json()) as Array<{ name_value?: string }>; const set = new Set<string>(); for (const it of data.slice(0, 250)) { for (const line of String(it.name_value ?? '').split(/\r?\n/)) { const cl = line.trim().toLowerCase().replace(/^\*\./, ''); if (cl === d || cl.endsWith(`.${d}`)) set.add(cl); } } subs = [...set].sort().slice(0, 25); try { await c.env.CACHE.put(key, JSON.stringify(subs), { expirationTtl: 3600 }); } catch {} } catch { return c.reply('<b>Pasif CT Sorgusu Basarisiz:</b> Ag veya zaman asimi hatasi.'); } }
      return c.reply([`<b>Pasif CT Kesif Sonucu:</b> <code>${escapeHtml(d)}</code>`, `Kaynak: crt.sh (${cached ? 'KV Onbellek' : 'Canli Pasif Sorgu'}) | Alt Alan: <b>${subs.length}</b>`, '', ...(subs.length ? subs.map((s) => `• <code>${escapeHtml(s)}</code>`) : ['Kayitli alt alan bulunamadi.'])].join('\n'));
    });
    r.onCommand('finding', async (c) => {
      const userId = c.from?.id ?? 0; if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const parts = getArgs(c).split(/\s+/).filter(Boolean); const d = normalizeDomain(parts[0] ?? ''); const sev = (parts[1] ?? '').toLowerCase(); const title = parts.slice(2).join(' ').trim();
      if (!d || !VALID_SEVERITIES.has(sev) || title.length < 3) return c.reply(c.t('finding_usage'));
      if (!(await isDomainInScope(c.env.DB, userId, d))) return c.reply(c.t('out_of_scope', { domain: escapeHtml(d) }));
      await c.env.DB.prepare('INSERT INTO roe_findings (owner_id, domain, severity, title, source, created_at) VALUES (?, ?, ?, ?, ?, ?)').bind(userId, d, sev, title.slice(0, 180), 'telegram', nowSec()).run();
      return c.reply(`<b>Bulgu Kaydedildi</b>\nHedef: <code>${escapeHtml(d)}</code> | Seviye: <b>${escapeHtml(sev.toUpperCase())}</b>\nBaslik: ${escapeHtml(title)}`);
    });
    r.onCommand('ledger', async (c) => {
      const userId = c.from?.id ?? 0; if (!isAuthorizedAdmin(c.env, userId)) return c.reply(c.t('unauthorized'));
      const fd = normalizeDomain(getArgs(c).split(/\s+/)[0] ?? '');
      const sc = await c.env.DB.prepare('SELECT domain FROM roe_scopes WHERE owner_id = ?').bind(userId).all<ScopeRow>();
      const fq = fd ? c.env.DB.prepare('SELECT domain, severity, title, source FROM roe_findings WHERE owner_id = ? AND domain = ? ORDER BY created_at DESC LIMIT 15').bind(userId, fd) : c.env.DB.prepare('SELECT domain, severity, title, source FROM roe_findings WHERE owner_id = ? ORDER BY created_at DESC LIMIT 15').bind(userId);
      const fn = (await fq.all<FindingRow>()).results ?? [];
      return c.reply(['<b>RoE Recon Ledger — Ozet Defter</b>', `Yetkili Kapsam: <b>${(sc.results ?? []).length}</b> | Bulgu: <b>${fn.length}</b>`, '', ...(fn.length ? fn.map((f) => `• [<b>${escapeHtml(f.severity.toUpperCase())}</b>] <code>${escapeHtml(f.domain)}</code> (${escapeHtml(f.source)}): ${escapeHtml(f.title)}`) : ['Kayitli bulgu bulunmuyor.'])].join('\n'));
    });
  },
  routes: [{ method: 'POST', path: '/ingest', async handler(req, env) {
    const ext = envOf<RoeEnv>({ env }); const expected = ext.ROE_WEBHOOK_SECRET || env.TELEGRAM_WEBHOOK_SECRET; const provided = req.headers.get('X-Webhook-Secret') ?? '';
    if (!expected || !provided || !safeEqual(provided, expected)) throw new HttpError(401, 'Invalid webhook secret');
    const body = await readJson<{ domain?: string; severity?: string; title?: string; tool?: string }>(req);
    const d = normalizeDomain(String(body.domain ?? '')); if (!d) throw new HttpError(400, 'Invalid domain');
    const sev = String(body.severity ?? 'info').toLowerCase(); if (!VALID_SEVERITIES.has(sev)) throw new HttpError(400, 'Invalid severity');
    const title = String(body.title ?? '').trim().slice(0, 180); if (title.length < 3) throw new HttpError(400, 'Title required');
    const tool = String(body.tool ?? 'local-lab').trim().slice(0, 40) || 'local-lab';
    const admins = getAdminIds(env); if (admins.length === 0) throw new HttpError(503, 'No admin configured');
    let okCount = 0;
    for (const id of admins) { if (!(await isDomainInScope(env.DB, id, d))) continue; await env.DB.prepare('INSERT INTO roe_findings (owner_id, domain, severity, title, source, created_at) VALUES (?, ?, ?, ?, ?, ?)').bind(id, d, sev, title, tool, nowSec()).run(); okCount += 1; if (env.TELEGRAM_BOT_TOKEN) { const api = new BotApi(env.TELEGRAM_BOT_TOKEN); await api.sendMessage({ chat_id: id, parse_mode: 'HTML', text: `<b>Yerel Lab Bulgusu Eklendi</b>\nHedef: <code>${escapeHtml(d)}</code> | Seviye: <b>${escapeHtml(sev.toUpperCase())}</b>\nBulgu: ${escapeHtml(title)}` }).catch(() => {}); } }
    if (okCount === 0) throw new HttpError(403, 'Target domain is out of RoE scope');
    return json({ ok: true, domain: d, severity: sev, recorded: okCount });
  } }],
  async forget(db, userId) { await db.prepare('DELETE FROM roe_scopes WHERE owner_id = ?').bind(userId).run(); await db.prepare('DELETE FROM roe_findings WHERE owner_id = ?').bind(userId).run(); },
  privacy: { tr: 'Yetkili RoE hedef alan adlari ve pentest bulgulari D1 veritabaninda, pasif CT sonuclari KV onbelleginde (1 saat TTL) tutulur; /forget tum verileri siler.', en: 'Authorized RoE domains and findings are stored in D1, and passive CT recon results are cached in KV (1h TTL); /forget deletes all user records.' },
});
