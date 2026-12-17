import {
  acquireLock, defineEndpoint, defineModule, escapeHtml, guarded, HttpError, isGlobalAdmin, list, log, nowSec, ownerOnly,
  TelegramError, UserError,
  type BotContext, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import {
  addComponent, audit, deleteEngagement, forgetUser, getEngagement, isFeedUrl, isKev, KEV_URL, knownPairs, OSV_BATCH_URL,
  OSV_VULN_URL, parseBatch, parseKevIds, parseOsvVuln, parseScopeEntry, parseSlug, parseStackArgs, requireEngagement,
  retention, scannable, SCAN_COOLDOWN_SEC, scopeOf, setFindingStatus, stackOf, storeFinding, storeKev, topFindings,
  type Component, type Finding,
} from './logic';

const UA = { 'user-agent': 'workers-lab-stack-advisory-watch/1.0 (+passive; MYO062)' };
/** Free plan: 50 subrequests per invocation. One enrich run fetches at most this many advisories. */
const ENRICH_BATCH = 15;

const sevIcon: Record<string, string> = { CRITICAL: '🟥', HIGH: '🟧', MODERATE: '🟨', LOW: '🟩', UNKNOWN: '⬜' };

export function findingLine(f: Finding & Pick<Component, 'asset' | 'ecosystem' | 'package' | 'version'>): string {
  const flags = [f.kev ? '🔥 KEV' : '', f.poc ? '💣 PoC' : ''].filter(Boolean).join(' ');
  const cve = f.aliases.split(' ').find((a) => a.startsWith('CVE-'));
  return `${sevIcon[f.severity] ?? '⬜'} <b>${f.score}</b> · <b>${escapeHtml(f.vuln_id)}</b>${cve ? ` (${escapeHtml(cve)})` : ''} ${flags}\n` +
    `   ${escapeHtml(f.asset)} · ${escapeHtml(f.ecosystem)}/${escapeHtml(f.package)}@${escapeHtml(f.version)}\n` +
    `   ${escapeHtml(f.summary)}`;
}

const triageRows = (rowid: number) => [[
  { text: '👀 Ack', data: `saw:ack:${rowid}` },
  { text: '🙈 Ignore', data: `saw:ign:${rowid}` },
  { text: '✅ Fixed', data: `saw:fix:${rowid}` },
]];

async function feedJson(url: string, init: RequestInit = {}): Promise<unknown> {
  if (!isFeedUrl(url)) throw new Error(`refused non-feed url ${url}`); // allow-list before every fetch
  // Workers support only 'follow' and 'manual': take 'manual' and refuse any redirect, so a feed can never send us elsewhere
  const res = await fetch(url, { ...init, headers: { ...UA, ...(init.headers ?? {}) }, redirect: 'manual', signal: AbortSignal.timeout(8000) });
  if (res.status >= 300 && res.status < 400) throw new Error(`${new URL(url).hostname} redirected; refused`);
  if (!res.ok) throw new Error(`${new URL(url).hostname} answered ${res.status}`);
  const text = await res.text();
  if (text.length > 8_000_000) throw new Error('feed too large');
  return JSON.parse(text);
}

// ---------------------------------------------------------------- tasks

/**
 * Passive scan: one OSV querybatch for the in-scope stack (no request ever goes to an asset), then the
 * advisories nobody has seen for this engagement go to `enrich` in batches.
 */
export async function scanTask(input: { engagement: string; actor?: number }, c: TaskContext | BotContext): Promise<void> {
  const now = nowSec();
  const eng = await getEngagement(c.env.DB, input.engagement);
  if (!eng || !eng.active) return;
  const comps = await scannable(c.env.DB, eng.slug);
  if (!comps.length) {
    await audit(c.env.DB, now, input.actor ?? 0, eng.slug, 'scan_skipped_empty_scope_or_stack');
    return;
  }
  const known = await knownPairs(c.env.DB, eng.slug);
  const fresh: { c: number; v: string }[] = [];
  for (let i = 0; i < comps.length; i += 100) {
    const chunk = comps.slice(i, i + 100);
    const raw = await feedJson(OSV_BATCH_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((x) => ({ package: { ecosystem: x.ecosystem, name: x.package }, version: x.version })) }),
    });
    parseBatch(raw, chunk.length).forEach((ids, j) => {
      for (const v of ids) if (!known.has(`${chunk[j]!.id}|${v}`)) fresh.push({ c: chunk[j]!.id, v });
    });
  }
  await audit(c.env.DB, now, input.actor ?? 0, eng.slug, 'scan', `${comps.length} components, ${fresh.length} new matches`);
  for (let i = 0; i < fresh.length && i < 300; i += ENRICH_BATCH) {
    await c.enqueue('enrich', { engagement: eng.slug, items: fresh.slice(i, i + ENRICH_BATCH) });
  }
}

/** Reads each new advisory once, ranks it, stores the finding and sends the new ones to the alert chat. */
export async function enrichTask(input: { engagement: string; items: { c: number; v: string }[] }, c: TaskContext): Promise<void> {
  const now = nowSec();
  const eng = await getEngagement(c.env.DB, input.engagement);
  if (!eng || !Array.isArray(input.items)) return;
  const comps = new Map((await stackOf(c.env.DB, eng.slug)).map((x) => [x.id, x]));
  const cache = new Map<string, ReturnType<typeof parseOsvVuln>>();
  const stored: (Finding & Component)[] = [];
  for (const item of input.items.slice(0, ENRICH_BATCH)) {
    const comp = comps.get(item.c);
    if (!comp || typeof item.v !== 'string') continue;
    if (!cache.has(item.v)) {
      try {
        cache.set(item.v, parseOsvVuln(await feedJson(OSV_VULN_URL + encodeURIComponent(item.v))));
      } catch (e) {
        log('warn', 'osv vuln fetch failed', { id: item.v, error: String(e) });
        cache.set(item.v, null);
      }
    }
    const adv = cache.get(item.v);
    if (!adv) continue;
    const f = await storeFinding(c.env.DB, now, eng.slug, comp, adv, await isKev(c.env.DB, [adv.id, ...adv.aliases]));
    if (f) stored.push({ ...comp, ...f });
  }
  if (!stored.length || eng.alert_chat === null) return;
  stored.sort((a, b) => b.score - a.score);
  try {
    await c.api.sendMessage({
      chat_id: eng.alert_chat, parse_mode: 'HTML', link_preview_options: { is_disabled: true },
      text: `🛰 <b>${escapeHtml(eng.name)}</b> — ${stored.length} new advisor${stored.length === 1 ? 'y' : 'ies'} for your declared stack\n\n` +
        stored.slice(0, 8).map(findingLine).join('\n\n') + (stored.length > 8 ? `\n\n…and ${stored.length - 8} more: /findings ${eng.slug}` : ''),
      reply_markup: { inline_keyboard: triageRows(stored[0]!.rowid).map((r) => r.map((b) => ({ text: `${b.text} top`, callback_data: b.data }))) },
    });
  } catch (err) {
    if (err instanceof TelegramError && err.retryAfter) {
      log('warn', 'alert delayed by flood control; findings are stored, see /findings', { engagement: eng.slug });
      return;
    }
    log('warn', 'alert failed', { engagement: eng.slug, error: String(err) });
  }
}

/** Daily: CISA's Known Exploited Vulnerabilities ids, so a finding can be flagged as exploited in the wild. */
export async function kevTask(_input: unknown, c: TaskContext | BotContext): Promise<void> {
  const items = parseKevIds(await feedJson(KEV_URL));
  await storeKev(c.env.DB, items);
  log('info', 'kev refreshed', { count: items.length });
}

export async function pollAll(c: BotContext): Promise<void> {
  const { results } = await c.env.DB.prepare('SELECT slug FROM saw_engagements WHERE active = 1 LIMIT 20').all<{ slug: string }>();
  for (const { slug } of results) await c.enqueue('scan', { engagement: slug });
}

// ---------------------------------------------------------------- Mini App (admins only)

const findingsEndpoint = defineEndpoint('findings', async (input: Record<string, unknown>, c: EndpointContext) => {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) throw new HttpError(403, 'Admins only');
  const slug = parseSlug(String(input.engagement ?? ''));
  await requireEngagement(c.env.DB, slug);
  return { findings: await topFindings(c.env.DB, slug, 25) };
});

// ---------------------------------------------------------------- module

const owner = ownerOnly();
const split = (s: string) => s.trim().split(/\s+/).filter(Boolean);

export default defineModule({
  name: 'stack-advisory-watch',
  commands: [
    { command: 'engagements', description: { tr: 'Angajmanlar', en: 'Engagements' }, admin: true },
    { command: 'engage', description: { tr: 'Angajman oluştur', en: 'Create an engagement' }, admin: true },
    { command: 'scope', description: { tr: 'Kapsam izin listesi', en: 'Scope allow-list' }, admin: true },
    { command: 'stack', description: { tr: 'Teknoloji yığını', en: 'Declared stack' }, admin: true },
    { command: 'watch', description: { tr: 'Uyarıları bu sohbete al', en: 'Send alerts to this chat' }, admin: true },
    { command: 'scan', description: { tr: 'Pasif taramayı şimdi çalıştır', en: 'Run the passive scan now' }, admin: true },
    { command: 'findings', description: { tr: 'Sıralı bulgular', en: 'Ranked findings' }, admin: true },
    { command: 'saudit', description: { tr: 'Denetim kaydı', en: 'Audit log' }, admin: true },
    { command: 'endengagement', description: { tr: 'Angajmanı ve verisini sil', en: 'Delete an engagement and its data' }, admin: true },
  ],
  register(r) {
    r.onCommand('engagements', guarded(owner, async (c) => {
      const { results } = await c.env.DB.prepare(
        'SELECT e.slug, e.name, e.alert_chat, (SELECT COUNT(*) FROM saw_scope s WHERE s.engagement = e.slug) AS scope_n, ' +
        '(SELECT COUNT(*) FROM saw_stack k WHERE k.engagement = e.slug) AS stack_n FROM saw_engagements e ORDER BY e.created_at DESC LIMIT 20',
      ).all<{ slug: string; name: string; alert_chat: number | null; scope_n: number; stack_n: number }>();
      if (!results.length) return c.reply('No engagements. Create one: /engage acme-2026 ACME external test');
      return c.reply('<b>Engagements</b>\n\n' + results.map((e) =>
        `• <b>${escapeHtml(e.slug)}</b> — ${escapeHtml(e.name)} · scope ${e.scope_n} · stack ${e.stack_n} · alerts ${e.alert_chat === null ? 'off' : 'on'}`,
      ).join('\n'));
    }));

    r.onCommand('engage', guarded(owner, async (c, cmd) => {
      const [slugRaw, ...nameParts] = split(cmd.args);
      const slug = parseSlug(slugRaw);
      const name = nameParts.join(' ').slice(0, 80);
      if (name.length < 3) throw new UserError('Usage: /engage <slug> <name>, e.g. /engage acme-2026 ACME external test');
      const now = nowSec();
      const row = await c.env.DB.prepare(
        'INSERT INTO saw_engagements (slug, name, created_by, created_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING slug',
      ).bind(slug, name, c.userId, now).first();
      if (!row) throw new UserError('That engagement already exists.');
      await audit(c.env.DB, now, c.userId!, slug, 'engage', name);
      return c.reply(`Engagement <b>${escapeHtml(slug)}</b> created. Next: /scope ${slug} add example.com — nothing is watched until the scope is set.`);
    }));

    r.onCommand('scope', guarded(owner, async (c, cmd) => {
      const [slugRaw, op, value] = split(cmd.args);
      const slug = parseSlug(slugRaw);
      await requireEngagement(c.env.DB, slug);
      const now = nowSec();
      if (op === 'add' || op === 'del') {
        const entry = parseScopeEntry(value);
        if (op === 'add') {
          await c.env.DB.prepare('INSERT INTO saw_scope (engagement, kind, value, added_by, added_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING')
            .bind(slug, entry.kind, entry.value, c.userId, now).run();
        } else {
          await c.env.DB.prepare('DELETE FROM saw_scope WHERE engagement = ? AND value = ?').bind(slug, entry.value).run();
        }
        await audit(c.env.DB, now, c.userId!, slug, `scope_${op}`, entry.value);
      } else if (op !== undefined) {
        throw new UserError('Usage: /scope <slug> [add|del <domain or CIDR>]');
      }
      const scope = await scopeOf(c.env.DB, slug);
      return c.reply(`<b>Scope of ${escapeHtml(slug)}</b>\n` + (scope.length ? scope.map((s) => `• ${escapeHtml(s.value)} (${s.kind})`).join('\n') : '<i>empty: nothing is in scope, nothing is watched</i>'));
    }));

    r.onCommand('stack', guarded(owner, async (c, cmd) => {
      const [slugRaw, op, ...rest] = split(cmd.args);
      const slug = parseSlug(slugRaw);
      await requireEngagement(c.env.DB, slug);
      const now = nowSec();
      if (op === 'add') {
        const id = await addComponent(c.env.DB, now, c.userId!, slug, parseStackArgs(rest));
        return c.reply(`Component #${id} added. The next scan (every 12 h, or /scan ${slug}) checks it.`);
      }
      if (op === 'del') {
        const id = Number(rest[0]);
        const res = await c.env.DB.prepare('DELETE FROM saw_stack WHERE id = ? AND engagement = ?').bind(Number.isSafeInteger(id) ? id : -1, slug).run();
        if (!res.meta.changes) throw new UserError('No such component in this engagement.');
        await c.env.DB.prepare('DELETE FROM saw_findings WHERE component_id = ?').bind(id).run();
        await audit(c.env.DB, now, c.userId!, slug, 'stack_del', String(id));
        return c.reply(`Component #${id} removed with its findings.`);
      }
      if (op !== undefined) throw new UserError('Usage: /stack <slug> add <asset> <ecosystem> <package> <version> [tier] | del <id>');
      const list = await stackOf(c.env.DB, slug);
      return c.reply(`<b>Stack of ${escapeHtml(slug)}</b>\n` + (list.length
        ? list.map((x) => `#${x.id} ${escapeHtml(x.asset)} · ${escapeHtml(x.ecosystem)}/${escapeHtml(x.package)}@${escapeHtml(x.version)} · tier ${x.tier}`).join('\n')
        : `<i>empty</i> — /stack ${slug} add api.example.com npm express 4.17.1 1`));
    }));

    r.onCommand('watch', guarded(owner, async (c, cmd) => {
      const slug = parseSlug(split(cmd.args)[0]);
      await requireEngagement(c.env.DB, slug);
      const off = split(cmd.args)[1] === 'off';
      await c.env.DB.prepare('UPDATE saw_engagements SET alert_chat = ? WHERE slug = ?').bind(off ? null : c.chatId, slug).run();
      await audit(c.env.DB, nowSec(), c.userId!, slug, off ? 'alerts_off' : 'alerts_on', String(c.chatId));
      return c.reply(off ? 'Alerts off.' : `Alerts for <b>${escapeHtml(slug)}</b> come to this chat. Keep it private: findings are evidence.`);
    }));

    r.onCommand('scan', guarded(owner, async (c, cmd) => {
      const slug = parseSlug(split(cmd.args)[0]);
      await requireEngagement(c.env.DB, slug);
      if (!(await scopeOf(c.env.DB, slug)).length) throw new UserError('The scope is empty, so nothing may be scanned. /scope <slug> add <domain or CIDR>');
      if (!(await acquireLock(c.env.DB, `saw:scan:${slug}`, SCAN_COOLDOWN_SEC))) throw new UserError('A scan ran less than 10 minutes ago. Please wait.');
      await c.core.enqueue('scan', { engagement: slug, actor: c.userId });
      return c.reply(`Passive scan of <b>${escapeHtml(slug)}</b> queued. It only reads OSV.dev and CISA KEV; your assets receive nothing.`);
    }));

    r.onCommand('findings', guarded(owner, async (c, cmd) => {
      const slug = parseSlug(split(cmd.args)[0]);
      await requireEngagement(c.env.DB, slug);
      const list = await topFindings(c.env.DB, slug, 10);
      if (!list.length) return c.reply('No open findings. Run /scan or wait for the next poll.');
      await c.reply(`<b>Top findings — ${escapeHtml(slug)}</b> (score: severity + KEV + PoC + asset tier)`);
      for (const f of list) await c.replyWithKeyboard(findingLine(f), triageRows(f.rowid));
      return null;
    }));

    r.onCommand('saudit', guarded(owner, async (c, cmd) => {
      const slug = parseSlug(split(cmd.args)[0]);
      const { results } = await c.env.DB.prepare('SELECT * FROM saw_audit WHERE engagement = ? ORDER BY id DESC LIMIT 15').bind(slug)
        .all<{ at: number; actor_id: number; action: string; target: string | null }>();
      if (!results.length) return c.reply('No audit entries for this engagement.');
      return c.replyChunked(`<b>Audit — ${escapeHtml(slug)}</b>\n\n` + results.map((a) =>
        `${new Date(a.at * 1000).toISOString().slice(0, 16).replace('T', ' ')} <code>${a.actor_id}</code> <b>${escapeHtml(a.action)}</b>${a.target ? ` ${escapeHtml(a.target)}` : ''}`,
      ).join('\n'));
    }));

    r.onCommand('endengagement', guarded(owner, async (c, cmd) => {
      const slug = parseSlug(split(cmd.args)[0]);
      await requireEngagement(c.env.DB, slug);
      await deleteEngagement(c.env.DB, slug);
      await audit(c.env.DB, nowSec(), c.userId!, slug, 'engagement_deleted');
      return c.reply(`Engagement <b>${escapeHtml(slug)}</b> and all its scope, stack and findings were deleted.`);
    }));

    for (const [prefix, status] of [['saw:ack:', 'ack'], ['saw:ign:', 'ignored'], ['saw:fix:', 'fixed']] as const) {
      r.onCallbackPrefix(prefix, async (c, { rest }) => {
        if (c.userId === null || !isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
        const rowid = Number(rest);
        if (!Number.isSafeInteger(rowid) || rowid <= 0) return c.answer('Bad button.', { show_alert: true });
        try {
          const f = await setFindingStatus(c.env.DB, nowSec(), c.userId, rowid, status);
          return c.answer(`${f.vuln_id}: ${status}`);
        } catch (e) {
          if (e instanceof UserError) return c.answer(e.message, { show_alert: true });
          throw e;
        }
      });
    }
  },
  schedules: {
    '0 */12 * * *': pollAll,
    '30 4 * * *': (c) => c.enqueue('kev', {}),
  },
  tasks: { scan: scanTask, enrich: enrichTask, kev: kevTask },
  endpoints: { findings: findingsEndpoint },
  privacy: {
    tr: 'stack-advisory-watch yalnızca yöneticilerin girdiği angajman kapsamını, teknoloji yığınını, eşleşen açık bulgularını ve denetim kaydını (kim, ne, hangi hedef, ne zaman) 90 gün saklar.',
    en: 'stack-advisory-watch keeps only what admins enter: engagement scope, declared stack, matched advisory findings and an audit log (who, what, target, when), for 90 days.',
  },
  forget: (db, userId) => forgetUser(db, userId),
  async cleanup(c) {
    return retention(c.env.DB, nowSec());
  },
});
