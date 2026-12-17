import { db, fetch, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { engagements, scope, stack } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { rateLimit } from './engine/ratelimit.js';
import { UserError } from './engine/validate.js';
import { isFeedUrl, nowSec, parseScopeEntry, parseSlug, parseStackArgs } from './advisory.js';
import {
  addComponent, audit, deleteEngagement, forgetUser, requireEngagement, scopeOf, setFindingStatus, stackOf, topFindings,
} from './store.js';

const UA = { 'user-agent': 'workers-lab-stack-advisory-watch-tgcloud/1.0 (+passive; MYO062)' };
const sevIcon = { CRITICAL: '🟥', HIGH: '🟧', MODERATE: '🟨', LOW: '🟩', UNKNOWN: '⬜' };
const split = (s) => String(s ?? '').trim().split(/\s+/).filter(Boolean);

/** The only door to the network: refuses anything that is not an OSV / CISA https URL. */
export async function feedJson(url, init = {}) {
  if (!isFeedUrl(url)) throw new Error('refused non-feed url');
  const res = await fetch(url, { ...init, headers: { ...UA, ...(init.headers ?? {}) } });
  if (!res.ok) throw new Error(`feed answered ${res.status}`);
  return res.json();
}

export function findingLine(f) {
  const flags = [f.kev ? '🔥 KEV' : '', f.poc ? '💣 PoC' : ''].filter(Boolean).join(' ');
  const cve = f.aliases.split(' ').find((a) => a.startsWith('CVE-'));
  return `${sevIcon[f.severity] ?? '⬜'} <b>${f.score}</b> · <b>${escapeHtml(f.vulnId)}</b>${cve ? ` (${escapeHtml(cve)})` : ''} ${flags}\n` +
    `   ${escapeHtml(f.asset)} · ${escapeHtml(f.ecosystem)}/${escapeHtml(f.pkg)}@${escapeHtml(f.version)}\n` +
    `   ${escapeHtml(f.summary)}`;
}

export const triageKeyboard = (id) => inlineKeyboard([[
  { text: '👀 Ack', data: `saw:ack:${id}` }, { text: '🙈 Ignore', data: `saw:ign:${id}` }, { text: '✅ Fixed', data: `saw:fix:${id}` },
]]);

/** Every command is admin-only: scope, stack and findings are engagement evidence (MYO062 rule 4). */
const adminCmd = (description, run) => ({
  description,
  run: async (ctx) => {
    await requireAdmin(ctx.userId);
    return run(ctx);
  },
});

export const commands = {
  engagements: adminCmd('Engagements (admin)', async ({ reply }) => {
    const list = await db.select().from(engagements).limit(20).all();
    if (!list.length) return reply('No engagements. Create one: /engage acme-2026 ACME external test');
    const lines = [];
    for (const e of list) {
      lines.push(`• <b>${escapeHtml(e.slug)}</b> — ${escapeHtml(e.name)} · scope ${(await scopeOf(e.slug)).length} · stack ${(await stackOf(e.slug)).length} · alerts ${e.alertChat ? 'on' : 'off'}`);
    }
    await reply(`<b>Engagements</b>\n\n${lines.join('\n')}`);
  }),
  engage: adminCmd('Create an engagement (admin)', async ({ userId, args, reply }) => {
    const [slugRaw, ...nameParts] = split(args);
    const slug = parseSlug(slugRaw);
    const name = nameParts.join(' ').slice(0, 80);
    if (name.length < 3) throw new UserError('Usage: /engage <slug> <name>, e.g. /engage acme-2026 ACME external test');
    if (await db.select().from(engagements).where(eq(engagements.slug, slug)).get()) throw new UserError('That engagement already exists.');
    const now = nowSec();
    await db.insert(engagements).values({ slug, name, alertChat: null, createdBy: userId, createdAt: now }).run();
    await audit(now, userId, slug, 'engage', name);
    await reply(`Engagement <b>${escapeHtml(slug)}</b> created. Next: /scope ${slug} add example.com — nothing is watched until the scope is set.`);
  }),
  scope: adminCmd('Scope allow-list (admin)', async ({ userId, args, reply }) => {
    const [slugRaw, op, value] = split(args);
    const slug = parseSlug(slugRaw);
    await requireEngagement(slug);
    const now = nowSec();
    if (op === 'add' || op === 'del') {
      const entry = parseScopeEntry(value);
      const key = `${slug}|${entry.value}`;
      if (op === 'add') {
        await db.insert(scope).values({ key, engagement: slug, kind: entry.kind, value: entry.value, addedBy: userId, addedAt: now })
          .onConflictDoUpdate({ target: scope.key, set: { kind: entry.kind } }).run();
      } else {
        await db.delete(scope).where(eq(scope.key, key)).run();
      }
      await audit(now, userId, slug, `scope_${op}`, entry.value);
    } else if (op !== undefined) {
      throw new UserError('Usage: /scope <slug> [add|del <domain or CIDR>]');
    }
    const list = await scopeOf(slug);
    await reply(`<b>Scope of ${escapeHtml(slug)}</b>\n` + (list.length ? list.map((s) => `• ${escapeHtml(s.value)} (${s.kind})`).join('\n') : '<i>empty: nothing is in scope, nothing is watched</i>'));
  }),
  stack: adminCmd('Declared stack (admin)', async ({ userId, args, reply }) => {
    const [slugRaw, op, ...rest] = split(args);
    const slug = parseSlug(slugRaw);
    await requireEngagement(slug);
    const now = nowSec();
    if (op === 'add') {
      const id = await addComponent(now, userId, slug, parseStackArgs(rest));
      return reply(`Component #${id} added. The next scan (every 12 h, or /scan ${slug}) checks it.`);
    }
    if (op === 'del') {
      const id = Number(rest[0]);
      const row = (await stackOf(slug)).find((x) => x.id === id);
      if (!row) throw new UserError('No such component in this engagement.');
      await db.delete(stack).where(eq(stack.id, id)).run();
      await audit(now, userId, slug, 'stack_del', String(id));
      return reply(`Component #${id} removed.`);
    }
    if (op !== undefined) throw new UserError('Usage: /stack <slug> add <asset> <ecosystem> <package> <version> [tier] | del <id>');
    const list = await stackOf(slug);
    await reply(`<b>Stack of ${escapeHtml(slug)}</b>\n` + (list.length
      ? list.map((x) => `#${x.id} ${escapeHtml(x.asset)} · ${escapeHtml(x.ecosystem)}/${escapeHtml(x.pkg)}@${escapeHtml(x.version)} · tier ${x.tier}`).join('\n')
      : `<i>empty</i> — /stack ${slug} add api.example.com npm express 4.17.1 1`));
  }),
  watch: adminCmd('Send alerts to this chat (admin)', async ({ userId, chatId, args, reply }) => {
    const [slugRaw, off] = split(args);
    const slug = parseSlug(slugRaw);
    const e = await requireEngagement(slug);
    const alertChat = off === 'off' ? null : chatId;
    await db.insert(engagements).values({ ...e, alertChat }).onConflictDoUpdate({ target: engagements.slug, set: { alertChat } }).run();
    await audit(nowSec(), userId, slug, alertChat ? 'alerts_on' : 'alerts_off', String(chatId));
    await reply(alertChat ? `Alerts for <b>${escapeHtml(slug)}</b> come to this chat. Keep it private: findings are evidence.` : 'Alerts off.');
  }),
  scan: adminCmd('Run the passive scan now (admin)', async ({ userId, args, reply }) => {
    const slug = parseSlug(split(args)[0]);
    await requireEngagement(slug);
    if (!(await scopeOf(slug)).length) throw new UserError('The scope is empty, so nothing may be scanned. /scope <slug> add <domain or CIDR>');
    if (!(await rateLimit(`scan:${slug}`, 1, 600))) throw new UserError('A scan ran less than 10 minutes ago. Please wait.');
    await tasks.enqueue('scan', { engagement: slug, actor: userId });
    await reply(`Passive scan of <b>${escapeHtml(slug)}</b> queued. It only reads OSV.dev and CISA KEV; your assets receive nothing.`);
  }),
  findings: adminCmd('Ranked findings (admin)', async ({ args, reply }) => {
    const slug = parseSlug(split(args)[0]);
    await requireEngagement(slug);
    const list = await topFindings(slug, 10);
    if (!list.length) return reply('No open findings. Run /scan or wait for the next poll.');
    await reply(`<b>Top findings — ${escapeHtml(slug)}</b> (score: severity + KEV + PoC + asset tier)`);
    for (const f of list) await reply(findingLine(f), { reply_markup: triageKeyboard(f.id) });
  }),
  endengagement: adminCmd('Delete an engagement and its data (admin)', async ({ userId, args, reply }) => {
    const slug = parseSlug(split(args)[0]);
    await requireEngagement(slug);
    await deleteEngagement(slug);
    await audit(nowSec(), userId, slug, 'engagement_deleted');
    await reply(`Engagement <b>${escapeHtml(slug)}</b> and all its scope, stack and findings were deleted.`);
  }),
};

const triage = (status) => async ({ userId, rest, reply }) => {
  if (!(await isAdmin(userId))) return reply('Admins only.');
  const id = Number(rest);
  if (!Number.isSafeInteger(id) || id <= 0) return reply('Bad button.');
  try {
    const f = await setFindingStatus(nowSec(), userId, id, status);
    await reply(`${escapeHtml(f.vulnId)}: ${status}`);
  } catch (e) {
    if (e instanceof UserError) return reply(escapeHtml(e.message));
    throw e;
  }
};

export const bot = createBot({
  title: 'Stack Advisory Watch',
  commands,
  privacyLines: [
    'Only what admins enter: engagement scope, declared stack, matched advisory findings and an audit log (who, what, target, when), for 90 days.',
  ],
  forgetHooks: [forgetUser],
  callbacks: { 'saw:ack:': triage('ack'), 'saw:ign:': triage('ignored'), 'saw:fix:': triage('fixed') },
});
