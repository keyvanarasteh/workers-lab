/**
 * Evidence Vault (WPT-08) on Telegram Serverless: the same rules as the Workers half — scope first, admins only,
 * every action and refusal in an append-only audit log, a SHA-256 hash-chained chain of custody and transfers
 * that move only when the recipient accepts. Files never reach this half: a pentester seals the SHA-256 they
 * computed locally (sha256sum / Get-FileHash) or a short text note, of which only the digest is kept.
 */
import { db, kv, tasks } from 'sdk';
import { asc, desc, eq } from 'sdk/db';
import { audit, custody, engagements, items, scope, transfers } from '../schema.js';
import { ADMIN_KEY, isAdmin, normalizeIds } from './engine/admin.js';
import { createBot, send } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { rateLimit } from './engine/ratelimit.js';
import { UserError } from './engine/validate.js';
import { sha256 } from './sha256.js';
import {
  inScope, newId, nextLink, now, parseCode, parseLabel, parseScopeEntry, parseSha256, parseTarget, verifyChain,
} from './vault.js';

const RATE_LIMIT = 20;
const RATE_WINDOW_SEC = 600;
const TRANSFER_TTL_SEC = 86_400;

const words = (args) => String(args ?? '').trim().split(/\s+/).filter(Boolean);

let auditSeq = 0;

/** Append-only audit row; the id starts with the time in ms and a counter, so it sorts in write order. */
export async function writeAudit(actor, action, outcome, evidenceId = null, target = null) {
  auditSeq = (auditSeq + 1) % 1_000_000;
  const id = `${String(Date.now()).padStart(13, '0')}-${String(auditSeq).padStart(6, '0')}-${newId(6)}`;
  await db.insert(audit).values({ id, actor, action, evidenceId, target, outcome, at: now() }).run();
}

/** Admins only, rate limited; both refusals are audited (pentest rule 5). */
async function guard(userId, action) {
  if (!(await isAdmin(userId))) {
    await writeAudit(userId, action, 'refused_not_admin');
    throw new UserError('Admins only.');
  }
  if (!(await rateLimit(`ev:${userId}`, RATE_LIMIT, RATE_WINDOW_SEC))) {
    await writeAudit(userId, action, 'refused_rate_limited');
    throw new UserError('Too many vault actions. Try again in a few minutes.');
  }
}

const vault = (action, description, run) => ({
  description,
  run: async (ctx) => {
    await guard(ctx.userId, action);
    return run(ctx);
  },
});

async function requireEngagement(code) {
  if (!(await db.select().from(engagements).where(eq(engagements.code, code)).get())) {
    throw new UserError(`No such engagement: ${code}`);
  }
}

export async function scopeOf(code) {
  const rows = await db.select().from(scope).where(eq(scope.code, code)).orderBy(asc(scope.target)).all();
  return rows.map((r) => r.target);
}

/** Scope first: an empty scope or a target outside it is refused and audited with the target. */
export async function checkScope(userId, code, target, action) {
  await requireEngagement(code);
  const entries = await scopeOf(code);
  if (inScope(target, entries)) return;
  await writeAudit(userId, action, entries.length ? 'refused_out_of_scope' : 'refused_empty_scope', null, target);
  throw new UserError(entries.length
    ? `⛔ Refused: ${target} is not in the ${code} scope. The attempt was written to the audit log.`
    : `⛔ Refused: the ${code} scope is empty. Add authorized targets with /scope_add first.`);
}

async function getItem(id) {
  const clean = String(id ?? '').trim().toLowerCase();
  const row = /^[0-9a-f]{12}$/.test(clean) ? await db.select().from(items).where(eq(items.id, clean)).get() : null;
  if (!row) throw new UserError(`Evidence not found: ${String(id ?? '').slice(0, 32)}`);
  return row;
}

const chainOf = (id) => db.select().from(custody).where(eq(custody.evidenceId, id)).orderBy(asc(custody.seq)).all();

async function appendLink(item, action, actor, holder) {
  const links = await chainOf(item.id);
  const link = nextLink(links.at(-1) ?? null, item.id, action, actor, holder, now(), item.sha256);
  await db.insert(custody).values(link).run();
  return link;
}

export async function seal(userId, { code, target, label, digest }) {
  await checkScope(userId, code, target, 'seal');
  const item = { id: newId(), code, target, label, sha256: digest, holder: userId, createdBy: userId, createdAt: now() };
  await db.insert(items).values(item).run();
  await appendLink(item, 'sealed', userId, userId);
  await writeAudit(userId, 'seal', 'ok', item.id, target);
  return item;
}

const sealedText = (item) =>
  `🔒 Sealed <code>${item.id}</code>\nTarget: <code>${escapeHtml(item.target)}</code>\nSHA-256: <code>${item.sha256}</code>\nChain: #1 sealed`;

/** Re-walks the chain; a 64-hex argument is compared as a digest, other text is hashed first. */
export async function verify(userId, id, claim) {
  const item = await getItem(id);
  const links = await chainOf(item.id);
  const brokenAt = verifyChain(links, item.sha256);
  let content = 'unchecked';
  if (claim) {
    const digest = /^[0-9a-fA-F]{64}$/.test(claim) ? claim.toLowerCase() : sha256(claim);
    content = digest === item.sha256 ? 'ok' : 'bad';
  }
  const ok = brokenAt === -1 && content !== 'bad';
  await writeAudit(userId, 'verify_custody', ok ? 'intact' : 'tampered', item.id, item.target);
  const text = [
    `<b>Chain of custody: ${item.id}</b>`,
    `Target: <code>${escapeHtml(item.target)}</code> · Label: ${escapeHtml(item.label)}`,
    `Holder: <code>${item.holder}</code> · Links: ${links.length}`,
    `Chain: ${brokenAt === -1 ? '✅ intact' : `❌ broken at link ${brokenAt + 1}`}`,
    `Content: ${{ ok: '✅ SHA-256 matches', bad: '❌ SHA-256 MISMATCH (tampered)', unchecked: '⚪ not checked (give a SHA-256 or the note text)' }[content]}`,
  ].join('\n');
  if (!ok) await tasks.enqueue('alert', { text: `🚨 <b>Evidence Vault</b>\n${text}` });
  return { ok, text };
}

export const commands = {
  engagement: vault('engagement', 'Create an engagement: /engagement <code> <title>', async ({ userId, args, reply }) => {
    const [rawCode, ...rest] = words(args);
    if (!rawCode || !rest.length) return reply('Usage: /engagement &lt;code&gt; &lt;title&gt;');
    const code = parseCode(rawCode);
    const title = parseLabel(rest.join(' '));
    if (!(await db.select().from(engagements).where(eq(engagements.code, code)).get())) {
      await db.insert(engagements).values({ code, title, createdBy: userId, createdAt: now() }).run();
    }
    await writeAudit(userId, 'engagement', 'ok', null, code);
    return reply(`Engagement <b>${code}</b> created. Its scope is EMPTY: nothing can be sealed until you /scope_add a target.`);
  }),

  scope_add: vault('scope_add', 'Add a target to the scope: /scope_add <code> <host|*.domain|IP|CIDR>', async ({ userId, args, reply }) => {
    const [rawCode, rawEntry] = words(args);
    if (!rawCode || !rawEntry) return reply('Usage: /scope_add &lt;code&gt; &lt;host | *.domain | IP | CIDR&gt;');
    const code = parseCode(rawCode);
    const target = parseScopeEntry(rawEntry);
    await requireEngagement(code);
    const key = `${code}|${target}`;
    if (!(await db.select().from(scope).where(eq(scope.key, key)).get())) {
      await db.insert(scope).values({ key, code, target, addedBy: userId, addedAt: now() }).run();
    }
    await writeAudit(userId, 'scope_add', 'ok', null, target);
    return reply(`Added to <b>${code}</b> scope: <code>${escapeHtml(target)}</code>`);
  }),

  scope_remove: vault('scope_remove', 'Remove a target from the scope', async ({ userId, args, reply }) => {
    const [rawCode, rawEntry] = words(args);
    if (!rawCode || !rawEntry) return reply('Usage: /scope_remove &lt;code&gt; &lt;entry&gt;');
    const code = parseCode(rawCode);
    const target = parseScopeEntry(rawEntry);
    await db.delete(scope).where(eq(scope.key, `${code}|${target}`)).run();
    await writeAudit(userId, 'scope_remove', 'ok', null, target);
    return reply(`Removed from <b>${code}</b> scope: <code>${escapeHtml(target)}</code>`);
  }),

  scope: vault('scope', 'Show the scope: /scope <code>', async ({ args, reply }) => {
    const code = parseCode(words(args)[0]);
    await requireEngagement(code);
    const entries = await scopeOf(code);
    if (!entries.length) return reply(`<b>${code}</b> scope is EMPTY. With an empty scope no target can carry evidence (fail closed).`);
    return reply(`<b>${code}</b> scope:\n${entries.map((e) => `• <code>${escapeHtml(e)}</code>`).join('\n')}`);
  }),

  seal: vault('seal', 'Seal a digest: /seal <code> <target> <sha256> <label>', async ({ userId, args, reply }) => {
    const [rawCode, rawTarget, rawSha, ...rest] = words(args);
    if (!rawCode || !rawTarget || !rawSha || !rest.length) return reply('Usage: /seal &lt;code&gt; &lt;target&gt; &lt;sha256&gt; &lt;label&gt;');
    const item = await seal(userId, { code: parseCode(rawCode), target: parseTarget(rawTarget), digest: parseSha256(rawSha), label: parseLabel(rest.join(' ')) });
    return reply(sealedText(item));
  }),

  note: vault('note', 'Seal a text note (only its SHA-256 is kept): /note <code> <target> <text>', async ({ userId, args, reply }) => {
    const [rawCode, rawTarget, ...rest] = words(args);
    if (!rawCode || !rawTarget || !rest.length) return reply('Usage: /note &lt;code&gt; &lt;target&gt; &lt;text&gt;');
    const text = rest.join(' ');
    if (text.length > 2000) throw new UserError('Note: at most 2000 characters.');
    const item = await seal(userId, { code: parseCode(rawCode), target: parseTarget(rawTarget), digest: sha256(text), label: 'text note (digest only)' });
    return reply(`${sealedText(item)}\nThe note text itself was not stored.`);
  }),

  evidence: vault('evidence', 'List the latest evidence', async ({ reply }) => {
    const rows = await db.select().from(items).orderBy(desc(items.createdAt)).limit(10).all();
    if (!rows.length) return reply('No sealed evidence yet.');
    const lines = rows.map((i) => `• <code>${i.id}</code> ${escapeHtml(i.code)} · <code>${escapeHtml(i.target)}</code> · ${escapeHtml(i.label)}`);
    return reply(`<b>Latest evidence</b>\n\n${lines.join('\n')}`, {
      reply_markup: inlineKeyboard(rows.map((i) => [{ text: `🔎 ${i.id}`, data: `ev:v:${i.id}` }])),
    });
  }),

  verify_custody: vault('verify_custody', 'Verify the chain: /verify_custody <id> [sha256 | note text]', async ({ userId, args, reply }) => {
    const [id, ...rest] = words(args);
    if (!id) return reply('Give the evidence id, e.g. /verify_custody 3fa9c01b22de');
    return reply((await verify(userId, id, rest.join(' '))).text);
  }),

  transfer: vault('transfer', 'Transfer custody: /transfer <id> <recipient-id>', async ({ userId, args, reply }) => {
    const [id, rawTo] = words(args);
    if (!id || !rawTo) return reply('Usage: /transfer &lt;evidence-id&gt; &lt;recipient-user-id&gt;');
    const item = await getItem(id);
    if (item.holder !== userId) {
      await writeAudit(userId, 'transfer', 'refused_not_holder', item.id, item.target);
      return reply('⛔ Only the current holder of the evidence can start a transfer.');
    }
    const to = Number(rawTo);
    if (!Number.isSafeInteger(to) || to === userId || !(await isAdmin(to))) {
      await writeAudit(userId, 'transfer', 'refused_bad_recipient', item.id, item.target);
      return reply('⛔ The recipient must be another admin of this bot.');
    }
    const t = { id: newId(), evidenceId: item.id, fromUser: userId, toUser: to, expiresAt: now() + TRANSFER_TTL_SEC };
    await db.insert(transfers).values(t).run();
    await writeAudit(userId, 'transfer_request', 'pending', item.id, item.target);
    await send(to, `📦 <b>Custody transfer</b>\n<code>${userId}</code> wants to hand you <code>${item.id}</code> (${escapeHtml(item.label)}). Do you accept?`, {
      reply_markup: inlineKeyboard([[{ text: 'Accept', data: `ev:ok:${t.id}` }, { text: 'Reject', data: `ev:no:${t.id}` }]]),
    }).catch(() => null);
    return reply(`Transfer request sent to <code>${to}</code> (valid 24 h). Custody does not change until they accept.`);
  }),

  audit_log: vault('audit_log', 'Show the audit log: /audit_log [id]', async ({ args, reply }) => {
    const [id] = words(args);
    const q = db.select().from(audit);
    const rows = await (id ? q.where(eq(audit.evidenceId, id.toLowerCase())) : q).orderBy(desc(audit.id)).limit(15).all();
    if (!rows.length) return reply('The audit log is empty.');
    const lines = rows.map((r) =>
      `<code>${new Date(r.at * 1000).toISOString().slice(5, 16).replace('T', ' ')}</code> ${r.actor} ${escapeHtml(r.action)} → <b>${escapeHtml(r.outcome)}</b>` +
      (r.evidenceId ? ` ${escapeHtml(r.evidenceId)}` : '') + (r.target ? ` <code>${escapeHtml(r.target)}</code>` : ''));
    return reply(`<b>Audit log</b> (last ${rows.length})\n${lines.join('\n')}`);
  }),
};

/** Second step of a transfer: only the named recipient accepts; the sender or recipient may reject. */
export async function decideTransfer(userId, tid, accept, reply) {
  const t = /^[0-9a-f]{12}$/.test(tid) ? await db.select().from(transfers).where(eq(transfers.id, tid)).get() : null;
  if (!t || t.expiresAt < now()) {
    await writeAudit(userId, 'transfer_decide', 'refused_stale');
    return reply('This transfer request is no longer valid.');
  }
  const allowed = (accept ? userId === t.toUser : userId === t.toUser || userId === t.fromUser) && (await isAdmin(userId));
  if (!allowed) {
    await writeAudit(userId, 'transfer_decide', 'refused_not_recipient', t.evidenceId);
    return reply('Only the recipient can approve this transfer.');
  }
  // Claim the request on the atomic cache.incr: of two concurrent presses only the first one goes on.
  if (!(await rateLimit(`ev:tx:${t.id}`, 1, TRANSFER_TTL_SEC))) {
    await writeAudit(userId, 'transfer_decide', 'refused_stale', t.evidenceId);
    return reply('This transfer request is no longer valid.');
  }
  await db.delete(transfers).where(eq(transfers.id, t.id)).run();
  if (!accept) {
    await writeAudit(userId, 'transfer_decide', 'rejected', t.evidenceId);
    return reply('Transfer rejected.');
  }
  const item = await getItem(t.evidenceId);
  if (item.holder !== t.fromUser) {
    await writeAudit(userId, 'transfer_decide', 'refused_stale', item.id);
    return reply('This transfer request is no longer valid.');
  }
  await db.insert(items).values({ ...item, holder: t.toUser }).onConflictDoUpdate({ target: items.id, set: { holder: t.toUser } }).run();
  await appendLink(item, 'transferred', userId, t.toUser);
  await writeAudit(userId, 'transfer_decide', 'accepted', item.id, item.target);
  const done = `✅ <code>${item.id}</code> is now held by <code>${t.toUser}</code>. A new link was added to the chain.`;
  await send(t.fromUser, done).catch(() => null);
  return reply(done);
}

/** UserErrors from a button press are shown to the presser, like the router does for commands. */
const safely = (fn) => async (ctx) => {
  try {
    return await fn(ctx);
  } catch (e) {
    if (e instanceof UserError) return ctx.reply(escapeHtml(e.message));
    throw e;
  }
};

const callbacks = {
  'ev:v:': safely(async ({ userId, rest, reply }) => {
    await guard(userId, 'verify_custody');
    return reply((await verify(userId, rest)).text);
  }),
  'ev:ok:': safely(({ userId, rest, reply }) => decideTransfer(userId, rest, true, reply)),
  'ev:no:': safely(({ userId, rest, reply }) => decideTransfer(userId, rest, false, reply)),
};

/** /forget: everything this user sealed, its chain and links, their scope entries, engagements and audit rows. */
export async function forgetVault(userId) {
  const mine = await db.select().from(items).where(eq(items.createdBy, userId)).all();
  for (const i of mine) {
    await db.delete(custody).where(eq(custody.evidenceId, i.id)).run();
    await db.delete(transfers).where(eq(transfers.evidenceId, i.id)).run();
  }
  await db.delete(items).where(eq(items.createdBy, userId)).run();
  await db.delete(transfers).where(eq(transfers.fromUser, userId)).run();
  await db.delete(transfers).where(eq(transfers.toUser, userId)).run();
  await db.delete(scope).where(eq(scope.addedBy, userId)).run();
  await db.delete(engagements).where(eq(engagements.createdBy, userId)).run();
  await db.delete(audit).where(eq(audit.actor, userId)).run();
}

export const adminIds = async () => normalizeIds(await kv.get(ADMIN_KEY));

export const bot = createBot({
  title: 'Evidence Vault (WPT-08)',
  commands,
  callbacks,
  privacyLines: [
    'Admins only: engagement codes, scope entries, SHA-256 digests and labels of sealed evidence, the custody chain, transfer requests and an audit log with Telegram user ids.',
    'No files and no note texts are stored, only their SHA-256 digests. Everything is deleted after 90 days.',
  ],
  forgetHooks: [forgetVault],
});

