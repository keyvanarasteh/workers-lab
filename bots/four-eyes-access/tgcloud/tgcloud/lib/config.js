import { tasks } from 'sdk';
import { requireAdmin } from './engine/admin.js';
import { createBot, send } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { db } from 'sdk';
import { resources } from '../schema.js';
import {
  approvers, audit, createRequest, forgetUser, getRequest, listResources, myRequests, nowSec, panicRevokeAll,
  parseId, parseRequestArgs, parseResourceArgs, parseResourceName, pendingRequests, recentAudit, revoke, vote, withdraw,
  APPROVALS_NEEDED,
} from './fe.js';
import { eq } from 'sdk/db';

export const utc = (sec) => new Date(sec * 1000).toISOString().slice(0, 16).replace('T', ' ');

export const requestCard = (r) =>
  `<b>#${r.id}</b> ${escapeHtml(r.resource)} · ${r.minutes} min · <i>${escapeHtml(r.status)}</i>\n` +
  `👤 <code>${r.requesterId}</code> — ${escapeHtml(r.reason)}`;

export const voteKeyboard = (id) => inlineKeyboard([[{ text: '✅ Approve', data: `fe:ok:${id}` }, { text: '❌ Deny', data: `fe:no:${id}` }]]);

/** A message to someone other than the sender; a failure (blocked bot, local runner) is logged, not thrown. */
export async function tell(chatId, text, extra) {
  try {
    await send(chatId, text, extra);
  } catch (e) {
    console.warn('four-eyes notice not sent', e?.parameters?.retry_after ?? e?.message);
  }
}

async function panic(userId, why, reply) {
  const ended = await panicRevokeAll(nowSec(), userId, why);
  await tasks.enqueue('alertApprovers', {
    text: `🚨 <b>Panic</b> from <code>${userId}</code> (${escapeHtml(why)}). Ended: ` +
      (ended.length ? ended.map((r) => `#${r.id} ${escapeHtml(r.resource)}`).join(', ') : 'nothing active') + '. Check /audit.',
  });
  await reply(`🚨 Panic: ${ended.length} grants/requests ended now and the approvers were alerted.`);
}

export const commands = {
  resources: {
    description: 'Requestable resources',
    run: async ({ reply }) => {
      const list = await listResources();
      if (!list.length) return reply('No resources yet. An admin can add one with /addresource.');
      await reply(`<b>Requestable resources</b>\n\n${list.map((x) => `• <b>${escapeHtml(x.name)}</b> (≤ ${x.maxMinutes} min) — ${escapeHtml(x.description)}`).join('\n')}`);
    },
  },
  request: {
    description: 'Ask for access: /request resource min reason',
    run: async ({ message, userId, args, reply }) => {
      if (message.chat.type !== 'private') throw new UserError('Ask for access in a private chat with the bot.');
      const row = await createRequest(nowSec(), await approvers(), userId, parseRequestArgs(args));
      await tasks.enqueue('notifyApprovers', { requestId: row.id });
      await reply(`Request #${row.id} went to two approvers: <b>${escapeHtml(row.resource)}</b>, ${row.minutes} min. It lapses if nobody decides within an hour.`);
    },
  },
  mine: {
    description: 'My requests and grants',
    run: async ({ userId, reply }) => {
      const rows = await myRequests(userId);
      if (!rows.length) return reply('You have no requests.');
      await reply(`<b>Your requests</b>\n\n${rows.map((r) => requestCard(r) + (r.status === 'approved' && r.expiresAt ? `\n⏳ until ${utc(r.expiresAt)} UTC` : '')).join('\n\n')}`);
    },
  },
  withdraw: {
    description: 'Withdraw a pending request',
    run: async ({ userId, args, reply }) => {
      const row = await withdraw(nowSec(), userId, parseId(args));
      await reply(`Request #${row.id} withdrawn.`);
    },
  },
  panic: {
    description: 'End all my access now',
    run: ({ userId, reply }) => panic(userId, '/panic command', reply),
  },
  pending: {
    description: 'Pending requests (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await pendingRequests(nowSec());
      if (!rows.length) return reply('No pending requests.');
      for (const r of rows) await reply(requestCard(r), { reply_markup: voteKeyboard(r.id) });
    },
  },
  addresource: {
    description: 'Add a resource (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const { name, maxMinutes, description } = parseResourceArgs(args);
      const now = nowSec();
      await db.insert(resources).values({ name, description, maxMinutes, createdBy: userId, createdAt: now })
        .onConflictDoUpdate({ target: resources.name, set: { description, maxMinutes } }).run();
      await audit(now, userId, 'resource_set', { resource: name, detail: `max ${maxMinutes}m` });
      await reply(`Added <b>${escapeHtml(name)}</b> (max ${maxMinutes} min).`);
    },
  },
  delresource: {
    description: 'Remove a resource (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const name = parseResourceName(args);
      if (!(await db.select().from(resources).where(eq(resources.name, name)).get())) throw new UserError('No such resource.');
      await db.delete(resources).where(eq(resources.name, name)).run();
      await audit(nowSec(), userId, 'resource_removed', { resource: name });
      await reply(`Removed <b>${escapeHtml(name)}</b>.`);
    },
  },
  revoke: {
    description: 'Revoke a grant (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const row = await revoke(nowSec(), userId, parseId(args), 'admin /revoke');
      await tell(row.requesterId, `⛔ Your access #${row.id} to <b>${escapeHtml(row.resource)}</b> was revoked by an approver.`);
      await reply(`Grant #${row.id} revoked.`);
    },
  },
  audit: {
    description: 'Audit log (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await recentAudit();
      if (!rows.length) return reply('The audit log is empty.');
      await reply('<b>Audit (latest 15)</b>\n\n' + rows.map((a) =>
        `${utc(a.at)} <code>${a.actorId}</code> <b>${escapeHtml(a.action)}</b>` +
        `${a.requestId ? ` #${a.requestId}` : ''}${a.resource ? ` ${escapeHtml(a.resource)}` : ''}${a.detail ? ` — ${escapeHtml(a.detail)}` : ''}`,
      ).join('\n').slice(0, 3900));
    },
  },
};

async function onVote(decision, { userId, rest, reply }) {
  let result;
  try {
    result = await vote(nowSec(), await approvers(), userId, parseId(rest), decision);
  } catch (e) {
    if (e instanceof UserError) return reply(escapeHtml(e.message));
    throw e;
  }
  const r = result.request;
  if (result.kind === 'recorded') return reply(`Vote recorded on #${r.id} (${result.approvals}/${APPROVALS_NEEDED} approvals).`);
  if (result.kind === 'denied') {
    await tell(r.requesterId, `❌ Request #${r.id} for <b>${escapeHtml(r.resource)}</b> was denied.`);
    return reply(`Request #${r.id} denied.`);
  }
  await tell(r.requesterId,
    `✅ Your access to <b>${escapeHtml(r.resource)}</b> is open (#${r.id}) until ${utc(r.expiresAt)} UTC.\nIf you did not ask for this, press now:`,
    { reply_markup: inlineKeyboard([[{ text: "🚨 This wasn't me", data: `fe:panic:${r.id}` }]]) });
  await tasks.enqueue('expire', { requestId: r.id }, { delay: r.minutes * 60 });
  return reply(`Request #${r.id} approved. Access is open.`);
}

export const bot = createBot({
  title: 'Four-Eyes Access',
  commands,
  privacyLines: [
    'Your requests (resource, duration, reason) and approver votes, kept for 90 days.',
    'Audit entries that name you are kept for 90 days and are not removed by /forget, so a stolen account cannot erase its trail.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'fe:ok:': (ctx) => onVote('approve', ctx),
    'fe:no:': (ctx) => onVote('deny', ctx),
    'fe:panic:': async ({ userId, rest, reply }) => {
      const r = await getRequest(parseId(rest));
      if (!r || r.requesterId !== userId) return reply('Not your grant.');
      await panic(userId, `"this wasn't me" on grant #${r.id}`, reply);
    },
  },
});
