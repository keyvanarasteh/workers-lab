import { api, cache, db, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { findings, settings } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  addAsset, advisoryById, audit, chatAssets, deleteAsset, forgetUser, latestAdvisories, MAX_ASSETS, now, patchStats, setStatus, view,
} from './store.js';
import {
  ASSET_ID_RE, advisoryText, assetName, CVE_RE, findingLine, parseStatusCallback, parseThreshold, STATUS_ICON, triageButtons, VENDORS,
} from './triage.js';

const score = (cvss) => (cvss === null || cvss === undefined ? 'KEV' : `CVSS ${Number(cvss).toFixed(1)}`);

export const commands = {
  fwcves: {
    description: 'Latest firewall KEV advisories',
    run: async ({ args, reply }) => {
      const vendor = args.trim().toLowerCase();
      if (vendor && !Object.hasOwn(VENDORS, vendor)) throw new UserError('Unknown vendor. See /vendors.');
      const list = (await latestAdvisories(40)).filter((a) => !vendor || a.vendor === vendor).slice(0, 8);
      if (!list.length) return reply('No firewall advisories stored yet. The feed is read every 12 hours.');
      const lines = list.map((a) => `• <b>${escapeHtml(a.cveId)}</b> · ${escapeHtml(a.product)} (${score(a.cvss)})`);
      await reply(`<b>Latest actively exploited firewall vulnerabilities (CISA KEV)</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(list.map((a) => [{ text: a.cveId, data: `fwc:${a.cveId}` }])),
      });
    },
  },
  vendors: {
    description: 'Vendors we follow',
    run: ({ reply }) => reply(
      `<b>Firewall vendors we follow</b>\nUse one of these keys with /addasset:\n\n${Object.entries(VENDORS)
        .map(([k, v]) => `• <code>${k}</code> — ${escapeHtml(v.label)}`).join('\n')}`,
    ),
  },
  addasset: {
    description: 'Add a firewall to the inventory (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const res = await addAsset(chatId, userId, args);
      if (res.limit) return reply(`A chat can hold at most ${MAX_ASSETS} assets.`);
      await reply(`Asset added: <b>${assetName(res.input)}</b> (id <code>${res.id}</code>).\n${res.matched} known advisories match; see /findings.`);
    },
  },
  assets: {
    description: 'List the inventory (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      const list = await chatAssets(chatId);
      if (!list.length) return reply('The inventory is empty. Example: /addasset fortinet FortiOS 7.2.4 hq-edge');
      await reply(`<b>Firewall inventory</b> (${list.length} assets)\n\n${list.map((a) => `• <code>${a.id}</code> ${escapeHtml(a.vendor)} ${assetName(a)}`).join('\n')}`, {
        reply_markup: inlineKeyboard(list.slice(0, 10).map((a) => [{ text: `🗑 ${a.id} ${a.product}`.slice(0, 40), data: `fwd:${a.id}` }])),
      });
    },
  },
  delasset: {
    description: 'Remove a firewall (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const id = args.trim();
      if (!ASSET_ID_RE.test(id) || !(await deleteAsset(chatId, userId, id))) return reply('No such asset in this chat.');
      await reply(`Asset and its findings deleted: <code>${escapeHtml(id)}</code>`);
    },
  },
  findings: {
    description: 'Open findings and triage (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      const rows = (await db.select().from(findings).where(eq(findings.chatId, chatId)).all())
        .filter((f) => f.status === 'open' || f.status === 'ack');
      const list = (await view(rows)).sort((x, y) => (x.adv.dueDate || '9').localeCompare(y.adv.dueDate || '9')).slice(0, 30);
      if (!list.length) return reply('No open findings. 🎉');
      const kb = list.slice(0, 5).flatMap((v) => [
        [{ text: `${STATUS_ICON[v.finding.status]} ${v.adv.cveId} · ${v.asset.product}`.slice(0, 50), data: `fwc:${v.adv.cveId}` }],
        triageButtons(v.finding.id),
      ]);
      await reply(`<b>Open / acknowledged findings</b> (${list.length})\n\n${list.map(findingLine).join('\n')}`.slice(0, 4000), {
        reply_markup: inlineKeyboard(kb),
      });
    },
  },
  threshold: {
    description: 'Alert CVSS threshold (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const minCvss = parseThreshold(args);
      const set = { minCvss, updatedAt: now() };
      await db.insert(settings).values({ chatId, ...set }).onConflictDoUpdate({ target: settings.chatId, set }).run();
      await audit(chatId, userId, 'threshold', minCvss);
      await reply(`Alert threshold: CVSS ≥ ${minCvss.toFixed(1)}. (KEV entries without a score always alert.)`);
    },
  },
  patchstats: {
    description: 'Patch status summary (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      const s = await patchStats(chatId);
      await reply(
        `<b>Patch status</b>\n🔴 open ${s.open} · 👀 ack ${s.ack} · ✅ patched ${s.patched} · 🚫 not affected ${s.na}\n⏰ past CISA due date: ${s.overdue}`,
      );
    },
  },
  refresh: {
    description: 'Read the KEV feed now, once an hour (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      // once an hour for the whole bot: the feed is 2 MB and NVD is rate limited
      const first = await cache.add('fwp:refresh', 1, { ttl: 3600 }).catch(() => false); // store refused: fail closed
      if (!first) return reply('The feed was already read this hour. Please try later.');
      await tasks.enqueue('pollKev', {});
      await reply('KEV feed queued; new advisories are processed within a few minutes.');
    },
  },
};

export const bot = createBot({
  title: 'FW Patch Triage',
  commands,
  privacyLines: [
    'A per-chat firewall inventory: vendor, product, version and a label you choose. No IP addresses or host names.',
    'The status of each finding (open, acknowledged, patched, not affected) and who changed it last.',
    'The alert CVSS threshold of each chat.',
    'An audit trail of inventory and triage actions (who, what, when), deleted after 180 days.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'fwc:': async ({ rest, reply }) => {
      if (!CVE_RE.test(rest)) return reply('Invalid or expired button.');
      const a = await advisoryById(rest);
      await reply(a ? advisoryText(a) : 'That advisory is no longer listed.');
    },
    'fwd:': async ({ userId, chatId, rest, reply }) => {
      if (!(await isAdmin(userId))) return reply('Admins only.');
      if (!ASSET_ID_RE.test(rest) || !(await deleteAsset(chatId, userId, rest))) return reply('No such asset in this chat.');
      await reply(`Asset and its findings deleted: <code>${escapeHtml(rest)}</code>`);
    },
    'fws:': async ({ query, userId, chatId, rest, reply }) => {
      const parsed = parseStatusCallback(rest);
      if (!parsed) return reply('Invalid or expired button.');
      if (!(await isAdmin(userId))) return reply('Admins only.');
      const v = await setStatus(chatId, userId, parsed.findingId, parsed.status);
      if (!v) return reply('Invalid or expired button.');
      const text = findingLine(v);
      const markup = inlineKeyboard([triageButtons(v.finding.id)]);
      if (query.message?.message_id) {
        await api.editMessageText({ chat_id: chatId, message_id: query.message.message_id, text, parse_mode: 'HTML', reply_markup: markup });
      } else {
        await reply(text, { reply_markup: markup });
      }
    },
  },
});
