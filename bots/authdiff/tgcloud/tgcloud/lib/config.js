import { api } from 'sdk';
import { isAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { rateLimit } from './engine/ratelimit.js';
import { validateRawBatch, normalizeScopeEntry } from './batch.js';
import { compareText, fixText } from './compare.js';
import { diff } from './diff.js';
import {
  addScope, audit, deleteRun, forgetAdmin, getFinding, getRun, listAudit, listFindings, listRuns, listScope, previousRun,
  removeScope, saveRun, setTriage,
} from './store.js';
import { findingText, matrixText, runLine, summaryText } from './views.js';

const RUN_ID_RE = /^[a-f0-9]{12}$/;
const TRIAGE_CODES = { c: 'confirmed', f: 'false_positive', p: 'public' };
export const INGESTS_PER_HOUR = 10;

const ROE = [
  '<b>AuthDiff — Rules of Engagement</b>',
  '• Scope: only os-lab targets you own, listed with /scope.',
  '• The bot never sends a request to a target; active testing runs only through the local agent in your own VM.',
  '• The bot receives summaries only (status, length, key names, SHA-256); never bodies, values or tokens.',
  '• Findings are visible to admins only, in private chat; /forget deletes everything, records expire after 30 days.',
].join('\n');

/** Validate, diff, store, audit: used by the Mini App upload (Telegram Serverless has no secret for a signed route). */
export async function processBatch(adminId, raw, source) {
  const scope = await listScope();
  const v = validateRawBatch(raw, scope);
  if (!v.ok) {
    await audit(adminId, 'ingest', v.target ?? null, v.code);
    return { ok: false, code: v.code, message: v.message };
  }
  const result = diff(v.batch);
  const runId = await saveRun(adminId, v.batch, v.targetHosts, result, source);
  await audit(adminId, 'ingest', v.targetHost, 'ok');
  return { ok: true, runId, counts: result.counts };
}

/** One message per accepted batch, to the admin who sent it. */
export async function notifyRun(adminId, runId) {
  const run = await getRun(adminId, runId);
  if (!run) return;
  const findings = await listFindings(adminId, runId);
  await api.sendMessage({ chat_id: adminId, text: summaryText(run, findings), parse_mode: 'HTML', reply_markup: inlineKeyboard(runButtons(run)) });
}

function runButtons(run) {
  return [
    [{ text: '🗺 Matrix', data: `ad:m:${run.id}` }],
    [{ text: '🔥 Critical', data: `ad:c:${run.id}` }, { text: '🗑 Delete', data: `ad:d:${run.id}` }],
    [{ text: '🔁 Retest vs previous run', data: `ad:r:${run.id}` }],
  ];
}

const triageButtons = (id) => [
  [
    { text: '✅ Confirm', data: `ad:t:${id}:c` },
    { text: '🚫 False positive', data: `ad:t:${id}:f` },
    { text: '🌐 Public', data: `ad:t:${id}:p` },
  ],
  [{ text: '🛠 How to fix?', data: `ad:x:${id}` }],
];

const NEED_TWO = 'A retest needs at least two runs. After the fix, upload the new batch in the Mini App.';

async function compareCommand({ userId, args, reply }) {
  const ids = args.trim().split(/\s+/).filter(Boolean);
  let pair;
  if (ids.length === 0) {
    const latest = await listRuns(userId, 2);
    if (latest.length < 2) return reply(NEED_TWO);
    pair = [latest[1], latest[0]];
  } else if (ids.length === 2 && ids.every((id) => RUN_ID_RE.test(id))) {
    const [x, y] = await Promise.all(ids.map((id) => getRun(userId, id)));
    if (!x || !y) return reply('Run not found.');
    pair = x.createdAt <= y.createdAt ? [x, y] : [y, x];
  } else {
    return reply('Usage: <code>/compare</code> (latest two runs) or <code>/compare &lt;run_id&gt; &lt;run_id&gt;</code>');
  }
  await audit(userId, 'compare', `${pair[0].id}>${pair[1].id}`, 'ok');
  return reply(compareText(pair[0], pair[1]));
}

/** Admins only, and only in their private chat: findings must never reach a group. */
function adminCommand(run) {
  return async (ctx) => {
    if (!(await isAdmin(ctx.userId))) return ctx.reply('Admins only.');
    if (ctx.message.chat.type !== 'private') return ctx.reply('AuthDiff findings are private: use this command in your private chat with the bot.');
    return run(ctx);
  };
}

async function scope({ userId, args, reply }) {
  const [sub, raw] = args.trim().split(/\s+/, 2);
  if (sub === 'list' || !sub) {
    const hosts = await listScope();
    return reply(hosts.length ? `<b>Scope</b>\n${hosts.map((h) => `• <code>${escapeHtml(h)}</code>`).join('\n')}` : 'Scope is EMPTY: every analysis is refused (fail-closed).');
  }
  if ((sub !== 'add' && sub !== 'remove') || !raw) return reply('Usage: <code>/scope add host[:port]</code> · <code>/scope list</code> · <code>/scope remove host[:port]</code>');
  const host = normalizeScopeEntry(raw);
  if (!host) {
    await audit(userId, `scope_${sub}`, raw.slice(0, 100), 'BAD_SCOPE');
    return reply('Invalid scope entry. Examples: <code>192.168.56.10:3000</code>, <code>juice.lab.local</code>, <code>*.lab.local</code>');
  }
  if (sub === 'add') {
    await addScope(host, userId);
    await audit(userId, 'scope_add', host, 'ok');
    return reply(`Added to scope: <code>${escapeHtml(host)}</code>`);
  }
  const removed = await removeScope(host);
  await audit(userId, 'scope_remove', host, removed ? 'ok' : 'NOT_FOUND');
  return reply(`${removed ? 'Removed from scope' : 'Not in scope'}: <code>${escapeHtml(host)}</code>`);
}

async function showMatrix(userId, runId, reply) {
  const run = RUN_ID_RE.test(runId) ? await getRun(userId, runId) : null;
  if (!run) return reply('Run not found.');
  return reply(matrixText(run), { reply_markup: inlineKeyboard(runButtons(run)) });
}

export const commands = {
  roe: { description: 'Rules of engagement', run: adminCommand(({ reply }) => reply(ROE)) },
  scope: { description: 'Scope: add / list / remove', run: adminCommand(scope) },
  runs: {
    description: 'Latest runs',
    run: adminCommand(async ({ userId, reply }) => {
      const runs = await listRuns(userId, 10);
      if (!runs.length) return reply('No runs yet. Upload a batch in the Mini App.');
      return reply(`<b>Latest runs</b>\n${runs.map(runLine).join('\n')}`, {
        reply_markup: inlineKeyboard(runs.slice(0, 5).map((r) => [{ text: `🗺 ${r.id}`, data: `ad:m:${r.id}` }])),
      });
    }),
  },
  matrix: {
    description: 'Role × endpoint matrix',
    run: adminCommand(({ userId, args, reply }) => (args.trim() ? showMatrix(userId, args.trim(), reply) : reply('Usage: <code>/matrix &lt;run_id&gt;</code>'))),
  },
  finding: {
    description: 'One finding card',
    run: adminCommand(async ({ userId, args, reply }) => {
      const f = /^[a-f0-9]{12}$/.test(args.trim()) ? await getFinding(userId, args.trim()) : null;
      if (!f) return reply('Finding not found. Usage: <code>/finding &lt;id&gt;</code>');
      return reply(findingText(f), { reply_markup: inlineKeyboard(triageButtons(f.id)) });
    }),
  },
  compare: { description: 'Retest: compare two runs', run: adminCommand(compareCommand) },
  fix: {
    description: 'Fix advice for one finding',
    run: adminCommand(async ({ userId, args, reply }) => {
      const f = /^[a-f0-9]{12}$/.test(args.trim()) ? await getFinding(userId, args.trim()) : null;
      if (!f) return reply('Finding not found. Usage: <code>/fix &lt;id&gt;</code>');
      return reply(fixText(f));
    }),
  },
  logs: {
    description: 'Audit log',
    run: adminCommand(async ({ userId, reply }) => {
      const rows = await listAudit(userId, 15);
      if (!rows.length) return reply('The audit log is empty.');
      return reply(`<b>Audit log</b> (last 15)\n${rows.map((a) => {
        const at = new Date(a.createdAt * 1000).toISOString().slice(5, 16).replace('T', ' ');
        return `${at} · ${escapeHtml(a.action)} · ${escapeHtml(a.target ?? '-')} · <b>${escapeHtml(a.result)}</b>`;
      }).join('\n')}`);
    }),
  },
};

const callbacks = {
  'ad:': async ({ query, userId, rest, reply }) => {
    if (!(await isAdmin(userId))) return undefined;
    if (query.message?.chat.type !== 'private') return undefined;
    const [kind, id, extra] = rest.split(':');
    if (kind === 'm' && id) return showMatrix(userId, id, reply);
    if (kind === 'c' && id && RUN_ID_RE.test(id)) {
      const high = (await listFindings(userId, id)).filter((f) => f.severity === 'high');
      if (!high.length) return reply('No high-severity findings in this run.');
      for (const f of high.slice(0, 5)) await reply(findingText(f), { reply_markup: inlineKeyboard(triageButtons(f.id)) });
      if (high.length > 5) await reply(`… and ${high.length - 5} more high findings: <code>/matrix ${escapeHtml(id)}</code>`);
      return undefined;
    }
    if (kind === 'x' && id && /^[a-f0-9]{12}$/.test(id)) {
      const f = await getFinding(userId, id);
      return reply(f ? fixText(f) : 'Finding not found.');
    }
    if (kind === 'r' && id && RUN_ID_RE.test(id)) {
      const run = await getRun(userId, id);
      if (!run) return reply('Run not found.');
      const prev = await previousRun(userId, run);
      if (!prev) return reply(NEED_TWO);
      await audit(userId, 'compare', `${prev.id}>${run.id}`, 'ok');
      return reply(compareText(prev, run));
    }
    if (kind === 'd' && id && RUN_ID_RE.test(id)) {
      return reply('Delete this run and its findings?', { reply_markup: inlineKeyboard([[{ text: 'Yes, delete', data: `ad:dy:${id}` }]]) });
    }
    if (kind === 'dy' && id && RUN_ID_RE.test(id)) {
      const ok = await deleteRun(userId, id);
      await audit(userId, 'delete_run', id, ok ? 'ok' : 'NOT_FOUND');
      return reply(ok ? 'Run deleted.' : 'Run not found.');
    }
    if (kind === 't' && id && extra && Object.hasOwn(TRIAGE_CODES, extra)) {
      const state = TRIAGE_CODES[extra];
      const ok = await setTriage(userId, id, state);
      await audit(userId, 'triage', `#${id}`, ok ? state : 'NOT_FOUND');
      return reply(ok ? `Saved: ${state}` : 'Finding not found.');
    }
    return undefined;
  },
};

export const bot = createBot({
  title: 'AuthDiff — cross-role authorization tester',
  commands,
  callbacks,
  privacyLines: [
    'Admins only: the scope list, run summaries (status, length, key names, SHA-256 hashes), findings and the audit log.',
    'No response bodies, values or tokens are ever received or stored.',
    'Everything is deleted after 30 days, or at once with /forget.',
  ],
  forgetHooks: [(userId) => forgetAdmin(userId)],
});

export { rateLimit };
