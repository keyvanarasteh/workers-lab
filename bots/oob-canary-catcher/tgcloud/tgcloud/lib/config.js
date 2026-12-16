import { db, tasks } from 'sdk';
import { desc, eq } from 'sdk/db';
import { oobAudit, oobHits, oobScopes, oobTokens } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { buildDecoy, CANARY_KINDS, isTargetInScope, isValidTokenId, makeTokenId, normalizeScopeEntry } from './scope.js';

const TOKEN_TTL_SEC = 7 * 86_400;
const MAX_HITS_PER_TOKEN = 200;
const nowSec = () => Math.floor(Date.now() / 1000);

function assertPrivateChat(userId, chatId) {
  if (chatId !== userId) {
    throw new UserError('Run sensitive OOB commands in a private chat with the bot.');
  }
}

export async function listScopes(chatId) {
  const rows = await db.select().from(oobScopes).where(eq(oobScopes.chatId, chatId)).all();
  return rows.map((r) => r.target);
}

export async function recordAudit(actorId, action, target, detail) {
  await db.insert(oobAudit).values({
    id: makeTokenId(16),
    actorId,
    action,
    target: String(target || '').slice(0, 120),
    detail: String(detail || '').slice(0, 200),
    createdAt: nowSec(),
  }).run();
}

export async function wipeUser(chatId) {
  await db.delete(oobHits).where(eq(oobHits.chatId, chatId)).run();
  await db.delete(oobTokens).where(eq(oobTokens.chatId, chatId)).run();
  await db.delete(oobScopes).where(eq(oobScopes.chatId, chatId)).run();
  await db.delete(oobAudit).where(eq(oobAudit.actorId, chatId)).run();
}

export const commands = {
  scope: {
    description: 'Manage authorized scope (add/del/list, admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const action = (parts[0] || 'list').toLowerCase();

      if (action === 'list') {
        const scopes = await listScopes(chatId);
        if (!scopes.length) return reply('Scope allow-list is empty (fail-closed). Add one with /scope add &lt;domain|cidr&gt;.');
        return reply(`<b>Authorized Scope</b>\n\n${scopes.map((s) => `• <code>${escapeHtml(s)}</code>`).join('\n')}`);
      }

      if (action === 'add' && parts[1]) {
        const entry = normalizeScopeEntry(parts[1]);
        if (!entry) throw new UserError('Invalid domain, IPv4, or IPv4 CIDR.');
        const id = `${chatId}:${entry.target}`;
        await db.insert(oobScopes).values({
          id, chatId, target: entry.target, kind: entry.kind, createdAt: nowSec(),
        }).onConflictDoUpdate({ target: oobScopes.id, set: { kind: entry.kind } }).run();
        await recordAudit(userId, 'scope_add', entry.target, entry.kind);
        return reply(`Added to scope: <code>${escapeHtml(entry.target)}</code> (${entry.kind})`);
      }

      if (action === 'del' && parts[1]) {
        const entry = normalizeScopeEntry(parts[1]);
        if (!entry) throw new UserError('Invalid scope entry.');
        await db.delete(oobScopes).where(eq(oobScopes.id, `${chatId}:${entry.target}`)).run();
        await recordAudit(userId, 'scope_del', entry.target, 'removed');
        return reply(`Removed from scope: <code>${escapeHtml(entry.target)}</code>`);
      }

      throw new UserError('Usage: /scope add &lt;domain|cidr&gt; | /scope del &lt;domain|cidr&gt; | /scope list');
    },
  },
  mint: {
    description: 'Mint an in-scope OOB callback token (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      if (!parts[0]) throw new UserError('Usage: /mint &lt;target&gt; [label]');
      const scopes = await listScopes(chatId);
      if (!scopes.length) {
        await recordAudit(userId, 'mint_denied_empty_scope', parts[0], 'empty scope');
        throw new UserError('Scope allow-list is empty (fail-closed). Add a scope first.');
      }

      const norm = normalizeScopeEntry(parts[0]);
      if (!norm || !isTargetInScope(norm.target, scopes)) {
        await recordAudit(userId, 'mint_denied_scope', parts[0], 'out of scope');
        throw new UserError(`Refused (fail-closed): ${parts[0]} is outside authorized scope.`);
      }

      const tokenId = makeTokenId(16);
      const label = parts.slice(1).join(' ').slice(0, 60) || 'oob-probe';
      const decoyValue = buildDecoy('oob_url', tokenId);
      const now = nowSec();

      await db.insert(oobTokens).values({
        tokenId,
        chatId,
        kind: 'oob_url',
        label,
        scopeTarget: norm.target,
        decoyValue,
        active: 1,
        hitCount: 0,
        createdAt: now,
        expiresAt: now + TOKEN_TTL_SEC,
      }).run();
      await recordAudit(userId, 'mint_oob', norm.target, `token=${tokenId}`);

      await reply(
        `<b>OOB Token Minted</b>\nToken: <code>${tokenId}</code>\nTarget: <code>${escapeHtml(norm.target)}</code>\nDecoy: <code>${escapeHtml(decoyValue)}</code>`,
        { reply_markup: inlineKeyboard([[{ text: 'Revoke', data: `oob:revoke:${tokenId}` }]]) },
      );
    },
  },
  canary: {
    description: 'Generate a decoy canary honeytoken (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const kind = (parts[0] || '').toLowerCase();
      if (!parts[1] || !CANARY_KINDS.includes(kind)) {
        throw new UserError('Usage: /canary &lt;api_key|aws_canary|webhook_token&gt; &lt;target&gt; [label]');
      }
      const scopes = await listScopes(chatId);
      if (!scopes.length) {
        await recordAudit(userId, 'mint_denied_empty_scope', parts[0], 'empty scope');
        throw new UserError('Scope allow-list is empty (fail-closed). Add a scope first.');
      }

      const norm = normalizeScopeEntry(parts[1]);
      if (!norm || !isTargetInScope(norm.target, scopes)) {
        await recordAudit(userId, 'canary_denied_scope', parts[1], `kind=${kind}`);
        throw new UserError(`Refused (fail-closed): ${parts[1]} is outside authorized scope.`);
      }

      const tokenId = makeTokenId(16);
      const label = parts.slice(2).join(' ').slice(0, 60) || `${kind}-decoy`;
      const decoyValue = buildDecoy(kind, tokenId);
      const now = nowSec();

      await db.insert(oobTokens).values({
        tokenId,
        chatId,
        kind,
        label,
        scopeTarget: norm.target,
        decoyValue,
        active: 1,
        hitCount: 0,
        createdAt: now,
        expiresAt: now + TOKEN_TTL_SEC,
      }).run();
      await recordAudit(userId, 'mint_canary', norm.target, `kind=${kind} token=${tokenId}`);

      await reply(
        `<b>Canary Honeytoken Minted</b>\nType: <code>${kind}</code>\nToken: <code>${tokenId}</code>\nTarget: <code>${escapeHtml(norm.target)}</code>\nDecoy: <code>${escapeHtml(decoyValue)}</code>`,
        { reply_markup: inlineKeyboard([[{ text: 'Revoke', data: `oob:revoke:${tokenId}` }]]) },
      );
    },
  },
  hits: {
    description: 'List captured OOB interactions (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const filterToken = String(args || '').trim().toLowerCase();
      let list = await db.select().from(oobHits).where(eq(oobHits.chatId, chatId)).orderBy(desc(oobHits.createdAt)).limit(30).all();
      if (filterToken && isValidTokenId(filterToken)) {
        list = list.filter((h) => h.tokenId === filterToken);
      }
      list = list.slice(0, 8);
      if (!list.length) return reply('No OOB interactions captured yet.');
      const lines = list.map((h) => `• <code>${escapeHtml(h.tokenId.slice(0, 8))}</code> ${escapeHtml(h.method)} — ${escapeHtml(h.sourceTag)}`);
      const kb = list.slice(0, 5).map((h) => [
        { text: `Inspect ${h.id.slice(0, 6)}`, data: `oob:hit:${h.id}` },
        { text: `Revoke ${h.tokenId.slice(0, 6)}`, data: `oob:revoke:${h.tokenId}` },
      ]);
      await reply(`<b>Recent OOB Interactions</b>\n\n${lines.join('\n')}`, { reply_markup: inlineKeyboard(kb) });
    },
  },
  revoke: {
    description: 'Revoke a token or canary (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const tokenId = args.trim().toLowerCase();
      if (!isValidTokenId(tokenId)) throw new UserError('Usage: /revoke &lt;token_id&gt;');
      const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, tokenId)).get();
      if (!tok || tok.chatId !== chatId) return reply(`Token not found: <code>${escapeHtml(tokenId)}</code>`);
      await db.insert(oobTokens).values({ ...tok, active: 0 }).onConflictDoUpdate({ target: oobTokens.tokenId, set: { active: 0 } }).run();
      await recordAudit(userId, 'revoke_token', tokenId, 'manual');
      return reply(`Token revoked: <code>${escapeHtml(tokenId)}</code>`);
    },
  },
  audit: {
    description: 'View recent audit log (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const list = await db.select().from(oobAudit).where(eq(oobAudit.actorId, userId)).orderBy(desc(oobAudit.createdAt)).limit(10).all();
      if (!list.length) return reply('Audit log is empty.');
      const lines = list.map((a) => `• <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.target)}</code> — ${escapeHtml(a.detail)}`);
      return reply(`<b>Recent Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
  simulate: {
    description: 'Record an authorized lab OOB hit (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const tokenId = (parts[0] || '').toLowerCase();
      if (!isValidTokenId(tokenId)) throw new UserError('Usage: /simulate &lt;token_id&gt; [method] [source]');
      const method = (parts[1] || 'GET').toUpperCase();
      const sourceTag = parts.slice(2).join(' ') || 'os-lab-vm';
      const { hitId } = await recordInteraction({ tokenId, method, sourceTag, note: 'lab-trigger', actorId: userId });
      return reply(`Recorded lab hit <code>${escapeHtml(hitId.slice(0, 8))}</code> for token <code>${escapeHtml(tokenId)}</code>. Alert queued.`);
    },
  },
};

export async function recordInteraction({ tokenId, method, sourceTag, note, actorId }) {
  if (!isValidTokenId(tokenId)) throw new UserError('Invalid token ID.');
  const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, tokenId)).get();
  if (!tok || tok.active !== 1 || tok.expiresAt < nowSec()) throw new UserError('Token inactive or not found.');
  if (actorId != null && tok.chatId !== actorId) throw new UserError('Token belongs to another admin.');
  if (tok.hitCount >= MAX_HITS_PER_TOKEN) throw new UserError('Token hit quota reached.');

  const scopes = await listScopes(tok.chatId);
  if (!isTargetInScope(tok.scopeTarget, scopes)) {
    await recordAudit(actorId ?? tok.chatId, 'oob_hit_refused_scope', tok.scopeTarget, `token=${tokenId}`);
    throw new UserError('Target out of scope (fail-closed).');
  }

  const hitId = makeTokenId(16);
  const now = nowSec();
  await db.insert(oobHits).values({
    id: hitId,
    tokenId,
    chatId: tok.chatId,
    method: String(method || 'GET').slice(0, 12).toUpperCase(),
    sourceTag: String(sourceTag || 'lab-agent').slice(0, 80),
    note: String(note || '').slice(0, 200),
    createdAt: now,
  }).run();
  await db.insert(oobTokens).values({ ...tok, hitCount: tok.hitCount + 1 }).onConflictDoUpdate({
    target: oobTokens.tokenId,
    set: { hitCount: tok.hitCount + 1 },
  }).run();
  await recordAudit(actorId ?? tok.chatId, 'oob_hit', tok.scopeTarget, `token=${tokenId} hit=${hitId}`);
  await tasks.enqueue('notifyHit', {
    chatId: tok.chatId,
    hitId,
    tokenId,
    kind: tok.kind,
    scopeTarget: tok.scopeTarget,
    method: String(method || 'GET').slice(0, 12).toUpperCase(),
    sourceTag: String(sourceTag || 'lab-agent').slice(0, 80),
  });
  return { hitId };
}

export const bot = createBot({
  title: 'OOB Canary Catcher',
  commands,
  privacyLines: [
    'Stores only authorized scope entries, minted OOB/canary tokens, minimized interaction metadata (7d), and audit logs.',
  ],
  forgetHooks: [wipeUser],
  callbacks: {
    'oob:hit:': async ({ userId, chatId, rest, reply }) => {
      await requireAdmin(userId);
      const hit = await db.select().from(oobHits).where(eq(oobHits.id, rest)).get();
      if (!hit || hit.chatId !== chatId) return reply('Interaction record not found.');
      await reply(
        `<b>Hit ${escapeHtml(hit.id.slice(0, 8))}</b>\n` +
        `Token: <code>${escapeHtml(hit.tokenId)}</code>\n` +
        `Method: <code>${escapeHtml(hit.method)}</code>\n` +
        `Source: <code>${escapeHtml(hit.sourceTag)}</code>\n` +
        (hit.note ? `Note: <code>${escapeHtml(hit.note)}</code>` : ''),
      );
    },
    'oob:revoke:': async ({ userId, chatId, rest, reply }) => {
      await requireAdmin(userId);
      if (!isValidTokenId(rest)) return reply('Invalid token.');
      const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, rest)).get();
      if (!tok || tok.chatId !== chatId) return reply('Token not found.');
      await db.insert(oobTokens).values({ ...tok, active: 0 }).onConflictDoUpdate({ target: oobTokens.tokenId, set: { active: 0 } }).run();
      await recordAudit(userId, 'revoke_token', rest, 'callback');
      await reply(`Token revoked: <code>${escapeHtml(rest)}</code>`);
    },
  },
});
