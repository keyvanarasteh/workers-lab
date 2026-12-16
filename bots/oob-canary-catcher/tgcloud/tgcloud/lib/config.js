import { api, cache, db, kv, tasks } from 'sdk';
import { desc, eq } from 'sdk/db';
import { oobAudit, oobHits, oobScopes, oobTokens } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  buildCallbackUrl, buildDecoy, CANARY_KINDS, findMatchingScope, isValidHttpsBase,
  isValidTokenId, makeTokenId, normalizeScopeEntry,
} from './scope.js';

const TOKEN_TTL_SEC = 7 * 86_400;
const MAX_HITS_PER_TOKEN = 200;
const nowSec = () => Math.floor(Date.now() / 1000);

/** Per-owner async mutex serializing concurrent mint, scope del, revoke, callback capture, and /forget. */
const ownerLocks = new Map();
async function withOwnerMutex(ownerId, fn) {
  const prev = ownerLocks.get(ownerId) ?? Promise.resolve();
  let release;
  const gate = new Promise((r) => { release = r; });
  const tail = prev.then(() => gate, () => gate);
  ownerLocks.set(ownerId, tail);
  await prev.catch(() => null);
  try {
    return await fn();
  } finally {
    release();
    if (ownerLocks.get(ownerId) === tail) ownerLocks.delete(ownerId);
  }
}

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

async function resolveCallbackUrl(tokenId) {
  const catcherUrl = await kv.get('oob:catcher_url');
  const appUrl = await kv.get('oob:app_url');
  let botUsername = await kv.get('oob:bot_username');
  if (!catcherUrl && !appUrl && !botUsername) {
    try {
      const me = await api.getMe();
      if (me?.username) {
        botUsername = String(me.username);
        await kv.set('oob:bot_username', botUsername);
      }
    } catch {
      botUsername = null;
    }
  }
  return buildCallbackUrl(tokenId, { catcherUrl, appUrl, botUsername });
}

export async function wipeUser(chatId) {
  await withOwnerMutex(chatId, async () => {
    const userTokens = await db.select().from(oobTokens).where(eq(oobTokens.chatId, chatId)).all();
    await db.delete(oobHits).where(eq(oobHits.chatId, chatId)).run();
    await db.delete(oobTokens).where(eq(oobTokens.chatId, chatId)).run();
    await db.delete(oobScopes).where(eq(oobScopes.chatId, chatId)).run();
    await db.delete(oobAudit).where(eq(oobAudit.actorId, chatId)).run();
    for (const tok of userTokens) {
      await cache.delete(`oob:hits:${tok.tokenId}`);
    }
  });
}

async function sendAlertFallback(payload) {
  const text =
    `<b>OOB Interaction Captured</b>\n` +
    `Token: <code>${escapeHtml(payload.tokenId)}</code> (${escapeHtml(payload.kind || 'oob_url')})\n` +
    `Scope: <code>${escapeHtml(payload.scopeTarget || '-')}</code>\n` +
    `Method: <code>${escapeHtml(payload.method || 'GET')}</code>\n` +
    `Source: <code>${escapeHtml(payload.sourceTag || 'lab-agent')}</code>`;

  await api.sendMessage({
    chat_id: payload.chatId,
    text,
    parse_mode: 'HTML',
    reply_markup: inlineKeyboard([
      [
        { text: 'Inspect', data: `oob:hit:${payload.hitId}` },
        { text: 'Revoke', data: `oob:revoke:${payload.tokenId}` },
      ],
    ]),
  });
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
        await withOwnerMutex(chatId, async () => {
          await db.insert(oobScopes).values({
            id, chatId, target: entry.target, kind: entry.kind, createdAt: nowSec(),
          }).onConflictDoUpdate({ target: oobScopes.id, set: { kind: entry.kind } }).run();
          await recordAudit(userId, 'scope_add', entry.target, entry.kind);
        });
        return reply(`Added to scope: <code>${escapeHtml(entry.target)}</code> (${entry.kind})`);
      }

      if (action === 'del' && parts[1]) {
        const entry = normalizeScopeEntry(parts[1]);
        if (!entry) throw new UserError('Invalid scope entry.');
        await withOwnerMutex(chatId, async () => {
          await db.delete(oobScopes).where(eq(oobScopes.id, `${chatId}:${entry.target}`)).run();
          await recordAudit(userId, 'scope_del', entry.target, 'removed');
        });
        return reply(`Removed from scope: <code>${escapeHtml(entry.target)}</code>`);
      }

      throw new UserError('Usage: /scope add &lt;domain|cidr&gt; | /scope del &lt;domain|cidr&gt; | /scope list');
    },
  },
  catcher: {
    description: 'Configure public HTTPS catcher URL (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const raw = args.trim();
      if (!raw) {
        const sample = await resolveCallbackUrl('sampletoken0001');
        return reply(`Active callback route template:\n<code>${escapeHtml(sample)}</code>`);
      }
      if (!isValidHttpsBase(raw)) {
        throw new UserError('Provide a reachable public https:// catcher base URL.');
      }
      const cleaned = raw.replace(/\/+$/, '');
      await kv.set('oob:catcher_url', cleaned);
      await recordAudit(userId, 'catcher_set', cleaned, 'configured');
      return reply(`Public OOB catcher base set to: <code>${escapeHtml(cleaned)}</code>`);
    },
  },
  mint: {
    description: 'Mint an in-scope OOB callback token (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      if (!parts[0]) throw new UserError('Usage: /mint &lt;target&gt; [label]');

      const norm = normalizeScopeEntry(parts[0]);
      if (!norm) throw new UserError('Invalid target domain, IPv4, or CIDR.');

      const tokenId = makeTokenId(16);
      const label = parts.slice(1).join(' ').slice(0, 60) || 'oob-probe';
      const callbackUrl = await resolveCallbackUrl(tokenId);
      const decoyValue = buildDecoy('oob_url', tokenId, callbackUrl);

      await withOwnerMutex(chatId, async () => {
        const scopes = await listScopes(chatId);
        if (!scopes.length) {
          await recordAudit(userId, 'mint_denied_empty_scope', parts[0], 'empty scope');
          throw new UserError('Scope allow-list is empty (fail-closed). Add a scope first.');
        }
        if (!findMatchingScope(norm.target, scopes)) {
          await recordAudit(userId, 'mint_denied_scope', parts[0], 'out of scope');
          throw new UserError(`Refused (fail-closed): ${parts[0]} is outside authorized scope.`);
        }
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
        try {
          await recordAudit(userId, 'mint_oob', norm.target, `token=${tokenId}`);
        } catch (err) {
          await db.delete(oobTokens).where(eq(oobTokens.tokenId, tokenId)).run();
          throw err;
        }
      });

      await reply(
        `<b>OOB Token Minted</b>\nToken: <code>${tokenId}</code>\nTarget: <code>${escapeHtml(norm.target)}</code>\nURL: <code>${escapeHtml(decoyValue)}</code>`,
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

      const norm = normalizeScopeEntry(parts[1]);
      if (!norm) throw new UserError('Invalid target domain, IPv4, or CIDR.');

      const tokenId = makeTokenId(16);
      const label = parts.slice(2).join(' ').slice(0, 60) || `${kind}-decoy`;
      const callbackUrl = await resolveCallbackUrl(tokenId);
      const decoyValue = buildDecoy(kind, tokenId, callbackUrl);

      await withOwnerMutex(chatId, async () => {
        const scopes = await listScopes(chatId);
        if (!scopes.length) {
          await recordAudit(userId, 'canary_denied_empty_scope', parts[1], `kind=${kind}`);
          throw new UserError('Scope allow-list is empty (fail-closed). Add a scope first.');
        }
        if (!findMatchingScope(norm.target, scopes)) {
          await recordAudit(userId, 'canary_denied_scope', parts[1], `kind=${kind}`);
          throw new UserError(`Refused (fail-closed): ${parts[1]} is outside authorized scope.`);
        }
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
        try {
          await recordAudit(userId, 'mint_canary', norm.target, `kind=${kind} token=${tokenId}`);
        } catch (err) {
          await db.delete(oobTokens).where(eq(oobTokens.tokenId, tokenId)).run();
          throw err;
        }
      });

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
      const found = await withOwnerMutex(chatId, async () => {
        const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, tokenId)).get();
        if (!tok || tok.chatId !== chatId) return false;
        await db.insert(oobTokens).values({ ...tok, active: 0 }).onConflictDoUpdate({ target: oobTokens.tokenId, set: { active: 0 } }).run();
        await recordAudit(userId, 'revoke_token', tokenId, 'manual');
        return true;
      });
      if (!found) return reply(`Token not found: <code>${escapeHtml(tokenId)}</code>`);
      return reply(`Token revoked: <code>${escapeHtml(tokenId)}</code>`);
    },
  },
  audit: {
    description: 'View recent audit log (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const list = await db.select().from(oobAudit).where(eq(oobAudit.actorId, userId)).orderBy(desc(oobAudit.createdAt)).limit(10).all();
      if (!list.length) return reply('Audit log is empty.');
      const lines = list.map((a) => `• <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.target)}</code> — ${escapeHtml(a.detail)}`);
      return reply(`<b>Recent Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
  simulate: {
    description: 'Record an authorized lab OOB hit (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const tokenId = (parts[0] || '').toLowerCase();
      if (!isValidTokenId(tokenId)) throw new UserError('Usage: /simulate &lt;token_id&gt; [method] [source]');
      const method = (parts[1] || 'GET').toUpperCase();
      const sourceTag = parts.slice(2).join(' ') || 'os-lab-vm';
      const { hitId } = await recordInteraction({
        tokenId,
        method,
        sourceTag,
        note: 'lab-trigger',
        actorId: userId,
        enforceOwner: true,
      });
      return reply(`Recorded lab hit <code>${escapeHtml(hitId.slice(0, 8))}</code> for token <code>${escapeHtml(tokenId)}</code>. Alert queued.`);
    },
  },
};

export async function recordInteraction({
  tokenId,
  method,
  sourceTag,
  note,
  actorId,
  enforceOwner = true,
  requestId = '',
}) {
  const cleanToken = String(tokenId || '').trim().toLowerCase();
  if (!isValidTokenId(cleanToken)) throw new UserError('Invalid token ID.');

  const initialTok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, cleanToken)).get();
  if (!initialTok || initialTok.active !== 1 || initialTok.expiresAt < nowSec()) {
    throw new UserError('Token inactive or not found.');
  }
  if (enforceOwner && actorId != null && initialTok.chatId !== actorId) {
    throw new UserError('Token belongs to another admin.');
  }

  const dedupKey = String(requestId || '').trim().slice(0, 64);

  const result = await withOwnerMutex(initialTok.chatId, async () => {
    const now = nowSec();
    const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, cleanToken)).get();
    if (!tok || tok.active !== 1 || tok.expiresAt < now) {
      throw new UserError('Token inactive or not found.');
    }
    if (enforceOwner && actorId != null && tok.chatId !== actorId) {
      throw new UserError('Token belongs to another admin.');
    }

    const scopes = await listScopes(tok.chatId);
    if (!findMatchingScope(tok.scopeTarget, scopes)) {
      throw new UserError('Target out of scope (fail-closed).');
    }

    if (dedupKey) {
      const priorHits = await db.select().from(oobHits).where(eq(oobHits.tokenId, cleanToken)).all();
      const dup = priorHits.find((h) => h.dedupKey === dedupKey);
      if (dup) {
        return {
          hitId: dup.id,
          shouldAlert: dup.alerted === 0,
          payload: {
            chatId: tok.chatId,
            hitId: dup.id,
            tokenId: cleanToken,
            kind: tok.kind,
            scopeTarget: tok.scopeTarget,
            method: dup.method,
            sourceTag: dup.sourceTag,
          },
        };
      }
    }

    const hitCounterKey = `oob:hits:${cleanToken}`;
    const currentTotal = await db.$count(oobHits, eq(oobHits.tokenId, cleanToken));
    if (currentTotal >= MAX_HITS_PER_TOKEN) {
      throw new UserError('Token hit quota reached.');
    }
    const atomicCount = await cache.incr(hitCounterKey, 1, { ttl: TOKEN_TTL_SEC });
    if (atomicCount > MAX_HITS_PER_TOKEN) {
      await cache.incr(hitCounterKey, -1, { ttl: TOKEN_TTL_SEC });
      throw new UserError('Token hit quota reached.');
    }

    const hitId = makeTokenId(16);
    const cleanMethod = String(method || 'GET').slice(0, 12).toUpperCase();
    const cleanSource = String(sourceTag || 'lab-agent').slice(0, 80);

    await db.insert(oobHits).values({
      id: hitId,
      tokenId: cleanToken,
      chatId: tok.chatId,
      method: cleanMethod,
      sourceTag: cleanSource,
      note: String(note || '').slice(0, 200),
      createdAt: now,
      dedupKey,
      alerted: 0,
    }).run();

    try {
      await recordAudit(tok.chatId, 'oob_hit', tok.scopeTarget, `token=${cleanToken} hit=${hitId}`);
    } catch (err) {
      await db.delete(oobHits).where(eq(oobHits.id, hitId)).run();
      await cache.incr(hitCounterKey, -1, { ttl: TOKEN_TTL_SEC });
      throw err;
    }

    return {
      hitId,
      shouldAlert: true,
      payload: {
        chatId: tok.chatId,
        hitId,
        tokenId: cleanToken,
        kind: tok.kind,
        scopeTarget: tok.scopeTarget,
        method: cleanMethod,
        sourceTag: cleanSource,
      },
    };
  });

  if (result.shouldAlert) {
    try {
      await tasks.enqueue('notifyHit', result.payload);
    } catch {
      try {
        await sendAlertFallback(result.payload);
        const row = await db.select().from(oobHits).where(eq(oobHits.id, result.hitId)).get();
        if (row) {
          await db.insert(oobHits).values({ ...row, alerted: 1 }).onConflictDoUpdate({ target: oobHits.id, set: { alerted: 1 } }).run();
        }
      } catch {
        // Alert remains alerted=0 for retry
      }
    }
  }

  return { hitId: result.hitId };
}

/** Public unauthenticated deep-link callback catcher (`/start oob_<tokenId>`). */
async function onStartCanary(msg) {
  const text = String(msg?.text ?? '').trim();
  const m = /^\/start(?:@[A-Za-z0-9_]+)?\s+oob_([a-z0-9]{10,32})$/i.exec(text);
  if (!m) return;
  const tokenId = m[1].toLowerCase();
  try {
    await recordInteraction({
      tokenId,
      method: 'START',
      sourceTag: 'tg-deeplink',
      note: '',
      actorId: null,
      enforceOwner: false,
      requestId: msg?.message_id ? `msg:${msg.message_id}` : '',
    });
  } catch {
    // Fail-closed: never disclose token validity to unauthenticated callers
  }
}

export const bot = createBot({
  title: 'OOB Canary Catcher',
  commands,
  onMessage: onStartCanary,
  privacyLines: [
    'Stores only authorized scope entries, minted OOB/canary tokens, minimized interaction metadata, and audit logs (7d retention).',
  ],
  forgetHooks: [wipeUser],
  callbacks: {
    'oob:hit:': async ({ userId, chatId, rest, reply }) => {
      await requireAdmin(userId);
      assertPrivateChat(userId, chatId);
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
      assertPrivateChat(userId, chatId);
      if (!isValidTokenId(rest)) return reply('Invalid token.');
      const ok = await withOwnerMutex(chatId, async () => {
        const tok = await db.select().from(oobTokens).where(eq(oobTokens.tokenId, rest)).get();
        if (!tok || tok.chatId !== chatId) return false;
        await db.insert(oobTokens).values({ ...tok, active: 0 }).onConflictDoUpdate({ target: oobTokens.tokenId, set: { active: 0 } }).run();
        await recordAudit(userId, 'revoke_token', rest, 'callback');
        return true;
      });
      if (!ok) return reply('Token not found.');
      await reply(`Token revoked: <code>${escapeHtml(rest)}</code>`);
    },
  },
});
