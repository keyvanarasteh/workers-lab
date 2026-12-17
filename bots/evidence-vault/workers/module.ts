/**
 * Evidence Vault (WPT-08): seals authorized pentest evidence with SHA-256, keeps a hash-chained chain of
 * custody in D1, moves custody only with the recipient's approval, hands out short-lived HMAC-signed reviewer
 * links and writes every action — refused ones too — to an append-only audit log.
 *
 * Passive by design: the vault never connects to a target. A target is only a label that must sit inside the
 * engagement's scope allow-list, and an empty scope refuses everything (fail closed).
 */
import {
  clearConversation, defineEndpoint, defineModule, envOf, escapeHtml, HttpError, isGlobalAdmin, list, log, nowSec,
  rateLimit, setConversation, sha256Hex, UserError,
  type AppContext, type BotContext, type CommandHandler, type ConversationState, type EndpointContext, type Env, type Message,
  type ParsedCommand, type TaskContext, type TaskMessage,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  CHAIN_KEYED, CHAIN_META, matchScope, newId, nextLink, parseCode, parseLabel, parseScopeEntry, parseSha256, parseTarget,
  sha256Bytes, signLink, verifyChain, verifyLinkSig, type ChainSeal, type CustodyLink,
} from './vault';

export interface VaultEnv {
  /** secret: HMAC key of the reviewer links. Unset = /share and the review route are closed. */
  VAULT_LINK_SECRET?: string;
  /** how long evidence, custody and audit rows are kept; default 90 days */
  RETENTION_DAYS?: string;
}

const MODULE = 'evidence-vault';
const MAX_BLOB = 5 * 1024 * 1024;
const BLOB_PREFIX = 'ev:blob:';
const RATE_LIMIT = 20;
const RATE_WINDOW_SEC = 600;
const TRANSFER_TTL_SEC = 86_400;
const LINK_MAX_USES = 3;

export interface Item {
  id: string;
  code: string;
  target: string;
  label: string;
  sha256: string;
  size: number | null;
  has_blob: number;
  holder: number;
  created_by: number;
  created_at: number;
  /** how the custody chain is bound: 1 legacy, 2 with item metadata, 3 keyed (see ChainSeal) */
  chain_v: number;
}

/** A refusal already written to the audit log, so the command guard does not log it a second time. */
export class AuditedRefusal extends UserError {}

const linkKey = (env: Env) => envOf<VaultEnv>({ env }).VAULT_LINK_SECRET || undefined;

/** What this item's chain links are bound to; the key never leaves the Worker's secrets. */
export const chainSeal = (env: Env, item: Item): ChainSeal => ({
  v: item.chain_v ?? 1, sha256: item.sha256, code: item.code, target: item.target, label: item.label, key: linkKey(env),
});

export const retentionSec = (env: Env) => {
  const days = Number(envOf<VaultEnv>({ env }).RETENTION_DAYS ?? 90);
  return (Number.isInteger(days) && days >= 1 && days <= 365 ? days : 90) * 86_400;
};

// ── data access ─────────────────────────────────────────────────────────────────────────────────────────────

/** Append-only: one row per action, refused attempts included (pentest rule 5). */
export async function audit(
  db: D1Database, actor: number, action: string, outcome: string, evidenceId: string | null = null, target: string | null = null,
): Promise<void> {
  await db.prepare('INSERT INTO ev_audit (actor, action, evidence_id, target, outcome, at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actor, action, evidenceId, target, outcome, nowSec()).run();
}

export async function requireEngagement(db: D1Database, code: string): Promise<void> {
  const row = await db.prepare('SELECT code FROM ev_engagements WHERE code = ?').bind(code).first();
  if (!row) throw new UserError(`No such engagement: ${code}`);
}

export async function scopeOf(db: D1Database, code: string): Promise<string[]> {
  const { results } = await db.prepare('SELECT target FROM ev_scope WHERE code = ? ORDER BY target').bind(code).all<{ target: string }>();
  return results.map((r) => r.target);
}

export async function getItem(db: D1Database, id: string): Promise<Item> {
  const clean = id.trim().toLowerCase();
  const row = /^[0-9a-f]{12}$/.test(clean)
    ? await db.prepare('SELECT * FROM ev_items WHERE id = ?').bind(clean).first<Item>()
    : null;
  if (!row) throw new UserError(`Evidence not found: ${escapeHtml(id.slice(0, 32))}`);
  return row;
}

export async function chainOf(db: D1Database, id: string): Promise<CustodyLink[]> {
  const { results } = await db.prepare('SELECT * FROM ev_custody WHERE evidence_id = ? ORDER BY seq').bind(id).all<CustodyLink>();
  return results;
}

/** INSERT of one custody link that only happens when `guard` (SQL) holds: used inside atomic batches. */
const insertLinkWhere = (db: D1Database, l: CustodyLink, guard: string, ...guardBinds: unknown[]) => db.prepare(
  `INSERT INTO ev_custody (evidence_id, seq, action, actor, holder, at, prev_hash, hash) SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ${guard}`,
).bind(l.evidence_id, l.seq, l.action, l.actor, l.holder, l.at, l.prev_hash, l.hash, ...guardBinds);

/** Same for an audit row. */
const auditWhere = (
  db: D1Database, actor: number, action: string, outcome: string, evidenceId: string, target: string, guard: string, ...guardBinds: unknown[]
) => db.prepare(`INSERT INTO ev_audit (actor, action, evidence_id, target, outcome, at) SELECT ?, ?, ?, ?, ?, ? WHERE ${guard}`)
  .bind(actor, action, evidenceId, target, outcome, nowSec(), ...guardBinds);

/**
 * Scope first: the engagement must exist and the target must be inside its allow-list. Every refusal is audited
 * with the target, then shown to the admin. Returns the scope entry that allowed the target: the seal is later
 * written only while that very entry still exists.
 */
export async function checkScope(c: AppContext, code: string, target: string, action: string): Promise<string> {
  const db = c.env.DB;
  const actor = c.userId ?? 0;
  if (!(await db.prepare('SELECT code FROM ev_engagements WHERE code = ?').bind(code).first())) {
    await audit(db, actor, action, 'refused_no_engagement', null, target);
    throw new AuditedRefusal(`No such engagement: ${code}`);
  }
  const scope = await scopeOf(db, code);
  const entry = matchScope(target, scope);
  if (entry) return entry;
  const outcome = scope.length ? 'refused_out_of_scope' : 'refused_empty_scope';
  await audit(db, actor, action, outcome, null, target);
  throw new AuditedRefusal(scope.length
    ? c.t('ev_refused_out_of_scope', { target: escapeHtml(target), code })
    : c.t('ev_refused_empty_scope', { code }));
}

interface SealInput {
  code: string; target: string; label: string; sha256: string; size: number | null; hasBlob: boolean; id?: string;
  /** the scope entry checkScope matched */
  scopeEntry: string;
  /** when the operation started: a /forget by this user after that moment cancels it */
  startedAt: number;
  action: string;
}

/**
 * One atomic D1 batch: the item, its genesis link and the audit row are written together or not at all. The
 * item is written only if the scope entry that allowed it still exists (a concurrent /scope_remove wins) and the
 * user has not used /forget since the operation started (an upload in flight cannot bring data back).
 */
export async function sealEvidence(c: AppContext, s: SealInput): Promise<Item> {
  const actor = c.userId ?? 0;
  const db = c.env.DB;
  const item: Item = {
    id: s.id ?? newId(), code: s.code, target: s.target, label: s.label, sha256: s.sha256, size: s.size,
    has_blob: s.hasBlob ? 1 : 0, holder: actor, created_by: actor, created_at: nowSec(), chain_v: linkKey(c.env) ? CHAIN_KEYED : CHAIN_META,
  };
  const genesis = await nextLink(null, item.id, 'sealed', actor, actor, item.created_at, chainSeal(c.env, item));
  const itemExists = 'EXISTS (SELECT 1 FROM ev_items WHERE id = ?)';
  const res = await db.batch([
    db.prepare(
      `INSERT INTO ev_items (id, code, target, label, sha256, size, has_blob, holder, created_by, created_at, chain_v)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (SELECT 1 FROM ev_scope WHERE code = ? AND target = ?)
         AND NOT EXISTS (SELECT 1 FROM ev_forgets WHERE user_id = ? AND at >= ?)`,
    ).bind(item.id, item.code, item.target, item.label, item.sha256, item.size, item.has_blob, item.holder, item.created_by, item.created_at,
      item.chain_v, item.code, s.scopeEntry, actor, s.startedAt),
    insertLinkWhere(db, genesis, itemExists, item.id),
    auditWhere(db, actor, s.action, 'ok', item.id, item.target, itemExists, item.id),
  ]);
  if (!res[0]!.meta.changes) {
    await audit(db, actor, s.action, 'refused_scope_changed', null, item.target);
    throw new AuditedRefusal(c.t('ev_refused_scope_changed', { target: escapeHtml(item.target) }));
  }
  return item;
}

// ── guard: admins only, rate limited, every refusal audited ─────────────────────────────────────────────────

const args = (cmd: ParsedCommand) => cmd.args.trim().split(/\s+/).filter(Boolean);

export function vaultOnly(action: string, fn: CommandHandler): CommandHandler {
  return async (c, cmd) => {
    const actor = c.userId ?? 0;
    if (!isGlobalAdmin(c)) {
      await audit(c.env.DB, actor, action, 'refused_not_admin');
      return c.reply(c.t('admins_only'));
    }
    if (!(await rateLimit(c.env.DB, `ev:${actor}`, RATE_LIMIT, RATE_WINDOW_SEC))) {
      await audit(c.env.DB, actor, action, 'refused_rate_limited');
      return c.reply(c.t('ev_rate_limited'));
    }
    return auditRefusals(c, action, () => fn(c, cmd));
  };
}

/** Malformed input (bad digest, label, id...) is refused with a UserError: that refusal is audited too. */
async function auditRefusals<T>(c: AppContext, action: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (e instanceof UserError && !(e instanceof AuditedRefusal)) await audit(c.env.DB, c.userId ?? 0, action, 'refused_invalid');
    throw e;
  }
}

// ── verification ────────────────────────────────────────────────────────────────────────────────────────────

export type ContentStatus = 'ok' | 'bad' | 'unchecked' | 'missing';

export interface Verdict {
  item: Item; links: number; brokenAt: number; content: ContentStatus;
  /** the holder on the item is the holder the last link recorded */
  holderOk: boolean;
  /** the chain is an HMAC under the Worker's secret (v3) */
  keyed: boolean;
  /** hash of the last link: compare it with the one the bot sent when the evidence was sealed or moved */
  head: string;
}

/**
 * Re-walks the custody chain (bound to the item's digest, engagement, target and label), checks the holder
 * against the last link, and recomputes the SHA-256 of a stored file every time: a claimed digest is checked
 * in addition, never instead.
 */
export async function verifyEvidence(env: Env, id: string, claimedSha?: string): Promise<Verdict> {
  const item = await getItem(env.DB, id);
  const links = await chainOf(env.DB, item.id);
  const seal = chainSeal(env, item);
  const brokenAt = await verifyChain(links, seal);
  let content: ContentStatus = 'unchecked';
  if (item.has_blob) {
    const blob = await env.CACHE.get(BLOB_PREFIX + item.id, 'arrayBuffer');
    content = !blob ? 'missing' : (await sha256Bytes(blob)) === item.sha256 ? 'ok' : 'bad';
  }
  if (claimedSha && content !== 'bad' && content !== 'missing') content = claimedSha === item.sha256 ? 'ok' : 'bad';
  return {
    item, links: links.length, brokenAt, content,
    holderOk: links.at(-1)?.holder === item.holder, keyed: seal.v === CHAIN_KEYED, head: links.at(-1)?.hash ?? '',
  };
}

const intact = (v: Verdict) => v.brokenAt === -1 && v.holderOk && v.content !== 'bad' && v.content !== 'missing';

function verdictText(c: AppContext, v: Verdict): string {
  const chain = v.brokenAt !== -1 ? c.t('ev_chain_broken', { seq: v.brokenAt + 1 }) : !v.holderOk ? c.t('ev_chain_holder') : c.t('ev_chain_ok');
  const lines = [c.t('ev_verify', {
    id: v.item.id,
    target: escapeHtml(v.item.target),
    label: escapeHtml(v.item.label),
    holder: v.item.holder,
    links: v.links,
    chain,
    content: c.t(`ev_content_${v.content}`),
  })];
  if (!v.keyed) lines.push(c.t('ev_chain_unkeyed'));
  if (v.head) lines.push(c.t('ev_chain_head', { head: v.head.slice(0, 16) }));
  return lines.join('\n');
}

/**
 * Tamper alerts go through the queue; if the queue refuses, the admins are messaged directly, so neither the
 * alert nor the verdict shown to the caller is lost.
 */
async function alertAdmins(c: AppContext, text: string): Promise<void> {
  try {
    await c.core.enqueue('evAlert', { text });
  } catch (e) {
    log('warn', 'evidence-vault alert queue failed, sending directly', { error: String(e) });
    await sendAlert({ text }, { env: c.env, api: c.api } as unknown as TaskContext);
  }
}

/** The same from the reviewer route, which has only the bindings. */
async function queueAlert(env: Env, text: string): Promise<void> {
  try {
    await env.TASKS.send({ name: 'evAlert', input: { text }, enqueuedAt: nowSec() } satisfies TaskMessage);
  } catch (e) {
    log('error', 'evidence-vault alert could not be queued', { error: String(e) });
  }
}

/** Queue task: tells every admin about a tamper finding or a refused reviewer link. */
export async function sendAlert(input: unknown, c: TaskContext): Promise<void> {
  const text = String((input as { text?: unknown })?.text ?? '').slice(0, 3500);
  if (!text) return;
  for (const id of list(c.env.ADMIN_CHAT_IDS)) {
    try {
      await c.api.sendMessage({ chat_id: Number(id), text, parse_mode: 'HTML' });
    } catch (e) {
      log('warn', 'evidence-vault alert failed', { chatId: id, error: String(e) });
    }
  }
}

// ── commands ────────────────────────────────────────────────────────────────────────────────────────────────

const engagement = vaultOnly('engagement', async (c, cmd) => {
  const [rawCode, ...rest] = args(cmd);
  if (!rawCode || !rest.length) return c.reply(c.t('ev_usage_engagement'));
  const code = parseCode(rawCode);
  const title = parseLabel(rest.join(' '));
  await c.env.DB.prepare('INSERT INTO ev_engagements (code, title, created_by, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(code) DO NOTHING')
    .bind(code, title, c.userId ?? 0, nowSec()).run();
  await audit(c.env.DB, c.userId ?? 0, 'engagement', 'ok', null, code);
  return c.reply(c.t('ev_engagement_ok', { code }));
});

const scopeAdd = vaultOnly('scope_add', async (c, cmd) => {
  const [rawCode, rawEntry] = args(cmd);
  if (!rawCode || !rawEntry) return c.reply(c.t('ev_usage_scope'));
  const code = parseCode(rawCode);
  const entry = parseScopeEntry(rawEntry);
  await requireEngagement(c.env.DB, code);
  await c.env.DB.prepare('INSERT INTO ev_scope (code, target, added_by, added_at) VALUES (?, ?, ?, ?) ON CONFLICT(code, target) DO NOTHING')
    .bind(code, entry, c.userId ?? 0, nowSec()).run();
  await audit(c.env.DB, c.userId ?? 0, 'scope_add', 'ok', null, entry);
  return c.reply(c.t('ev_scope_added', { code, entry: escapeHtml(entry) }));
});

const scopeRemove = vaultOnly('scope_remove', async (c, cmd) => {
  const [rawCode, rawEntry] = args(cmd);
  if (!rawCode || !rawEntry) return c.reply(c.t('ev_usage_scope'));
  const code = parseCode(rawCode);
  const entry = parseScopeEntry(rawEntry);
  await c.env.DB.prepare('DELETE FROM ev_scope WHERE code = ? AND target = ?').bind(code, entry).run();
  await audit(c.env.DB, c.userId ?? 0, 'scope_remove', 'ok', null, entry);
  return c.reply(c.t('ev_scope_removed', { code, entry: escapeHtml(entry) }));
});

const scopeShow = vaultOnly('scope', async (c, cmd) => {
  const [rawCode] = args(cmd);
  if (!rawCode) return c.reply(c.t('ev_usage_scope'));
  const code = parseCode(rawCode);
  await requireEngagement(c.env.DB, code);
  const scope = await scopeOf(c.env.DB, code);
  if (!scope.length) return c.reply(c.t('ev_scope_empty', { code }));
  return c.reply(c.t('ev_scope_list', { code, list: scope.map((s) => `• <code>${escapeHtml(s)}</code>`).join('\n') }));
});

const seal = vaultOnly('seal', async (c, cmd) => {
  const [rawCode, rawTarget, rawSha, ...rest] = args(cmd);
  if (!rawCode || !rawTarget || !rawSha || !rest.length) return c.reply(c.t('ev_usage_seal'));
  const code = parseCode(rawCode);
  const target = parseTarget(rawTarget);
  const sha = parseSha256(rawSha);
  const label = parseLabel(rest.join(' '));
  const startedAt = nowSec();
  const scopeEntry = await checkScope(c, code, target, 'seal');
  const item = await sealEvidence(c, { code, target, label, sha256: sha, size: null, hasBlob: false, scopeEntry, startedAt, action: 'seal' });
  return c.reply(c.t('ev_sealed', { id: item.id, target: escapeHtml(target), sha }));
});

const upload = vaultOnly('upload', async (c, cmd) => {
  const [rawCode, rawTarget, ...rest] = args(cmd);
  if (!rawCode || !rawTarget || !rest.length) return c.reply(c.t('ev_usage_upload'));
  const code = parseCode(rawCode);
  const target = parseTarget(rawTarget);
  const label = parseLabel(rest.join(' '));
  await checkScope(c, code, target, 'upload');
  await setConversation(c, 'ev-upload', { code, target, label });
  return c.reply(c.t('ev_upload_wait'));
});

interface TgDocument { file_id: string; file_size?: number }

/** The file that follows /upload: downloaded once, hashed, kept in KV, digest sealed in D1. */
export async function receiveUpload(c: AppContext, conv: ConversationState) {
  return auditRefusals(c, 'upload', () => storeUpload(c, conv));
}

async function storeUpload(c: AppContext, conv: ConversationState) {
  const startedAt = nowSec();
  const doc = (c.message as (Message & { document?: TgDocument; photo?: TgDocument[] }) | null)?.document;
  if (!doc) return c.reply(c.t('ev_upload_need_file'));
  if (!isGlobalAdmin(c)) {
    await clearConversation(c);
    return c.reply(c.t('admins_only'));
  }
  if ((doc.file_size ?? 0) > MAX_BLOB) return c.reply(c.t('ev_upload_too_big'));
  await clearConversation(c);
  const code = String(conv.code);
  const target = String(conv.target);
  const scopeEntry = await checkScope(c, code, target, 'upload'); // the scope may have changed since /upload

  const file = await c.api.getFile(doc.file_id);
  if (!file.file_path) throw new UserError('Telegram did not return the file.');
  const bytes = await c.api.downloadFile(file.file_path);
  if (bytes.byteLength > MAX_BLOB) return c.reply(c.t('ev_upload_too_big'));
  const sha = await sha256Bytes(bytes);
  const id = newId();
  let stored = true;
  try {
    await c.env.CACHE.put(BLOB_PREFIX + id, bytes, { expirationTtl: retentionSec(c.env) });
  } catch (e) {
    stored = false; // KV allows 1,000 writes a day: the digest is still sealed
    log('warn', 'evidence-vault blob write refused', { error: String(e) });
  }
  let item: Item;
  try {
    item = await sealEvidence(c, {
      id, code, target, label: String(conv.label), sha256: sha, size: bytes.byteLength, hasBlob: stored, scopeEntry, startedAt, action: 'upload',
    });
  } catch (e) {
    // nothing points at the bytes any more: do not leave them in KV until the TTL
    if (stored) await c.env.CACHE.delete(BLOB_PREFIX + id).catch((err: unknown) => log('warn', 'evidence-vault orphan blob delete failed', { error: String(err) }));
    throw e;
  }
  await c.reply(c.t('ev_sealed', { id: item.id, target: escapeHtml(target), sha }));
  if (!stored) await c.reply(c.t('ev_blob_failed'));
}

const evidence = vaultOnly('evidence', async (c, cmd) => {
  const [rawCode] = args(cmd);
  const q = rawCode
    ? c.env.DB.prepare('SELECT * FROM ev_items WHERE code = ? ORDER BY created_at DESC LIMIT 10').bind(parseCode(rawCode))
    : c.env.DB.prepare('SELECT * FROM ev_items ORDER BY created_at DESC LIMIT 10');
  const { results } = await q.all<Item>();
  if (!results.length) return c.reply(c.t('ev_list_empty'));
  const lines = results.map((i) => `• <code>${i.id}</code> ${escapeHtml(i.code)} · <code>${escapeHtml(i.target)}</code> · ${escapeHtml(i.label)}`);
  const kb = results.map((i) => [{ text: `🔎 ${i.id}`, data: `ev:v:${i.id}` }]);
  return c.replyWithKeyboard(`${c.t('ev_list_title')}\n\n${lines.join('\n')}`, kb);
});

async function runVerify(c: AppContext, id: string, claimed?: string) {
  const v = await verifyEvidence(c.env, id, claimed);
  const ok = intact(v);
  await audit(c.env.DB, c.userId ?? 0, 'verify_custody', ok ? 'intact' : 'tampered', v.item.id, v.item.target);
  if (!ok) await alertAdmins(c, `🚨 <b>Evidence Vault</b>: ${verdictText(c, v)}`);
  return c.reply(verdictText(c, v));
}

/** A 64-hex claim is compared as a digest; any other text is hashed first (as on tgcloud). */
const verify = vaultOnly('verify_custody', async (c, cmd) => {
  const [id, ...rest] = args(cmd);
  if (!id) return c.reply(c.t('ev_usage_id'));
  const claim = rest.join(' ');
  const digest = !claim ? undefined : /^[0-9a-f]{64}$/i.test(claim) ? parseSha256(claim) : await sha256Hex(claim);
  return runVerify(c, id, digest);
});

const transfer = vaultOnly('transfer', async (c, cmd) => {
  const [id, rawTo] = args(cmd);
  if (!id || !rawTo) return c.reply(c.t('ev_usage_transfer'));
  const item = await getItem(c.env.DB, id);
  const actor = c.userId ?? 0;
  if (item.holder !== actor) {
    await audit(c.env.DB, actor, 'transfer', 'refused_not_holder', item.id, item.target);
    return c.reply(c.t('ev_transfer_not_holder'));
  }
  const to = Number(rawTo);
  if (!Number.isSafeInteger(to) || to === item.holder || !list(c.env.ADMIN_CHAT_IDS).includes(String(to))) {
    await audit(c.env.DB, actor, 'transfer', 'refused_bad_recipient', item.id, item.target);
    return c.reply(c.t('ev_transfer_bad_target'));
  }
  const tid = newId();
  const now = nowSec();
  await c.env.DB.prepare('INSERT INTO ev_transfers (id, evidence_id, from_user, to_user, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(tid, item.id, actor, to, now, now + TRANSFER_TTL_SEC).run();
  try {
    await c.api.sendMessage({
      chat_id: to,
      parse_mode: 'HTML',
      text: c.t('ev_transfer_prompt', { id: item.id, label: escapeHtml(item.label), from: actor }),
      reply_markup: { inline_keyboard: [[
        { text: c.t('ev_transfer_accept'), callback_data: `ev:ok:${tid}` },
        { text: c.t('ev_transfer_reject'), callback_data: `ev:no:${tid}` },
      ]] },
    });
  } catch (e) {
    // The recipient would have no buttons: cancel the request instead of telling the sender it was sent.
    log('warn', 'evidence-vault transfer prompt failed', { error: String(e) });
    await c.env.DB.prepare('DELETE FROM ev_transfers WHERE id = ?').bind(tid).run();
    await audit(c.env.DB, actor, 'transfer_request', 'refused_recipient_unreachable', item.id, item.target);
    return c.reply(c.t('ev_transfer_unreachable', { to }));
  }
  await audit(c.env.DB, actor, 'transfer_request', 'pending', item.id, item.target);
  return c.reply(c.t('ev_transfer_sent', { to }));
});

interface TransferRow { id: string; evidence_id: string; from_user: number; to_user: number; expires_at: number }

/** Second step of a transfer: only the named recipient can accept; the sender or the recipient can reject. */
export async function decideTransfer(c: AppContext, tid: string, accept: boolean) {
  const actor = c.userId ?? 0;
  const db = c.env.DB;
  const t = /^[0-9a-f]{12}$/.test(tid)
    ? await db.prepare('SELECT * FROM ev_transfers WHERE id = ?').bind(tid).first<TransferRow>()
    : null;
  if (!t || t.expires_at < nowSec()) {
    await audit(db, actor, 'transfer_decide', 'refused_stale');
    return c.answer(c.t('ev_transfer_gone'), { show_alert: true });
  }
  const allowed = accept ? actor === t.to_user : actor === t.to_user || actor === t.from_user;
  if (!allowed || !isGlobalAdmin(c)) {
    await audit(db, actor, 'transfer_decide', 'refused_not_recipient', t.evidence_id);
    return c.answer(c.t('ev_transfer_only_recipient'), { show_alert: true });
  }
  // Claim the request atomically: of two concurrent presses only one gets the row back.
  const claimed = await db.prepare('DELETE FROM ev_transfers WHERE id = ? RETURNING id').bind(t.id).first();
  if (!claimed) {
    await audit(db, actor, 'transfer_decide', 'refused_stale', t.evidence_id);
    return c.answer(c.t('ev_transfer_gone'), { show_alert: true });
  }
  if (!accept) {
    await audit(db, actor, 'transfer_decide', 'rejected', t.evidence_id);
    await c.answer();
    return c.edit(c.t('ev_transfer_rejected'));
  }
  const item = await getItem(db, t.evidence_id);
  const prev = (await chainOf(db, item.id)).at(-1) ?? null;
  const link = await nextLink(prev, item.id, 'transferred', actor, t.to_user, nowSec(), chainSeal(c.env, item));
  // One atomic batch: compare-and-set on the holder (custody moves only if the sender still holds the evidence),
  // then the link and the audit row, each only if the statement before it changed a row. A concurrent link with
  // the same seq fails the primary key and rolls the whole batch back.
  let moved = false;
  try {
    const res = await db.batch([
      db.prepare('UPDATE ev_items SET holder = ? WHERE id = ? AND holder = ?').bind(t.to_user, item.id, t.from_user),
      insertLinkWhere(db, link, 'changes() = 1'),
      auditWhere(db, actor, 'transfer_decide', 'accepted', item.id, item.target, 'changes() = 1'),
    ]);
    moved = res[0]!.meta.changes === 1;
  } catch (e) {
    if (!/constraint|unique/i.test(String(e))) throw e;
  }
  if (!moved) {
    await audit(db, actor, 'transfer_decide', 'refused_stale', item.id);
    return c.answer(c.t('ev_transfer_gone'), { show_alert: true });
  }
  await c.answer();
  const done = c.t('ev_transfer_done', { id: item.id, to: t.to_user });
  await c.api.sendMessage({ chat_id: t.from_user, text: done, parse_mode: 'HTML' }).catch(() => null);
  return c.edit(done);
}

const share = vaultOnly('share', async (c, cmd) => {
  const secret = envOf<VaultEnv>(c).VAULT_LINK_SECRET;
  if (!secret) return c.reply(c.t('ev_links_off'));
  const [id, rawMin] = args(cmd);
  if (!id) return c.reply(c.t('ev_usage_id'));
  const item = await getItem(c.env.DB, id);
  const minutes = rawMin === undefined ? 15 : Number(rawMin);
  if (!Number.isInteger(minutes) || minutes < 5 || minutes > 60) throw new UserError('Minutes: 5–60.');
  const linkId = newId(9);
  const exp = nowSec() + minutes * 60;
  await c.env.DB.prepare('INSERT INTO ev_links (id, evidence_id, created_by, expires_at, max_uses, uses) VALUES (?, ?, ?, ?, ?, 0)')
    .bind(linkId, item.id, c.userId ?? 0, exp, LINK_MAX_USES).run();
  await audit(c.env.DB, c.userId ?? 0, 'share', 'ok', item.id, item.target);
  const url = `${c.env.PUBLIC_URL.replace(/\/$/, '')}/m/${MODULE}/r/${linkId}/${exp}/${await signLink(secret, linkId, exp)}`;
  return c.reply(c.t('ev_share', { minutes, uses: LINK_MAX_USES, url: escapeHtml(url) }), { link_preview_options: { is_disabled: true } });
});

interface AuditRow { id: number; actor: number; action: string; evidence_id: string | null; target: string | null; outcome: string; at: number }

const auditLog = vaultOnly('audit_log', async (c, cmd) => {
  const [id] = args(cmd);
  const q = id
    ? c.env.DB.prepare('SELECT * FROM ev_audit WHERE evidence_id = ? ORDER BY id DESC LIMIT 15').bind(id.toLowerCase())
    : c.env.DB.prepare('SELECT * FROM ev_audit ORDER BY id DESC LIMIT 15');
  const { results } = await q.all<AuditRow>();
  if (!results.length) return c.reply(c.t('ev_audit_empty'));
  const lines = results.map((r) =>
    `<code>${new Date(r.at * 1000).toISOString().slice(5, 16).replace('T', ' ')}</code> ${r.actor} ${escapeHtml(r.action)} → <b>${escapeHtml(r.outcome)}</b>` +
    (r.evidence_id ? ` ${escapeHtml(r.evidence_id)}` : '') + (r.target ? ` <code>${escapeHtml(r.target)}</code>` : ''));
  return c.reply(`${c.t('ev_audit_title', { n: results.length })}\n${lines.join('\n')}`);
});

// ── reviewer link route ─────────────────────────────────────────────────────────────────────────────────────

const noStore = {
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-robots-tag': 'noindex',
  'x-content-type-options': 'nosniff',
  'content-security-policy': "default-src 'none'; sandbox",
};
/** Refused forgeries are audited, but at most this many a minute, so random links cannot flood D1. */
const BAD_SIG_AUDITS_PER_MIN = 10;
const reply = (status: number, body: unknown) => Response.json(body, { status, headers: noStore });

/** GET /m/evidence-vault/r/:link/:exp/:sig — signed, expiring, use-counted; ?download=1 returns the file. */
export async function reviewRoute(req: Request, env: Env, _ctx: unknown, p: Record<string, string>): Promise<Response> {
  const link = p.link ?? '';
  const exp = Number(p.exp);
  const sig = p.sig ?? '';
  if (!/^[0-9a-f]{18}$/.test(link) || !Number.isSafeInteger(exp) || !/^[0-9a-f]{64}$/.test(sig)) return reply(400, { error: 'bad link' });
  // The signature is checked first and costs no database write: forged or random links never create
  // per-link rows. Their audit rows go through one shared, capped counter.
  if (!(await verifyLinkSig(envOf<VaultEnv>({ env }).VAULT_LINK_SECRET, link, exp, sig))) {
    if (await rateLimit(env.DB, 'ev:link:badsig', BAD_SIG_AUDITS_PER_MIN, 60)) {
      await audit(env.DB, 0, 'review_link', 'refused_bad_signature');
    }
    return reply(403, { error: 'invalid signature' });
  }
  if (!(await rateLimit(env.DB, `ev:link:${link}`, 10, 60))) return reply(429, { error: 'slow down' });
  if (exp < nowSec()) {
    await audit(env.DB, 0, 'review_link', 'refused_expired');
    return reply(410, { error: 'expired' });
  }
  const used = await env.DB.prepare('UPDATE ev_links SET uses = uses + 1 WHERE id = ? AND uses < max_uses AND expires_at >= ? RETURNING evidence_id, uses')
    .bind(link, nowSec()).first<{ evidence_id: string; uses: number }>();
  if (!used) {
    await audit(env.DB, 0, 'review_link', 'refused_used_up');
    return reply(410, { error: 'link used up or revoked' });
  }
  let v: Verdict;
  try {
    v = await verifyEvidence(env, used.evidence_id);
  } catch (e) {
    if (e instanceof UserError) return reply(404, { error: 'evidence gone' });
    // D1 or KV failed: say so, and give the open back instead of spending one of the three
    log('error', 'evidence-vault review verification failed', { error: String(e) });
    await env.DB.prepare('UPDATE ev_links SET uses = uses - 1 WHERE id = ? AND uses > 0').bind(link).run().catch(() => null);
    return reply(503, { error: 'temporarily unavailable, try again' });
  }
  const ok = intact(v);
  await audit(env.DB, 0, 'review_link', ok ? 'opened' : 'opened_tampered', v.item.id, v.item.target);
  if (!ok) {
    await queueAlert(env, `🚨 <b>Evidence Vault</b>: a reviewer link opened <code>${v.item.id}</code> and its custody proof FAILED ` +
      `(chain: ${v.brokenAt === -1 && v.holderOk ? 'intact' : 'broken'}, content: ${v.content}).`);
  }
  const summary = {
    id: v.item.id, engagement: v.item.code, target: v.item.target, label: v.item.label, sha256: v.item.sha256,
    // No holder id: the reviewer is outside the team and does not need anyone's Telegram id.
    size: v.item.size, sealedAt: v.item.created_at,
    custody: { links: v.links, intact: v.brokenAt === -1 && v.holderOk, keyed: v.keyed },
    content: v.content, usesLeft: LINK_MAX_USES - used.uses,
  };
  const wantFile = new URL(req.url).searchParams.get('download') === '1';
  // A file whose custody proof failed is never handed out bare: the reviewer gets the failed verdict instead.
  if (wantFile && !ok) return reply(409, { error: 'custody proof failed: the file is withheld', ...summary });
  if (wantFile && v.item.has_blob && v.content === 'ok') {
    const blob = await env.CACHE.get(BLOB_PREFIX + v.item.id, 'arrayBuffer');
    if (blob) {
      return new Response(blob, {
        headers: { ...noStore, 'content-type': 'application/octet-stream', 'content-disposition': `attachment; filename="evidence-${v.item.id}.bin"`, 'x-evidence-sha256': v.item.sha256 },
      });
    }
  }
  return reply(200, summary);
}

// ── Mini App endpoint ───────────────────────────────────────────────────────────────────────────────────────

/** POST /tg/api/vault: the signed-in admin's overview. Anyone else gets a 403 (the init data proves who). */
export const vaultEndpoint = defineEndpoint('vault', async (_input: Record<string, unknown>, c: EndpointContext) => {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) throw new HttpError(403, 'Admins only');
  const { results } = await c.env.DB.prepare('SELECT id, code, target, label, holder, created_at FROM ev_items ORDER BY created_at DESC LIMIT 20').all();
  const pending = await c.env.DB.prepare('SELECT count(*) AS n FROM ev_transfers WHERE to_user = ? AND expires_at >= ?').bind(c.user.id, nowSec()).first<{ n: number }>();
  return { items: results, pendingTransfers: pending?.n ?? 0 };
});

// ── module ──────────────────────────────────────────────────────────────────────────────────────────────────

const cmd = (command: string, tr: string, en: string) => ({ command, description: { tr, en }, admin: true });

export default defineModule({
  name: MODULE,
  commands: [
    cmd('engagement', 'Yeni angajman aç', 'Create an engagement'),
    cmd('scope_add', 'Kapsama hedef ekle', 'Add a target to the scope'),
    cmd('scope_remove', 'Kapsamdan hedef çıkar', 'Remove a target from the scope'),
    cmd('scope', 'Kapsamı göster', 'Show the scope'),
    cmd('seal', 'SHA-256 özetini mühürle', 'Seal a SHA-256 digest'),
    cmd('upload', 'Dosya kanıtı yükle ve mühürle', 'Upload and seal a file'),
    cmd('evidence', 'Son kanıtları listele', 'List the latest evidence'),
    cmd('verify_custody', 'Delil zincirini doğrula', 'Verify the chain of custody'),
    cmd('transfer', 'Sahipliği devret (alıcı onaylar)', 'Transfer custody (recipient approves)'),
    cmd('share', 'Süreli inceleme linki üret', 'Make a time-limited reviewer link'),
    cmd('audit_log', 'Denetim kaydını göster', 'Show the audit log'),
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('engagement', engagement)
      .onCommand('scope_add', scopeAdd)
      .onCommand('scope_remove', scopeRemove)
      .onCommand('scope', scopeShow)
      .onCommand('seal', seal)
      .onCommand('upload', upload)
      .onCommand('evidence', evidence)
      .onCommand('verify_custody', verify)
      .onCommand('transfer', transfer)
      .onCommand('share', share)
      .onCommand('audit_log', auditLog);

    r.onConversation('ev-upload', (c, conv) => receiveUpload(c, conv));

    r.onCallbackPrefix('ev:v:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) {
        await audit(c.env.DB, c.userId ?? 0, 'verify_custody', 'refused_not_admin');
        return c.answer(c.t('admins_only'), { show_alert: true });
      }
      if (!(await rateLimit(c.env.DB, `ev:${c.userId ?? 0}`, RATE_LIMIT, RATE_WINDOW_SEC))) {
        await audit(c.env.DB, c.userId ?? 0, 'verify_custody', 'refused_rate_limited');
        return c.answer(c.t('ev_rate_limited'), { show_alert: true });
      }
      await c.answer();
      return auditRefusals(c, 'verify_custody', () => runVerify(c, rest));
    });
    r.onCallbackPrefix('ev:ok:', (c, { rest }) => decideTransfer(c, rest, true));
    r.onCallbackPrefix('ev:no:', (c, { rest }) => decideTransfer(c, rest, false));
  },
  tasks: { evAlert: sendAlert },
  endpoints: { vault: vaultEndpoint },
  routes: [{ method: 'GET', path: '/r/:link/:exp/:sig', handler: reviewRoute }],
  privacy: {
    tr: 'evidence-vault yalnızca yöneticilerin mühürlediği kanıt özetlerini, delil zincirini, devir isteklerini, inceleme linklerini ve denetim kaydını (kullanıcı kimliğiyle) saklar; dosya içerikleri KV\'de en fazla saklama süresi kadar (varsayılan 90 gün) durur. /forget sonrası dosyalar en geç bir sonraki gece silinir; yarım kalan yüklemeleri durdurmak için kullanıcı kimliği 1 gün tutulur.',
    en: 'evidence-vault stores only admin-sealed evidence digests, the custody chain, transfer requests, reviewer links and the audit log (with user ids); file contents stay in KV for at most the retention period (default 90 days). After /forget, files are deleted by the next nightly run, and the user id is kept for 1 day to stop uploads still in flight.',
  },
  /**
   * One atomic batch. Engagements this user opened go with ALL their scope rows (a re-created code starts empty),
   * unless a teammate's evidence still uses them: those stay for the team, with the creator id cleared. A short
   * tombstone stops an upload that is already in flight from writing new rows afterwards. The forget hook has no
   * KV handle, so file bytes are queued in ev_purge (random ids only) and deleted by the nightly cleanup; from
   * now on no row and no route reaches them.
   */
  async forget(db, userId) {
    const now = nowSec();
    const mine = 'SELECT id FROM ev_items WHERE created_by = ?';
    const solo = 'SELECT code FROM ev_engagements WHERE created_by = ? AND code NOT IN (SELECT code FROM ev_items WHERE created_by <> ?)';
    await db.batch([
      db.prepare('INSERT INTO ev_forgets (user_id, at) VALUES (?, ?)').bind(userId, now),
      db.prepare('INSERT OR IGNORE INTO ev_purge (blob_id, at) SELECT id, ? FROM ev_items WHERE created_by = ? AND has_blob = 1').bind(now, userId),
      db.prepare(`DELETE FROM ev_custody WHERE evidence_id IN (${mine})`).bind(userId),
      db.prepare(`DELETE FROM ev_links WHERE evidence_id IN (${mine}) OR created_by = ?`).bind(userId, userId),
      db.prepare(`DELETE FROM ev_transfers WHERE evidence_id IN (${mine}) OR from_user = ? OR to_user = ?`).bind(userId, userId, userId),
      db.prepare('DELETE FROM ev_items WHERE created_by = ?').bind(userId),
      db.prepare(`DELETE FROM ev_scope WHERE added_by = ? OR code IN (${solo})`).bind(userId, userId, userId),
      db.prepare(`DELETE FROM ev_engagements WHERE code IN (${solo})`).bind(userId, userId),
      db.prepare('UPDATE ev_engagements SET created_by = 0 WHERE created_by = ?').bind(userId),
      db.prepare('DELETE FROM ev_audit WHERE actor = ?').bind(userId),
    ]);
  },
  async cleanup(c: BotContext) {
    const now = nowSec();
    const before = now - retentionSec(c.env);
    const old = 'SELECT id FROM ev_items WHERE created_at < ?';
    const db = c.env.DB;
    // file bytes of forgotten evidence (queued by the forget hook); a few KV writes a night at most
    const { results: purge } = await db.prepare('SELECT blob_id FROM ev_purge ORDER BY at LIMIT 100').all<{ blob_id: string }>();
    let blobs = 0;
    for (const p of purge) {
      try {
        await c.env.CACHE.delete(BLOB_PREFIX + p.blob_id);
        await db.prepare('DELETE FROM ev_purge WHERE blob_id = ?').bind(p.blob_id).run();
        blobs++;
      } catch (e) {
        log('warn', 'evidence-vault blob purge failed', { error: String(e) });
      }
    }
    const res = await db.batch([
      db.prepare(`DELETE FROM ev_custody WHERE evidence_id IN (${old})`).bind(before),
      db.prepare(`DELETE FROM ev_links WHERE expires_at < ? OR evidence_id IN (${old})`).bind(now, before),
      db.prepare('DELETE FROM ev_transfers WHERE expires_at < ?').bind(now),
      db.prepare('DELETE FROM ev_items WHERE created_at < ?').bind(before),
      db.prepare('DELETE FROM ev_audit WHERE at < ?').bind(before),
      // The engine's sweep counts windows in days; the vault's windows are 60 s and 600 s, so it sweeps its own.
      db.prepare("DELETE FROM counters WHERE key LIKE 'ev:link:%' AND win < ?").bind(Math.floor(now / 60) - 2),
      db.prepare("DELETE FROM counters WHERE key LIKE 'ev:%' AND key NOT LIKE 'ev:link:%' AND win < ?").bind(Math.floor(now / RATE_WINDOW_SEC) - 2),
      db.prepare('DELETE FROM ev_forgets WHERE at < ?').bind(now - 86_400),
    ]);
    return {
      custody: res[0]!.meta.changes, links: res[1]!.meta.changes, transfers: res[2]!.meta.changes, items: res[3]!.meta.changes,
      audit: res[4]!.meta.changes, counters: res[5]!.meta.changes + res[6]!.meta.changes, blobs,
    };
  },
});
