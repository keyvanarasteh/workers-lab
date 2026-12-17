import {
  adminOnly, defineEndpoint, defineModule, envOf, escapeHtml, guarded, hex, hmacSha256,
  HttpError, isChatAdmin, json, log, nowSec, safeEqual, TelegramError, UserError,
  type BotContext, type EndpointContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  buildAttackChains, evaluateScope, parseNodeTarget, parseScopeEntry, parseSeverity,
  parseTechnique, sanitizeNote, tacticForTechnique,
  type AttackEdge, type ScopeEntry, type Severity,
} from './scope';

const SUMMARY_KV_KEY = 'apf:summary';
const RETENTION_SEC = 30 * 86_400;

interface ModuleEnv {
  INGEST_SECRET?: string;
}

interface ChainAlertPayload {
  edgeId: string;
  src: string;
  dst: string;
  technique: string;
  tactic: string;
  severity: Severity;
  note: string;
  chainDepth: number;
}

async function listScope(db: D1Database): Promise<ScopeEntry[]> {
  const { results } = await db
    .prepare('SELECT target, kind, label, added_by, created_at FROM apf_scope ORDER BY created_at DESC LIMIT 100')
    .all<ScopeEntry>();
  return results;
}

async function listEdges(db: D1Database, limit = 100): Promise<AttackEdge[]> {
  const { results } = await db
    .prepare('SELECT id, owner_id, src, dst, technique, tactic, severity, status, note, created_at FROM apf_edges ORDER BY created_at DESC LIMIT ?')
    .bind(limit)
    .all<AttackEdge>();
  return results;
}

async function recordAudit(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  decision: 'allow' | 'deny',
  reason: string,
): Promise<void> {
  await db
    .prepare('INSERT INTO apf_audit (actor_id, action, target, decision, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actorId, action, target.slice(0, 120), decision, reason.slice(0, 200), nowSec())
    .run();
}

/** Guarded KV write (1,000 writes/day free-plan cap): log and continue if refused. */
async function tryUpdateSummaryCache(cache: KVNamespace, db: D1Database): Promise<void> {
  try {
    const scope = await listScope(db);
    const edges = await listEdges(db, 100);
    const chains = buildAttackChains(edges, undefined, 5);
    await cache.put(
      SUMMARY_KV_KEY,
      JSON.stringify({
        scopeCount: scope.length,
        edgeCount: edges.length,
        chainCount: chains.length,
        updatedAt: nowSec(),
      }),
      { expirationTtl: 86_400 },
    );
  } catch (err) {
    log('warn', 'attack-path-forge kv summary write skipped', { error: String(err) });
  }
}

function parseAdminIds(raw: string | undefined): number[] {
  return String(raw ?? '')
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isSafeInteger(n) && n > 0);
}

function makeEdgeId(): string {
  return `e-${crypto.randomUUID().slice(0, 8)}`;
}

async function ingestEdgeCore(
  db: D1Database,
  ownerId: number,
  rawSrc: string,
  rawDst: string,
  rawTechnique: string,
  rawSeverity: string,
  rawNote: string,
  actionLabel: string,
): Promise<{ edge: AttackEdge; chainDepth: number }> {
  const src = parseNodeTarget(rawSrc);
  const dst = parseNodeTarget(rawDst);
  const technique = parseTechnique(rawTechnique);
  const severity = parseSeverity(rawSeverity);
  const note = sanitizeNote(rawNote);
  const scope = await listScope(db);

  const srcCheck = evaluateScope(src, scope);
  if (!srcCheck.allowed) {
    await recordAudit(db, ownerId, actionLabel, src, 'deny', srcCheck.reason);
    throw new UserError(`Blocked (source out of scope): ${srcCheck.reason}`);
  }
  const dstCheck = evaluateScope(dst, scope);
  if (!dstCheck.allowed) {
    await recordAudit(db, ownerId, actionLabel, dst, 'deny', dstCheck.reason);
    throw new UserError(`Blocked (target out of scope): ${dstCheck.reason}`);
  }

  const edge: AttackEdge = {
    id: makeEdgeId(),
    owner_id: ownerId,
    src,
    dst,
    technique,
    tactic: tacticForTechnique(technique),
    severity,
    status: 'open',
    note,
    created_at: nowSec(),
  };

  await db
    .prepare(
      'INSERT INTO apf_edges (id, owner_id, src, dst, technique, tactic, severity, status, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(edge.id, edge.owner_id, edge.src, edge.dst, edge.technique, edge.tactic, edge.severity, edge.status, edge.note, edge.created_at)
    .run();

  await recordAudit(db, ownerId, actionLabel, `${src}->${dst}`, 'allow', `${technique} (${severity})`);

  const allEdges = await listEdges(db, 100);
  const chains = buildAttackChains(allEdges, dst, 5);
  const chainDepth = chains[0]?.edges.length ?? 1;
  return { edge, chainDepth };
}

export async function sendChainAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as Partial<ChainAlertPayload>;
  if (!payload.edgeId || !payload.src || !payload.dst) return;
  const admins = parseAdminIds(c.env.ADMIN_CHAT_IDS);
  if (!admins.length) return;

  const text =
    `<b>Attack Path Alert</b> (<code>${escapeHtml(payload.edgeId)}</code>)\n` +
    `<code>${escapeHtml(payload.src)}</code> → <code>${escapeHtml(payload.dst)}</code>\n` +
    `<b>${escapeHtml(payload.technique ?? '')}</b> (${escapeHtml(payload.tactic ?? '')}) | Severity: <b>${escapeHtml(payload.severity ?? 'high')}</b>\n` +
    `Max chain depth: <b>${payload.chainDepth ?? 1} hop(s)</b>` +
    (payload.note ? `\nNote: ${escapeHtml(payload.note)}` : '');

  for (const chatId of admins) {
    try {
      await c.api.sendMessage({ chat_id: chatId, text, parse_mode: 'HTML' });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        log('warn', 'attack-path-forge alert rate limited', { chatId, retryAfter: err.retryAfter });
        return;
      }
      log('warn', 'attack-path-forge alert failed', { chatId, error: String(err) });
    }
  }
}

export async function runRetentionCleanup(c: BotContext): Promise<Record<string, number>> {
  const cutoff = nowSec() - RETENTION_SEC;
  const edgesRes = await c.env.DB.prepare('DELETE FROM apf_edges WHERE created_at < ?').bind(cutoff).run();
  const auditRes = await c.env.DB.prepare('DELETE FROM apf_audit WHERE created_at < ?').bind(cutoff).run();
  await tryUpdateSummaryCache(c.env.CACHE, c.env.DB);
  return {
    deletedEdges: edgesRes.meta.changes ?? 0,
    deletedAudit: auditRes.meta.changes ?? 0,
  };
}

const graphEndpoint = defineEndpoint('graph', async (_input: Record<string, unknown>, c: EndpointContext) => {
  if (!parseAdminIds(c.env.ADMIN_CHAT_IDS).includes(c.user.id)) {
    throw new HttpError(403, 'Admins only.');
  }
  const scope = await listScope(c.env.DB);
  const edges = await listEdges(c.env.DB, 100);
  const chains = buildAttackChains(edges, undefined, 10);
  const tactics: Record<string, number> = {};
  for (const e of edges) {
    if (e.status !== 'false_positive') {
      tactics[e.tactic] = (tactics[e.tactic] ?? 0) + 1;
    }
  }
  return { scope, edges, chains, tactics };
});

async function handleLabIngest(req: Request, env: Env): Promise<Response> {
  const secret = (env as Env & ModuleEnv).INGEST_SECRET;
  if (!secret || secret.length < 16) {
    throw new HttpError(403, 'Ingest endpoint is disabled (INGEST_SECRET not configured).');
  }
  const sig = req.headers.get('X-APF-Signature') ?? '';
  const rawBody = await req.text();
  if (!rawBody || rawBody.length > 16_384) {
    throw new HttpError(400, 'Invalid payload size.');
  }
  const expected = hex(await hmacSha256(secret, rawBody));
  if (!safeEqual(sig.toLowerCase(), expected.toLowerCase())) {
    throw new HttpError(401, 'Invalid HMAC signature.');
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(rawBody) as Record<string, unknown>;
  } catch {
    throw new HttpError(400, 'Invalid JSON.');
  }

  const admins = parseAdminIds(env.ADMIN_CHAT_IDS);
  const ownerId = admins[0] ?? 0;

  try {
    const { edge, chainDepth } = await ingestEdgeCore(
      env.DB,
      ownerId,
      String(body.src ?? ''),
      String(body.dst ?? ''),
      String(body.technique ?? ''),
      String(body.severity ?? 'medium'),
      String(body.note ?? ''),
      'ingest',
    );
    if (edge.severity === 'high' || edge.severity === 'critical' || chainDepth >= 2) {
      await env.TASKS.send({
        name: 'chain_alert',
        input: {
          edgeId: edge.id,
          src: edge.src,
          dst: edge.dst,
          technique: edge.technique,
          tactic: edge.tactic,
          severity: edge.severity,
          note: edge.note,
          chainDepth,
        },
        enqueuedAt: nowSec(),
      });
    }
    return json({ ok: true, edge, chainDepth }, { status: 201 });
  } catch (err) {
    if (err instanceof UserError) {
      const status = err.message.startsWith('Blocked') ? 403 : 400;
      throw new HttpError(status, err.message);
    }
    throw err;
  }
}

export default defineModule({
  name: 'attack-path-forge',
  commands: [
    { command: 'scope', description: { tr: 'Yetkili lab kapsamını listele', en: 'List authorized lab scope' }, admin: true },
    { command: 'scope_add', description: { tr: 'Kapsama lab hedefi ekle', en: 'Add authorized lab CIDR/IP/host' }, admin: true },
    { command: 'scope_del', description: { tr: 'Kapsamdan hedef çıkar', en: 'Remove target from scope' }, admin: true },
    { command: 'scope_check', description: { tr: 'Hedefin kapsamda olup olmadığını kontrol et', en: 'Check if a target is in scope' } },
    { command: 'edge_add', description: { tr: 'Pasif lab saldırı kenarı ekle', en: 'Record passive lab attack edge' }, admin: true },
    { command: 'edges', description: { tr: 'Kaydedilen saldırı kenarlarını listele', en: 'List recorded attack edges' }, admin: true },
    { command: 'chains', description: { tr: 'Korele saldırı zincirlerini göster', en: 'Show correlated attack chains' }, admin: true },
    { command: 'audit', description: { tr: 'Son kapsam denetim kayıtlarını göster', en: 'Show recent scope audit log' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('scope', guarded(adminOnly(), async (c) => {
      const entries = await listScope(c.env.DB);
      if (!entries.length) return c.reply(c.t('scope_empty'));
      const lines = entries.map(
        (e) => `• <code>${escapeHtml(e.target)}</code> (${escapeHtml(e.kind)})${e.label ? ` — ${escapeHtml(e.label)}` : ''}`,
      );
      return c.reply(`${c.t('scope_title', { count: String(entries.length) })}\n\n${lines.join('\n')}`);
    }));

    r.onCommand('scope_add', guarded(adminOnly(), async (c, cmd) => {
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      if (!parts.length) throw new UserError('Usage: /scope_add <cidr|ip|host> [label]');
      const { target, kind } = parseScopeEntry(parts[0]!);
      const label = sanitizeNote(parts.slice(1).join(' ')).slice(0, 80);
      const actor = c.from?.id ?? 0;
      await c.env.DB.prepare(
        'INSERT INTO apf_scope (target, kind, label, added_by, created_at) VALUES (?, ?, ?, ?, ?) ' +
        'ON CONFLICT(target) DO UPDATE SET kind = excluded.kind, label = excluded.label',
      )
        .bind(target, kind, label, actor, nowSec())
        .run();
      await recordAudit(c.env.DB, actor, 'scope_add', target, 'allow', label || kind);
      return c.reply(c.t('scope_added', { target: escapeHtml(target), kind }));
    }));

    r.onCommand('scope_del', guarded(adminOnly(), async (c, cmd) => {
      const target = cmd.args.trim().toLowerCase();
      if (!target) throw new UserError('Usage: /scope_del <target>');
      const actor = c.from?.id ?? 0;
      const res = await c.env.DB.prepare('DELETE FROM apf_scope WHERE target = ?').bind(target).run();
      if (!res.meta.changes) return c.reply(c.t('scope_not_found', { target: escapeHtml(target) }));
      await recordAudit(c.env.DB, actor, 'scope_del', target, 'allow', 'removed');
      return c.reply(c.t('scope_removed', { target: escapeHtml(target) }));
    }));

    r.onCommand('scope_check', async (c, cmd) => {
      const raw = cmd.args.trim();
      if (!raw) throw new UserError('Usage: /scope_check <ip|host>');
      const candidate = parseNodeTarget(raw);
      const scope = await listScope(c.env.DB);
      const verdict = evaluateScope(candidate, scope);
      await recordAudit(c.env.DB, c.from?.id ?? 0, 'scope_check', candidate, verdict.allowed ? 'allow' : 'deny', verdict.reason);
      return c.reply(
        c.t(verdict.allowed ? 'scope_allowed' : 'scope_denied', {
          target: escapeHtml(candidate),
          reason: escapeHtml(verdict.reason),
        }),
      );
    });

    r.onCommand('edge_add', guarded(adminOnly(), async (c, cmd) => {
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      if (parts.length < 4) return c.reply(c.t('edge_usage'));
      const [rawSrc, rawDst, rawTech, rawSev, ...rest] = parts;
      const actor = c.from?.id ?? 0;
      const { edge, chainDepth } = await ingestEdgeCore(
        c.env.DB,
        actor,
        rawSrc!,
        rawDst!,
        rawTech!,
        rawSev!,
        rest.join(' '),
        'edge_add',
      );
      if (edge.severity === 'high' || edge.severity === 'critical' || chainDepth >= 2) {
        await c.core.enqueue('chain_alert', {
          edgeId: edge.id,
          src: edge.src,
          dst: edge.dst,
          technique: edge.technique,
          tactic: edge.tactic,
          severity: edge.severity,
          note: edge.note,
          chainDepth,
        });
      }
      return c.reply(
        c.t('edge_added', {
          id: escapeHtml(edge.id),
          src: escapeHtml(edge.src),
          dst: escapeHtml(edge.dst),
          technique: escapeHtml(edge.technique),
          tactic: escapeHtml(edge.tactic),
          severity: escapeHtml(edge.severity),
        }),
      );
    }));

    r.onCommand('edges', guarded(adminOnly(), async (c) => {
      const edges = await listEdges(c.env.DB, 10);
      if (!edges.length) return c.reply(c.t('edges_empty'));
      const lines = edges.map(
        (e) =>
          `• <code>${escapeHtml(e.id)}</code> [<b>${escapeHtml(e.severity)}</b>|${escapeHtml(e.status)}] ` +
          `<code>${escapeHtml(e.src)}</code> → <code>${escapeHtml(e.dst)}</code> (${escapeHtml(e.technique)} / ${escapeHtml(e.tactic)})`,
      );
      const kb = edges.slice(0, 5).map((e) => [
        { text: `Verify ${e.id}`, data: `apf:verify:${e.id}` },
        { text: `FP ${e.id}`, data: `apf:fp:${e.id}` },
        { text: `Del ${e.id}`, data: `apf:del:${e.id}` },
      ]);
      return c.replyWithKeyboard(`${c.t('edges_title')}\n\n${lines.join('\n')}`, kb);
    }));

    r.onCommand('chains', guarded(adminOnly(), async (c, cmd) => {
      const scope = await listScope(c.env.DB);
      if (!scope.length) return c.reply(c.t('scope_empty'));
      const filterNode = cmd.args.trim() ? parseNodeTarget(cmd.args.trim()) : undefined;
      if (filterNode) {
        const verdict = evaluateScope(filterNode, scope);
        if (!verdict.allowed) {
          await recordAudit(c.env.DB, c.from?.id ?? 0, 'chains', filterNode, 'deny', verdict.reason);
          throw new UserError(`Blocked (out of scope): ${verdict.reason}`);
        }
      }
      const edges = await listEdges(c.env.DB, 100);
      const chains = buildAttackChains(edges, filterNode, 8);
      if (!chains.length) return c.reply(c.t('chains_empty'));
      const lines = chains.map((ch, idx) => {
        const pathStr = ch.nodes.map((n) => `<code>${escapeHtml(n)}</code>`).join(' → ');
        const techs = ch.edges.map((e) => escapeHtml(e.technique)).join(', ');
        return `${idx + 1}. [<b>${escapeHtml(ch.maxSeverity)}</b> | score ${ch.score}] ${pathStr}\n   MITRE: ${techs}`;
      });
      await recordAudit(c.env.DB, c.from?.id ?? 0, 'chains', filterNode ?? 'all-in-scope', 'allow', `${chains.length} chain(s)`);
      return c.reply(`${c.t('chains_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCommand('audit', guarded(adminOnly(), async (c, cmd) => {
      const n = Math.min(20, Math.max(1, Number(cmd.args.trim()) || 10));
      const { results } = await c.env.DB.prepare(
        'SELECT actor_id, action, target, decision, reason, created_at FROM apf_audit ORDER BY id DESC LIMIT ?',
      )
        .bind(n)
        .all<{ actor_id: number; action: string; target: string; decision: string; reason: string; created_at: number }>();
      if (!results.length) return c.reply(c.t('audit_empty'));
      const lines = results.map(
        (row) =>
          `• [<b>${escapeHtml(row.decision.toUpperCase())}</b>] <code>${escapeHtml(row.action)}</code> ` +
          `<code>${escapeHtml(row.target)}</code> — ${escapeHtml(row.reason)}`,
      );
      return c.reply(`${c.t('audit_title')}\n\n${lines.join('\n')}`);
    }));

    r.onCallbackPrefix('apf:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) {
        await c.answer(c.t('admins_only'), { show_alert: true });
        return;
      }
      const [op, edgeId] = rest.split(':');
      if (!op || !edgeId) return c.answer(c.t('triage_missing'), { show_alert: true });
      const actor = c.from?.id ?? 0;
      if (op === 'del') {
        const res = await c.env.DB.prepare('DELETE FROM apf_edges WHERE id = ?').bind(edgeId).run();
        if (!res.meta.changes) return c.answer(c.t('triage_missing'), { show_alert: true });
        await recordAudit(c.env.DB, actor, 'edge_triage', edgeId, 'allow', 'deleted');
        await c.answer(c.t('triage_deleted', { id: edgeId }));
        return c.reply(c.t('triage_deleted', { id: escapeHtml(edgeId) }));
      }
      const nextStatus = op === 'verify' ? 'verified' : op === 'fp' ? 'false_positive' : null;
      if (!nextStatus) return c.answer(c.t('triage_missing'), { show_alert: true });
      const res = await c.env.DB.prepare('UPDATE apf_edges SET status = ? WHERE id = ?').bind(nextStatus, edgeId).run();
      if (!res.meta.changes) return c.answer(c.t('triage_missing'), { show_alert: true });
      await recordAudit(c.env.DB, actor, 'edge_triage', edgeId, 'allow', nextStatus);
      await c.answer(c.t('triage_updated', { id: edgeId, status: nextStatus }));
      return c.reply(c.t('triage_updated', { id: escapeHtml(edgeId), status: escapeHtml(nextStatus) }));
    });
  },
  routes: [
    { method: 'POST', path: '/ingest', handler: handleLabIngest },
  ],
  endpoints: {
    graph: graphEndpoint,
  },
  tasks: {
    chain_alert: sendChainAlert,
  },
  schedules: {
    '0 3 * * *': async (c) => {
      await runRetentionCleanup(c);
    },
  },
  cleanup: runRetentionCleanup,
  privacy: {
    tr: 'Attack Path Forge yalnızca yetkili lab kapsam hedeflerini, pasif saldırı kenar özetlerini ve denetim kayıtlarını saklar; /forget tüm kayıtlarınızı siler.',
    en: 'Attack Path Forge stores only authorized lab scope entries, passive attack-graph edge summaries, and audit logs; /forget deletes all your records.',
  },
  async forget(db, userId) {
    await db.prepare('DELETE FROM apf_edges WHERE owner_id = ?').bind(userId).run();
    await db.prepare('DELETE FROM apf_scope WHERE added_by = ?').bind(userId).run();
    await db.prepare('DELETE FROM apf_audit WHERE actor_id = ?').bind(userId).run();
  },
});

export { envOf };
