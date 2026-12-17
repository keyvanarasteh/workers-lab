import { list, log, nowSec, sha256Hex, TelegramError, UserError, escapeHtml, type BotContext, type Env, type TaskContext } from '@workers-lab/engine';
import {
  canonicalRuleString,
  evaluateRule,
  generateRollbackSnippets,
  parseRuleSpec,
  renderMarkdownReport,
  validateCidr,
  validateTrust,
  validateZoneName,
  type LintResult,
  type RequestView,
  type ZoneRecord,
} from './linter';

const REPORT_TTL_SEC = 3600;
const RETENTION_SEC = 30 * 86_400;
const ALERT_BATCH = 25;

export interface FindingRow {
  code: string;
  severity: string;
  points: number;
  message: string;
}

export interface ApprovalRow {
  admin_id: number;
  decision: string;
  note: string;
  created_at: number;
}

export interface AuditRow {
  id: number;
  actor_id: number;
  action: string;
  request_id: string | null;
  severity: string | null;
  detail: string;
  created_at: number;
}

export interface AlertPayload {
  type: 'high_risk' | 'expiring_soon' | 'expired' | 'revoked';
  requestId: string;
  severity: string;
  summary: string;
  ufwRollback?: string;
  cursor?: number;
}

export function parseAdminIds(raw: string): number[] {
  return list(raw)
    .map((s) => Number(s))
    .filter((n) => Number.isSafeInteger(n) && n > 0);
}

export function isConfiguredAdmin(userId: number, adminChatIds: string): boolean {
  return parseAdminIds(adminChatIds).includes(userId);
}

export async function tryPutCache(cache: KVNamespace, key: string, value: string, expirationTtl = REPORT_TTL_SEC): Promise<boolean> {
  try {
    await cache.put(key, value, { expirationTtl });
    return true;
  } catch (err) {
    log('warn', 'fw-change-gate kv put refused', { key, error: String(err) });
    return false;
  }
}

export async function appendAudit(
  db: D1Database,
  actorId: number,
  action: string,
  requestId: string | null,
  severity: string | null,
  detail: string,
): Promise<void> {
  await db
    .prepare('INSERT INTO fcg_audit_log (actor_id, action, request_id, severity, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(actorId, action, requestId, severity, detail.slice(0, 300), nowSec())
    .run();
}

export async function upsertZone(db: D1Database, actorId: number, nameRaw: string, cidrRaw: string, trustRaw: string): Promise<ZoneRecord> {
  const name = validateZoneName(nameRaw);
  const cidr = validateCidr(cidrRaw);
  const trust = validateTrust(trustRaw);
  const now = nowSec();
  await db
    .prepare(
      'INSERT INTO fcg_zones (name, cidr, trust, created_by, created_at) VALUES (?, ?, ?, ?, ?) ' +
      'ON CONFLICT(name) DO UPDATE SET cidr = excluded.cidr, trust = excluded.trust, created_by = excluded.created_by, created_at = excluded.created_at',
    )
    .bind(name, cidr, trust, actorId, now)
    .run();
  await appendAudit(db, actorId, 'zone_upsert', null, null, `${name} ${cidr} (${trust})`);
  return { name, cidr, trust };
}

export async function deleteZone(db: D1Database, actorId: number, nameRaw: string): Promise<boolean> {
  const name = validateZoneName(nameRaw);
  const res = await db.prepare('DELETE FROM fcg_zones WHERE name = ?').bind(name).run();
  const changed = (res.meta?.changes ?? 0) > 0;
  if (changed) await appendAudit(db, actorId, 'zone_delete', null, null, name);
  return changed;
}

export async function listZones(db: D1Database): Promise<ZoneRecord[]> {
  const { results } = await db.prepare('SELECT name, cidr, trust FROM fcg_zones ORDER BY name ASC').all<ZoneRecord>();
  return results;
}

export async function getZoneMap(db: D1Database): Promise<Map<string, ZoneRecord>> {
  const rows = await listZones(db);
  return new Map(rows.map((z) => [z.name, z]));
}

export type EnqueueFn = (task: string, input: unknown, opts?: { delay?: number }) => Promise<void>;

export async function createChangeRequest(
  env: Env,
  enqueue: EnqueueFn,
  actorId: number,
  chatId: number,
  rawSpec: string,
): Promise<{ id: string; lint: LintResult; ruleHash: string; request: RequestView }> {
  const parsed = parseRuleSpec(rawSpec);
  const zones = await getZoneMap(env.DB);
  const lint = evaluateRule(parsed, zones, { requireZones: true, requireTtl: true });

  if (lint.blocked) {
    await appendAudit(
      env.DB,
      actorId,
      'zone_refused',
      null,
      'CRITICAL',
      `Refused unknown/empty zone pair ${parsed.zoneIn}->${parsed.zoneOut}`,
    );
    throw new UserError(`Fail-closed: zone pair "${parsed.zoneIn} -> ${parsed.zoneOut}" is not in the allow-list.`);
  }

  const now = nowSec();
  const ttlHours = parsed.ttlHours!;
  const ruleHash = (await sha256Hex(canonicalRuleString(parsed))).slice(0, 16);
  const id = `FCG-${crypto.randomUUID().replace(/-/g, '').slice(0, 8).toUpperCase()}`;

  await env.DB
    .prepare(
      'INSERT INTO fcg_requests (id, requester_id, chat_id, vendor, action, src_cidr, dst_cidr, proto, port_spec, zone_in, zone_out, waf_protected, ttl_hours, reason, rule_hash, risk_score, severity, required_approvals, status, created_at) ' +
      'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .bind(
      id,
      actorId,
      chatId,
      parsed.vendor,
      parsed.action,
      parsed.srcCidr,
      parsed.dstCidr,
      parsed.proto,
      parsed.portSpec,
      parsed.zoneIn,
      parsed.zoneOut,
      parsed.wafProtected ? 1 : 0,
      ttlHours,
      parsed.reason || 'none provided',
      ruleHash,
      lint.riskScore,
      lint.severity,
      lint.requiredApprovals,
      'pending',
      now,
    )
    .run();

  if (lint.findings.length > 0) {
    const stmts = lint.findings.map((f) =>
      env.DB
        .prepare('INSERT INTO fcg_findings (request_id, code, severity, points, message) VALUES (?, ?, ?, ?, ?)')
        .bind(id, f.code, f.severity, f.points, f.message),
    );
    await env.DB.batch(stmts);
  }

  await appendAudit(
    env.DB,
    actorId,
    'propose',
    id,
    lint.severity,
    `${parsed.action} ${parsed.srcCidr}->${parsed.dstCidr} ${parsed.proto}/${parsed.portSpec} ttl=${ttlHours}h score=${lint.riskScore}`,
  );

  if (lint.severity === 'HIGH' || lint.severity === 'CRITICAL') {
    await enqueue('alert', {
      type: 'high_risk',
      requestId: id,
      severity: lint.severity,
      summary: `${parsed.action.toUpperCase()} ${parsed.srcCidr} -> ${parsed.dstCidr} (${parsed.proto}/${parsed.portSpec}) score ${lint.riskScore}/100`,
    } satisfies AlertPayload);
  }

  const request: RequestView = {
    id,
    vendor: parsed.vendor,
    action: parsed.action,
    src_cidr: parsed.srcCidr,
    dst_cidr: parsed.dstCidr,
    proto: parsed.proto,
    port_spec: parsed.portSpec,
    zone_in: parsed.zoneIn,
    zone_out: parsed.zoneOut,
    waf_protected: parsed.wafProtected ? 1 : 0,
    ttl_hours: ttlHours,
    reason: parsed.reason || 'none provided',
    rule_hash: ruleHash,
    risk_score: lint.riskScore,
    severity: lint.severity,
    required_approvals: lint.requiredApprovals,
    status: 'pending',
    created_at: now,
    approved_at: null,
    expires_at: null,
  };

  return { id, lint, ruleHash, request };
}

export async function getRequestById(db: D1Database, requestId: string): Promise<(RequestView & { requester_id: number }) | null> {
  const id = String(requestId ?? '').trim().toUpperCase();
  if (!/^FCG-[A-F0-9]{8}$/.test(id)) return null;
  return db.prepare('SELECT * FROM fcg_requests WHERE id = ?').bind(id).first<RequestView & { requester_id: number }>();
}

export async function decideChangeRequest(
  env: Env,
  adminId: number,
  requestId: string,
  decision: 'approve' | 'reject',
  note = '',
): Promise<{ status: string; approvals: number; required: number; singleAdminOverride: boolean }> {
  const req = await getRequestById(env.DB, requestId);
  if (!req) throw new UserError(`Request ${requestId} not found.`);
  if (req.status !== 'pending') throw new UserError(`Request ${req.id} is already ${req.status}.`);

  const now = nowSec();
  if (decision === 'reject') {
    await env.DB
      .prepare('INSERT INTO fcg_approvals (request_id, admin_id, decision, note, created_at) VALUES (?, ?, ?, ?, ?)')
      .bind(req.id, adminId, 'reject', note.slice(0, 120), now)
      .run();
    await env.DB
      .prepare('UPDATE fcg_requests SET status = ?, closed_at = ? WHERE id = ?')
      .bind('rejected', now, req.id)
      .run();
    await appendAudit(env.DB, adminId, 'reject', req.id, req.severity, note || 'Rejected by admin');
    return { status: 'rejected', approvals: 0, required: req.required_approvals, singleAdminOverride: false };
  }

  const { results: existing } = await env.DB
    .prepare('SELECT admin_id, decision FROM fcg_approvals WHERE request_id = ?')
    .bind(req.id)
    .all<{ admin_id: number; decision: string }>();

  const priorApprovers = new Set(existing.filter((e) => e.decision === 'approve').map((e) => e.admin_id));
  if (priorApprovers.has(adminId)) {
    throw new UserError(`Admin ${adminId} already approved ${req.id}. A second distinct admin is required.`);
  }

  const configuredAdmins = parseAdminIds(env.ADMIN_CHAT_IDS);
  const multiAdmin = configuredAdmins.length >= 2;
  if (req.required_approvals >= 2 && multiAdmin && req.requester_id === adminId) {
    await appendAudit(env.DB, adminId, 'four_eyes_blocked', req.id, req.severity, 'Self-approval blocked by four-eyes policy');
    throw new UserError('Four-eyes policy: requester cannot self-approve a HIGH/CRITICAL change.');
  }

  await env.DB
    .prepare('INSERT INTO fcg_approvals (request_id, admin_id, decision, note, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(req.id, adminId, 'approve', note.slice(0, 120), now)
    .run();

  const totalApprovals = priorApprovers.size + 1;
  const singleAdminOverride = req.required_approvals >= 2 && !multiAdmin;
  const readyToActivate = singleAdminOverride || totalApprovals >= req.required_approvals;

  if (readyToActivate) {
    const expiresAt = now + req.ttl_hours * 3600;
    await env.DB
      .prepare('UPDATE fcg_requests SET status = ?, approved_at = ?, expires_at = ? WHERE id = ?')
      .bind('active', now, expiresAt, req.id)
      .run();
    await appendAudit(
      env.DB,
      adminId,
      singleAdminOverride ? 'approve_single_override' : 'approve_active',
      req.id,
      req.severity,
      `Activated until ${new Date(expiresAt * 1000).toISOString()}`,
    );
    return { status: 'active', approvals: totalApprovals, required: req.required_approvals, singleAdminOverride };
  }

  await appendAudit(env.DB, adminId, 'approve_partial', req.id, req.severity, `Approval ${totalApprovals}/${req.required_approvals}`);
  return { status: 'pending', approvals: totalApprovals, required: req.required_approvals, singleAdminOverride: false };
}

export async function revokeChangeRequest(
  env: Env,
  enqueue: EnqueueFn,
  adminId: number,
  requestId: string,
  reason = 'Emergency revoke by admin',
): Promise<{ id: string; ufw: string }> {
  const req = await getRequestById(env.DB, requestId);
  if (!req) throw new UserError(`Request ${requestId} not found.`);
  if (req.status !== 'active' && req.status !== 'expired') {
    throw new UserError(`Request ${req.id} cannot be revoked from status "${req.status}".`);
  }
  const now = nowSec();
  await env.DB.prepare('UPDATE fcg_requests SET status = ?, closed_at = ? WHERE id = ?').bind('revoked', now, req.id).run();
  await appendAudit(env.DB, adminId, 'revoke', req.id, req.severity, reason);
  const snippets = generateRollbackSnippets(req);
  await enqueue('alert', {
    type: 'revoked',
    requestId: req.id,
    severity: req.severity,
    summary: `Revoked by admin ${adminId}: ${req.action.toUpperCase()} ${req.src_cidr} -> ${req.dst_cidr} (${req.proto}/${req.port_spec})`,
    ufwRollback: snippets.ufw,
  } satisfies AlertPayload);
  return { id: req.id, ufw: snippets.ufw };
}

export async function listRequestsByStatus(db: D1Database, statuses: string[], limit = 15): Promise<RequestView[]> {
  const placeholders = statuses.map(() => '?').join(',');
  const { results } = await db
    .prepare(`SELECT * FROM fcg_requests WHERE status IN (${placeholders}) ORDER BY created_at DESC LIMIT ?`)
    .bind(...statuses, limit)
    .all<RequestView>();
  return results;
}

export async function listExpiringSoon(db: D1Database, windowSec = 4 * 3600): Promise<RequestView[]> {
  const cutoff = nowSec() + windowSec;
  const { results } = await db
    .prepare("SELECT * FROM fcg_requests WHERE (status = 'active' AND expires_at <= ?) OR status = 'expired' ORDER BY expires_at ASC LIMIT 20")
    .bind(cutoff)
    .all<RequestView>();
  return results;
}

export async function buildCachedReport(env: Env, requestId: string): Promise<{ request: RequestView; markdown: string; snippets: ReturnType<typeof generateRollbackSnippets>; cached: boolean }> {
  const req = await getRequestById(env.DB, requestId);
  if (!req) throw new UserError(`Request ${requestId} not found.`);
  const snippets = generateRollbackSnippets(req);
  const cacheKey = `fcg:report:${req.id}:${req.status}`;
  const cachedMd = await env.CACHE.get(cacheKey);
  if (cachedMd) return { request: req, markdown: cachedMd, snippets, cached: true };

  const { results: findings } = await env.DB
    .prepare('SELECT code, severity, points, message FROM fcg_findings WHERE request_id = ? ORDER BY points DESC')
    .bind(req.id)
    .all<FindingRow>();
  const { results: approvals } = await env.DB
    .prepare('SELECT admin_id, decision, note, created_at FROM fcg_approvals WHERE request_id = ? ORDER BY created_at ASC')
    .bind(req.id)
    .all<ApprovalRow>();

  const markdown = renderMarkdownReport(req, findings, approvals);
  await tryPutCache(env.CACHE, cacheKey, markdown, REPORT_TTL_SEC);
  return { request: req, markdown, snippets, cached: false };
}

export async function runTtlSweep(c: BotContext): Promise<void> {
  const now = nowSec();
  const { results: expired } = await c.env.DB
    .prepare("SELECT * FROM fcg_requests WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ? LIMIT 25")
    .bind(now)
    .all<RequestView>();

  for (const req of expired) {
    await c.env.DB.prepare("UPDATE fcg_requests SET status = 'expired' WHERE id = ?").bind(req.id).run();
    await appendAudit(c.env.DB, 0, 'ttl_expired', req.id, req.severity, `TTL expired (${req.ttl_hours}h)`);
    const snippets = generateRollbackSnippets(req);
    await c.enqueue('alert', {
      type: 'expired',
      requestId: req.id,
      severity: req.severity,
      summary: `TTL expired (${req.ttl_hours}h): ${req.action.toUpperCase()} ${req.src_cidr} -> ${req.dst_cidr} (${req.proto}/${req.port_spec})`,
      ufwRollback: snippets.ufw,
    } satisfies AlertPayload);
  }

  const soonCutoff = now + 2 * 3600;
  const { results: soon } = await c.env.DB
    .prepare("SELECT * FROM fcg_requests WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ? LIMIT 10")
    .bind(now, soonCutoff)
    .all<RequestView>();

  for (const req of soon) {
    const mins = Math.max(1, Math.round(((req.expires_at ?? now) - now) / 60));
    await c.enqueue('alert', {
      type: 'expiring_soon',
      requestId: req.id,
      severity: req.severity,
      summary: `Rule expires in ~${mins} min: ${req.action.toUpperCase()} ${req.src_cidr} -> ${req.dst_cidr} (${req.proto}/${req.port_spec})`,
    } satisfies AlertPayload);
  }

  const staleCutoff = now - RETENTION_SEC;
  await c.env.DB
    .prepare("DELETE FROM fcg_requests WHERE status IN ('rejected', 'revoked', 'expired') AND created_at < ?")
    .bind(staleCutoff)
    .run();
  await c.env.DB.prepare('DELETE FROM fcg_audit_log WHERE created_at < ?').bind(staleCutoff).run();
}

export async function sendAdminAlert(input: unknown, c: TaskContext): Promise<void> {
  const payload = (input ?? {}) as AlertPayload;
  if (!payload.requestId) return;
  const admins = parseAdminIds(c.env.ADMIN_CHAT_IDS).sort((a, b) => a - b);
  const start = payload.cursor ?? Number.MIN_SAFE_INTEGER;
  const batch = admins.filter((id) => id > start).slice(0, ALERT_BATCH);
  if (batch.length === 0) return;

  const badge =
    payload.type === 'expired' ? 'TTL EXPIRED — ROLLBACK REQUIRED'
      : payload.type === 'expiring_soon' ? 'TTL EXPIRING SOON'
        : payload.type === 'revoked' ? 'RULE REVOKED'
          : `HIGH/CRITICAL PROPOSAL (${payload.severity})`;

  const text =
    `<b>[FCG] ${escapeHtml(badge)}</b>\n` +
    `ID: <code>${escapeHtml(payload.requestId)}</code>\n` +
    `${escapeHtml(payload.summary)}` +
    (payload.ufwRollback ? `\n\n<b>Rollback CLI:</b>\n<code>${escapeHtml(payload.ufwRollback)}</code>` : '');

  let last = start;
  for (const chatId of batch) {
    try {
      await c.api.sendMessage({ chat_id: chatId, text, parse_mode: 'HTML' });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('alert', { ...payload, cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'fw-change-gate alert failed', { chatId, error: String(err) });
    }
    last = chatId;
  }

  if (admins.some((id) => id > last)) {
    await c.enqueue('alert', { ...payload, cursor: last }, { delay: 1 });
  }
}

export async function listAuditLogs(db: D1Database, limit = 15): Promise<AuditRow[]> {
  const { results } = await db
    .prepare('SELECT id, actor_id, action, request_id, severity, detail, created_at FROM fcg_audit_log ORDER BY id DESC LIMIT ?')
    .bind(limit)
    .all<AuditRow>();
  return results;
}

export async function forgetAllUserData(db: D1Database, userId: number): Promise<void> {
  const { results: owned } = await db
    .prepare('SELECT id FROM fcg_requests WHERE requester_id = ? OR chat_id = ?')
    .bind(userId, userId)
    .all<{ id: string }>();

  for (const row of owned) {
    await db.prepare('DELETE FROM fcg_findings WHERE request_id = ?').bind(row.id).run();
    await db.prepare('DELETE FROM fcg_approvals WHERE request_id = ?').bind(row.id).run();
    await db.prepare('DELETE FROM fcg_audit_log WHERE request_id = ?').bind(row.id).run();
  }
  await db.prepare('DELETE FROM fcg_requests WHERE requester_id = ? OR chat_id = ?').bind(userId, userId).run();
  await db.prepare('DELETE FROM fcg_approvals WHERE admin_id = ?').bind(userId).run();
  await db.prepare('DELETE FROM fcg_zones WHERE created_by = ?').bind(userId).run();
  await db.prepare('DELETE FROM fcg_audit_log WHERE actor_id = ?').bind(userId).run();
}
