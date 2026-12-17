import {
  adminOnly,
  defineEndpoint,
  defineModule,
  envOf,
  escapeHtml,
  guarded,
  hex,
  hmacSha256,
  HttpError,
  json,
  nowSec,
  problem,
  safeEqual,
  UserError,
  type AppContext,
  type EndpointContext,
} from '@workers-lab/engine';
import {
  evaluateRule,
  generateRollbackSnippets,
  parseRuleSpec,
  type RequestView,
} from './linter';
import { en, tr } from './locales';
import {
  buildCachedReport,
  createChangeRequest,
  decideChangeRequest,
  deleteZone,
  forgetAllUserData,
  isConfiguredAdmin,
  listAuditLogs,
  listExpiringSoon,
  listRequestsByStatus,
  listZones,
  revokeChangeRequest,
  runTtlSweep,
  sendAdminAlert,
  upsertZone,
} from './store';

function requireEndpointAdmin(c: EndpointContext): void {
  if (!isConfiguredAdmin(c.user.id, c.env.ADMIN_CHAT_IDS)) {
    throw new HttpError(403, 'Admins only');
  }
}

async function requireCallbackAdmin(c: AppContext): Promise<boolean> {
  if (c.userId !== null && isConfiguredAdmin(c.userId, c.env.ADMIN_CHAT_IDS)) return true;
  await c.answer(c.t('admins_only'), { show_alert: true });
  return false;
}

function formatRequestCard(req: RequestView, findingsCount?: number): string {
  const exp = req.expires_at ? new Date(req.expires_at * 1000).toISOString().slice(0, 16) + 'Z' : '-';
  const fc = findingsCount === undefined ? '' : ` | Findings: ${findingsCount}`;
  return (
    `<b>${escapeHtml(req.id)}</b> [${escapeHtml(req.status.toUpperCase())}] — ` +
    `<b>${escapeHtml(req.severity)}</b> (${req.risk_score}/100)\n` +
    `<code>${escapeHtml(req.action)} ${escapeHtml(req.src_cidr)} → ${escapeHtml(req.dst_cidr)} (${escapeHtml(req.proto)}/${escapeHtml(req.port_spec)})</code>\n` +
    `Zones: <code>${escapeHtml(req.zone_in)}→${escapeHtml(req.zone_out)}</code> | TTL: ${req.ttl_hours}h | Exp: ${escapeHtml(exp)}${fc}\n` +
    `Reason: ${escapeHtml(req.reason)}`
  );
}

const dashboardEndpoint = defineEndpoint('dashboard', async (_input: Record<string, unknown>, c: EndpointContext) => {
  requireEndpointAdmin(c);
  const [zones, pending, active, expiring, audit] = await Promise.all([
    listZones(c.env.DB),
    listRequestsByStatus(c.env.DB, ['pending'], 20),
    listRequestsByStatus(c.env.DB, ['active'], 20),
    listExpiringSoon(c.env.DB, 4 * 3600),
    listAuditLogs(c.env.DB, 15),
  ]);
  return {
    adminId: c.user.id,
    zones,
    pending,
    active,
    expiring,
    audit,
  };
});

const lintRuleEndpoint = defineEndpoint('lintRule', async (input: Record<string, unknown>, c: EndpointContext) => {
  const raw = String(input.rule ?? '').trim();
  if (!raw) throw new UserError('Provide a rule string or JSON object.');
  const parsed = parseRuleSpec(raw);
  const zones = await listZones(c.env.DB);
  const zoneMap = new Map(zones.map((z) => [z.name, z]));
  return evaluateRule(parsed, zoneMap, { requireZones: false, requireTtl: false });
});

const proposeRuleEndpoint = defineEndpoint('proposeRule', async (input: Record<string, unknown>, c: EndpointContext) => {
  requireEndpointAdmin(c);
  const raw = String(input.rule ?? '').trim();
  if (!raw) throw new UserError('Provide a rule specification.');
  const res = await createChangeRequest(
    c.env,
    (t, data, opts) => c.enqueue(t, data, opts),
    c.user.id,
    c.user.id,
    raw,
  );
  return {
    id: res.id,
    riskScore: res.lint.riskScore,
    severity: res.lint.severity,
    requiredApprovals: res.lint.requiredApprovals,
    findings: res.lint.findings,
    ruleHash: res.ruleHash,
  };
});

const decideRuleEndpoint = defineEndpoint('decideRule', async (input: Record<string, unknown>, c: EndpointContext) => {
  requireEndpointAdmin(c);
  const id = String(input.id ?? '').trim();
  const decision = String(input.decision ?? '').trim() === 'reject' ? 'reject' : 'approve';
  const note = String(input.note ?? '').trim();
  return decideChangeRequest(c.env, c.user.id, id, decision, note);
});

const revokeRuleEndpoint = defineEndpoint('revokeRule', async (input: Record<string, unknown>, c: EndpointContext) => {
  requireEndpointAdmin(c);
  const id = String(input.id ?? '').trim();
  const reason = String(input.reason ?? 'Revoked from Mini App').trim();
  return revokeChangeRequest(c.env, (t, d, o) => c.enqueue(t, d, o), c.user.id, id, reason);
});

const manageZoneEndpoint = defineEndpoint('manageZone', async (input: Record<string, unknown>, c: EndpointContext) => {
  requireEndpointAdmin(c);
  const op = String(input.op ?? 'add');
  if (op === 'delete') {
    const deleted = await deleteZone(c.env.DB, c.user.id, String(input.name ?? ''));
    return { deleted };
  }
  const zone = await upsertZone(c.env.DB, c.user.id, String(input.name ?? ''), String(input.cidr ?? ''), String(input.trust ?? ''));
  return { zone };
});

const getReportEndpoint = defineEndpoint('getReport', async (input: Record<string, unknown>, c: EndpointContext) => {
  requireEndpointAdmin(c);
  const id = String(input.id ?? '').trim();
  return buildCachedReport(c.env, id);
});

export default defineModule({
  name: 'fw-change-gate',
  commands: [
    { command: 'policy', description: { tr: 'Değişiklik politikası ve risk puanlaması', en: 'Change-control policy and risk rubric' } },
    { command: 'lint', description: { tr: 'Kuralı anlık risk analizinden geçir', en: 'Run instant offline risk analysis on a rule' } },
    { command: 'zone_add', description: { tr: 'İzinli firewall zone ekle/güncelle', en: 'Add or update an allow-listed zone' }, admin: true },
    { command: 'zone_list', description: { tr: 'İzinli zone listesini göster', en: 'List allow-listed firewall zones' }, admin: true },
    { command: 'zone_del', description: { tr: 'İzinli zone sil', en: 'Delete an allow-listed zone' }, admin: true },
    { command: 'propose', description: { tr: 'Kural değişiklik talebi aç', en: 'Submit a firewall rule change proposal' }, admin: true },
    { command: 'pending', description: { tr: 'Onay bekleyen talepler', en: 'List pending approval requests' }, admin: true },
    { command: 'active', description: { tr: 'Aktif TTL kuralları', en: 'List active TTL rules' }, admin: true },
    { command: 'expiring', description: { tr: 'Süresi dolan veya yaklaşan kurallar', en: 'List expiring or overdue rules' }, admin: true },
    { command: 'rollback', description: { tr: 'Geri alma CLI ve rapor üret', en: 'Generate rollback CLI and Markdown report' }, admin: true },
    { command: 'auditlog', description: { tr: 'Son denetim kayıtlarını göster', en: 'View recent change-control audit log' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('policy', (c) => c.reply(c.t('policy_text')));

    r.onCommand('lint', async (c, cmd) => {
      const raw = cmd.args.trim();
      if (!raw) {
        throw new UserError(
          'Usage: /lint src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=4h reason="SSH patch"',
        );
      }
      const parsed = parseRuleSpec(raw);
      const zones = await listZones(c.env.DB);
      const res = evaluateRule(parsed, new Map(zones.map((z) => [z.name, z])), { requireZones: false, requireTtl: false });
      const lines = res.findings.length
        ? res.findings.map((f) => `• <b>${escapeHtml(f.code)}</b> (${escapeHtml(f.severity)}, +${f.points}): ${escapeHtml(f.message)}`)
        : ['• No risk findings detected.'];
      return c.reply(
        `<b>Dry-Run Risk Lint</b> — <b>${escapeHtml(res.severity)}</b> (${res.riskScore}/100)\n` +
        `Approvals needed: ${res.requiredApprovals}\n` +
        `<code>${escapeHtml(parsed.action)} ${escapeHtml(parsed.srcCidr)} → ${escapeHtml(parsed.dstCidr)} (${escapeHtml(parsed.proto)}/${escapeHtml(parsed.portSpec)})</code>\n\n` +
        lines.join('\n'),
      );
    });

    r.onCommand('zone_add', guarded(adminOnly(), async (c, cmd) => {
      const [name, cidr, trust] = cmd.args.trim().split(/\s+/);
      if (!name || !cidr || !trust) {
        throw new UserError('Usage: /zone_add <name> <cidr> <edge|dmz|internal|mgmt>');
      }
      const z = await upsertZone(c.env.DB, c.userId ?? 0, name, cidr, trust);
      return c.reply(c.t('zone_saved', { name: escapeHtml(z.name), cidr: escapeHtml(z.cidr), trust: escapeHtml(z.trust) }));
    }));

    r.onCommand('zone_list', guarded(adminOnly(), async (c) => {
      const zones = await listZones(c.env.DB);
      if (!zones.length) return c.reply(c.t('zones_empty'));
      const lines = zones.map((z) => `• <b>${escapeHtml(z.name)}</b> — <code>${escapeHtml(z.cidr)}</code> (${escapeHtml(z.trust)})`);
      return c.reply(`${c.t('zones_header')}\n\n${lines.join('\n')}`);
    }));

    r.onCommand('zone_del', guarded(adminOnly(), async (c, cmd) => {
      const name = cmd.args.trim();
      if (!name) throw new UserError('Usage: /zone_del <name>');
      const ok = await deleteZone(c.env.DB, c.userId ?? 0, name);
      return c.reply(c.t(ok ? 'zone_deleted' : 'zone_missing', { name: escapeHtml(name) }));
    }));

    r.onCommand('propose', guarded(adminOnly(), async (c, cmd) => {
      const raw = cmd.args.trim();
      if (!raw) throw new UserError('Usage: /propose src=... dst=... proto=tcp port=443 action=allow zone_in=edge zone_out=dmz ttl=4h reason="Enable portal"');
      const res = await createChangeRequest(
        c.env,
        (t, data, opts) => c.core.enqueue(t, data, opts),
        c.userId ?? 0,
        c.chatId ?? (c.userId ?? 0),
        raw,
      );
      const findingsLines = res.lint.findings.length
        ? res.lint.findings.map((f) => `• <b>${escapeHtml(f.code)}</b> (+${f.points}): ${escapeHtml(f.message)}`).join('\n')
        : '• No risk findings.';
      return c.replyWithKeyboard(
        `${formatRequestCard(res.request, res.lint.findings.length)}\n` +
        `SHA-256: <code>${escapeHtml(res.ruleHash)}</code> | Required approvals: ${res.lint.requiredApprovals}\n\n` +
        `${findingsLines}`,
        [[
          { text: 'Approve', data: `fcg:ok:${res.id}` },
          { text: 'Reject', data: `fcg:no:${res.id}` },
          { text: 'Rollback', data: `fcg:rb:${res.id}` },
        ]],
      );
    }));

    r.onCommand('pending', guarded(adminOnly(), async (c) => {
      const rows = await listRequestsByStatus(c.env.DB, ['pending'], 5);
      if (!rows.length) return c.reply(c.t('no_records'));
      for (const req of rows) {
        await c.replyWithKeyboard(formatRequestCard(req), [[
          { text: 'Approve', data: `fcg:ok:${req.id}` },
          { text: 'Reject', data: `fcg:no:${req.id}` },
        ]]);
      }
      return null;
    }));

    r.onCommand('active', guarded(adminOnly(), async (c) => {
      const rows = await listRequestsByStatus(c.env.DB, ['active'], 5);
      if (!rows.length) return c.reply(c.t('no_records'));
      for (const req of rows) {
        await c.replyWithKeyboard(formatRequestCard(req), [[
          { text: 'Revoke Now', data: `fcg:rv:${req.id}` },
          { text: 'Rollback CLI', data: `fcg:rb:${req.id}` },
        ]]);
      }
      return null;
    }));

    r.onCommand('expiring', guarded(adminOnly(), async (c) => {
      const rows = await listExpiringSoon(c.env.DB, 4 * 3600);
      if (!rows.length) return c.reply(c.t('no_records'));
      const lines = rows.map((req) => formatRequestCard(req));
      return c.replyChunked(lines.join('\n\n'));
    }));

    r.onCommand('rollback', guarded(adminOnly(), async (c, cmd) => {
      const id = cmd.args.trim().toUpperCase();
      if (!id) throw new UserError('Usage: /rollback FCG-XXXXXXXX');
      const { request, snippets, cached } = await buildCachedReport(c.env, id);
      return c.replyChunked(
        `${c.t('rollback_title', { id: escapeHtml(request.id) })}${cached ? ' (cached)' : ''}\n\n` +
        `<b>UFW:</b>\n<code>${escapeHtml(snippets.ufw)}</code>\n\n` +
        `<b>nftables:</b>\n<code>${escapeHtml(snippets.nftables)}</code>\n\n` +
        `<b>FortiGate:</b>\n<pre>${escapeHtml(snippets.fortigate)}</pre>`,
      );
    }));

    r.onCommand('auditlog', guarded(adminOnly(), async (c) => {
      const rows = await listAuditLogs(c.env.DB, 12);
      if (!rows.length) return c.reply(c.t('no_records'));
      const lines = rows.map((a) => {
        const ts = new Date(a.created_at * 1000).toISOString().slice(11, 19);
        return `• <code>${ts}</code> actor=<code>${a.actor_id}</code> <b>${escapeHtml(a.action)}</b> ${a.request_id ? `<code>${escapeHtml(a.request_id)}</code> ` : ''}— ${escapeHtml(a.detail)}`;
      });
      return c.replyChunked(`${c.t('audit_header')}\n\n${lines.join('\n')}`);
    }));

    r.onCallbackPrefix('fcg:ok:', async (c, { rest }) => {
      if (!(await requireCallbackAdmin(c))) return;
      try {
        const out = await decideChangeRequest(c.env, c.userId!, rest, 'approve');
        await c.answer(out.status === 'active' ? 'Rule activated!' : `Approval ${out.approvals}/${out.required} recorded.`);
        return c.reply(
          `<b>${escapeHtml(rest)}</b>: status=<code>${escapeHtml(out.status)}</code> (${out.approvals}/${out.required})` +
          (out.singleAdminOverride ? ' [single-admin override]' : ''),
        );
      } catch (err) {
        if (err instanceof UserError) return c.answer(err.message, { show_alert: true });
        throw err;
      }
    });

    r.onCallbackPrefix('fcg:no:', async (c, { rest }) => {
      if (!(await requireCallbackAdmin(c))) return;
      try {
        await decideChangeRequest(c.env, c.userId!, rest, 'reject');
        await c.answer('Request rejected.');
        return c.reply(`<b>${escapeHtml(rest)}</b>: <code>REJECTED</code> by admin ${c.userId}.`);
      } catch (err) {
        if (err instanceof UserError) return c.answer(err.message, { show_alert: true });
        throw err;
      }
    });

    r.onCallbackPrefix('fcg:rv:', async (c, { rest }) => {
      if (!(await requireCallbackAdmin(c))) return;
      try {
        const out = await revokeChangeRequest(c.env, (t, d, o) => c.core.enqueue(t, d, o), c.userId!, rest);
        await c.answer('Rule revoked.');
        return c.reply(`<b>${escapeHtml(out.id)}</b> REVOKED.\n<code>${escapeHtml(out.ufw)}</code>`);
      } catch (err) {
        if (err instanceof UserError) return c.answer(err.message, { show_alert: true });
        throw err;
      }
    });

    r.onCallbackPrefix('fcg:rb:', async (c, { rest }) => {
      if (!(await requireCallbackAdmin(c))) return;
      try {
        const { snippets } = await buildCachedReport(c.env, rest);
        await c.answer();
        return c.reply(`<b>Rollback (${escapeHtml(rest)})</b>\n<code>${escapeHtml(snippets.ufw)}</code>`);
      } catch (err) {
        if (err instanceof UserError) return c.answer(err.message, { show_alert: true });
        throw err;
      }
    });
  },
  schedules: {
    '0 */2 * * *': runTtlSweep,
  },
  tasks: {
    alert: sendAdminAlert,
  },
  endpoints: {
    dashboard: dashboardEndpoint,
    lintRule: lintRuleEndpoint,
    proposeRule: proposeRuleEndpoint,
    decideRule: decideRuleEndpoint,
    revokeRule: revokeRuleEndpoint,
    manageZone: manageZoneEndpoint,
    getReport: getReportEndpoint,
  },
  routes: [
    {
      method: 'POST',
      path: '/ingest',
      handler: async (req, env, ctx) => {
        const { INGEST_HMAC_SECRET } = envOf<{ INGEST_HMAC_SECRET?: string }>({ env });
        if (!INGEST_HMAC_SECRET) {
          return problem(401, 'Ingest disabled', 'INGEST_HMAC_SECRET is not configured.');
        }

        const tsRaw = req.headers.get('x-fcg-timestamp') ?? '';
        const sigRaw = (req.headers.get('x-fcg-signature') ?? '').trim().toLowerCase();
        const ts = Number(tsRaw);
        if (!tsRaw || !Number.isInteger(ts) || Math.abs(nowSec() - ts) > 300) {
          return problem(401, 'Invalid or expired timestamp');
        }

        const bodyText = await req.text();
        if (bodyText.length > 8192) return problem(413, 'Payload too large');

        const expected = `sha256=${hex(await hmacSha256(INGEST_HMAC_SECRET, `${ts}.${bodyText}`))}`;
        if (!sigRaw || !safeEqual(sigRaw, expected)) {
          return problem(401, 'Invalid HMAC signature');
        }

        let parsedBody: Record<string, unknown>;
        try {
          parsedBody = JSON.parse(bodyText) as Record<string, unknown>;
        } catch {
          return problem(400, 'Body must be valid JSON');
        }
        const ruleStr = typeof parsedBody.rule === 'string'
          ? parsedBody.rule
          : typeof parsedBody.rule === 'object' && parsedBody.rule !== null
            ? JSON.stringify(parsedBody.rule)
            : '';
        if (!ruleStr) return problem(400, 'Missing rule field');

        const actorId = Number.isSafeInteger(Number(parsedBody.actorId)) && Number(parsedBody.actorId) > 0
          ? Number(parsedBody.actorId)
          : 0;

        try {
          const created = await createChangeRequest(
            env,
            async (task, input, opts) => {
              await env.TASKS.send(
                { name: task, input, enqueuedAt: nowSec() },
                opts?.delay ? { delaySeconds: opts.delay } : undefined,
              );
            },
            actorId,
            actorId,
            ruleStr,
          );
          ctx.waitUntil(Promise.resolve());
          return json({
            ok: true,
            id: created.id,
            riskScore: created.lint.riskScore,
            severity: created.lint.severity,
            requiredApprovals: created.lint.requiredApprovals,
            findings: created.lint.findings,
          }, { status: 201 });
        } catch (err) {
          if (err instanceof UserError) return problem(400, 'Rule rejected', err.message);
          throw err;
        }
      },
    },
  ],
  privacy: {
    tr: 'fw-change-gate yalnızca tanımlanan zone izin listelerini, kural değişiklik taleplerini (SHA-256 özeti), risk bulgularını, admin onaylarını ve 30 gün saklanan denetim kayıtlarını tutar; /forget ile silinir.',
    en: 'fw-change-gate stores configured firewall zone allow-lists, change-control tickets (with SHA-256 digests), risk findings, admin approvals, and 30-day audit logs; all user records are wiped by /forget.',
  },
  async forget(db, userId) {
    await forgetAllUserData(db, userId);
  },
  async cleanup(c) {
    await runTtlSweep(c);
  },
});
