import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  auditSpecText,
  fetchPassiveSpec,
  normalizeScopePattern,
  normalizeSpecName,
  validateInScopeUrl,
} from './auditor.js';
import {
  buildReportForSpec,
  deleteFinding,
  deleteScope,
  deleteSpec,
  forgetAllOwnerData,
  getDiffForSpec,
  getSpec,
  listAuditLogs,
  listFindings,
  listScopePatterns,
  listScopes,
  listSpecs,
  persistAudit,
  recordAudit,
  updateFindingStatus,
  upsertScope,
  upsertSpec,
  VALID_STATUSES,
} from './store.js';

const ROE_TEXT =
  '<b>API Spec Auditor — Rules of Engagement (RoE)</b>\n\n' +
  '1. <b>Scope First (Fail-Closed):</b> Empty allow-list or out-of-scope host = zero remote requests.\n' +
  '2. <b>100% Passive:</b> No port scanning, brute-force, fuzzing, or exploitation. Only single passive GET to allow-listed spec URLs or offline OpenAPI/GraphQL analysis.\n' +
  '3. <b>Confidential Findings:</b> Scopes, findings, diffs, and audit logs are strictly admin-only.\n' +
  '4. <b>Full Wipe:</b> /forget deletes all your data; 30-day scheduled cleanup removes old records.\n' +
  '5. <b>Audit Log & Rate Limit:</b> Every action is logged and rate-limited.';

const sevBadge = (s) => (s === 'critical' ? '🔴' : s === 'high' ? '🟠' : s === 'medium' ? '🟡' : '🔵');

function formatDiffHtml(name, diff) {
  const lines = [`<b>Spec Drift — ${escapeHtml(name)}</b>`];
  if (diff.addedUnauthenticated.length) {
    lines.push(`\n🚨 <b>Newly Added Unauthenticated (${diff.addedUnauthenticated.length}):</b>`);
    for (const e of diff.addedUnauthenticated.slice(0, 8)) lines.push(`  • <code>${escapeHtml(e)}</code>`);
  }
  if (diff.removedAuth.length) {
    lines.push(`\n🚨 <b>Authentication Removed (${diff.removedAuth.length}):</b>`);
    for (const e of diff.removedAuth.slice(0, 8)) lines.push(`  • <code>${escapeHtml(e)}</code>`);
  }
  if (diff.newSensitiveFields.length) {
    lines.push(`\n⚠️ <b>New Sensitive Fields (${diff.newSensitiveFields.length}):</b>`);
    for (const s of diff.newSensitiveFields.slice(0, 6)) {
      lines.push(`  • <code>${escapeHtml(s.endpoint)}</code>: ${escapeHtml(s.fields.join(', '))}`);
    }
  }
  lines.push(`\n➕ Added: <b>${diff.addedEndpoints.length}</b> · ➖ Removed: <b>${diff.removedEndpoints.length}</b>`);
  return lines.join('\n');
}

export const commands = {
  roe: {
    description: 'Show Rules of Engagement (RoE)',
    run: ({ reply }) => reply(ROE_TEXT),
  },
  scope_add: {
    description: 'Add authorized domain to scope allow-list (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const parts = args.trim().split(/\s+/);
      const pattern = normalizeScopePattern(parts[0] ?? '');
      const note = parts.slice(1).join(' ').slice(0, 120);
      await upsertScope(userId, pattern, note);
      return reply(`Added to scope allow-list: <code>${escapeHtml(pattern)}</code>`);
    },
  },
  scope_list: {
    description: 'List authorized scope domains (admin)',
    async run({ userId, reply }) {
      await requireAdmin(userId);
      const rows = await listScopes(userId);
      if (!rows.length) return reply('Scope allow-list is <b>empty</b> (fail-closed). Add a domain: <code>/scope_add api.example.com</code>');
      const lines = rows.map((r) => `• <code>${escapeHtml(r.pattern)}</code>${r.note ? ` — ${escapeHtml(r.note)}` : ''}`);
      return reply(`<b>Authorized Scope Allow-List</b>\n\n${lines.join('\n')}`);
    },
  },
  scope_del: {
    description: 'Remove domain from scope allow-list (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const pattern = normalizeScopePattern(args.trim().split(/\s+/)[0] ?? '');
      await deleteScope(userId, pattern);
      return reply(`Removed from scope allow-list: <code>${escapeHtml(pattern)}</code>`);
    },
  },
  spec_add: {
    description: 'Register an in-scope spec URL (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const [rawName, rawUrl] = args.trim().split(/\s+/);
      if (!rawName || !rawUrl) throw new UserError('Usage: /spec_add <name> <https://in-scope-host/openapi.json>');
      const name = normalizeSpecName(rawName);
      const scopes = await listScopePatterns(userId);
      const check = validateInScopeUrl(rawUrl, scopes);
      if (!check.ok) {
        await recordAudit(userId, userId, 'spec_add', rawUrl, 'scope_refused', check.reason ?? '');
        return reply(`<b>Scope refused (fail-closed):</b> ${escapeHtml(check.reason ?? 'Out of scope')}`);
      }
      await upsertSpec(userId, name, check.url);
      await recordAudit(userId, userId, 'spec_add', check.url, 'ok', name);
      return reply(`Spec registered: <b>${escapeHtml(name)}</b> → <code>${escapeHtml(check.url)}</code>`);
    },
  },
  spec_list: {
    description: 'List registered API spec targets (admin)',
    async run({ userId, reply }) {
      await requireAdmin(userId);
      const rows = await listSpecs(userId);
      if (!rows.length) return reply('No registered specs yet.');
      const lines = rows.map((s) => `• <b>${escapeHtml(s.name)}</b> (<code>${escapeHtml(s.specKind)}</code>) ${escapeHtml(s.sourceUrl || '(offline)')}`);
      return reply(`<b>Registered API Spec Targets</b>\n\n${lines.join('\n')}`);
    },
  },
  spec_del: {
    description: 'Delete a registered API spec target (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const name = normalizeSpecName(args.trim().split(/\s+/)[0] ?? '');
      await deleteSpec(userId, name);
      return reply(`Spec deleted: <b>${escapeHtml(name)}</b>`);
    },
  },
  audit: {
    description: 'Run passive OWASP API Top 10 audit (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const arg = args.trim();
      if (!arg) return reply('Usage: <code>/audit &lt;spec-name&gt;</code> or paste OpenAPI JSON / GraphQL SDL.');

      let specName = 'inline-spec';
      let sourceUrl = '';
      let specText = '';

      if (/^https?:\/\//i.test(arg)) {
        const scopes = await listScopePatterns(userId);
        const check = validateInScopeUrl(arg, scopes);
        if (!check.ok) {
          await recordAudit(userId, userId, 'audit_url', arg, 'scope_refused', check.reason ?? '');
          return reply(`<b>Scope refused (fail-closed):</b> ${escapeHtml(check.reason ?? 'Out of scope')}`);
        }
        const fetched = await fetchPassiveSpec(check.url, scopes);
        specText = fetched.text;
        sourceUrl = fetched.url;
        specName = normalizeSpecName(fetched.host.replace(/[^a-z0-9]+/gi, '-').slice(0, 30));
      } else if (!arg.includes('{') && !arg.includes('\n') && /^[a-z0-9][a-z0-9_-]{1,31}$/i.test(arg)) {
        specName = normalizeSpecName(arg);
        const spec = await getSpec(userId, specName);
        if (!spec || !spec.sourceUrl) throw new UserError(`No registered URL for "${specName}".`);
        const scopes = await listScopePatterns(userId);
        const check = validateInScopeUrl(spec.sourceUrl, scopes);
        if (!check.ok) {
          await recordAudit(userId, userId, 'audit_spec', spec.sourceUrl, 'scope_refused', check.reason ?? '');
          return reply(`<b>Scope refused (fail-closed):</b> ${escapeHtml(check.reason ?? 'Out of scope')}`);
        }
        const fetched = await fetchPassiveSpec(spec.sourceUrl, scopes);
        specText = fetched.text;
        sourceUrl = fetched.url;
      } else {
        specText = arg;
      }

      const result = auditSpecText(specText);
      const { diff } = await persistAudit(userId, specName, sourceUrl, result);
      await recordAudit(userId, userId, 'audit', sourceUrl || `offline:${specName}`, 'ok', `findings=${result.findings.length}`);

      const top = result.findings.slice(0, 6).map(
        (f) => `${sevBadge(f.severity)} <b>${escapeHtml(f.owasp)}</b> <code>${escapeHtml(f.endpoint)}</code> — ${escapeHtml(f.title)}`,
      );
      const driftNote = diff?.hasCriticalDrift
        ? `\n\n🚨 <b>Drift Alert:</b> +${diff.addedUnauthenticated.length} unauth, ${diff.removedAuth.length} auth removed`
        : '';
      return reply(
        `<b>Passive API Audit Complete — ${escapeHtml(specName)}</b>\n` +
          `Kind: <code>${escapeHtml(result.specKind)}</code> · Endpoints: <b>${result.summary.endpoints.length}</b> · SHA-256: <code>${escapeHtml(result.specHash.slice(0, 12))}</code>\n` +
          `🔴 ${result.summary.counts.critical} · 🟠 ${result.summary.counts.high} · 🟡 ${result.summary.counts.medium} · 🔵 ${result.summary.counts.low}` +
          (top.length ? `\n\n${top.join('\n')}` : '') +
          driftNote,
        {
          reply_markup: inlineKeyboard([[{ text: '📋 Findings', data: 'asa:list' }, { text: '📄 Report', data: `asa:rep:${specName}` }]]),
        },
      );
    },
  },
  findings: {
    description: 'List confidential findings & triage (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const sev = args.trim().toLowerCase();
      const rows = await listFindings(userId, ['critical', 'high', 'medium', 'low'].includes(sev) ? sev : null, 8);
      if (!rows.length) return reply('No findings recorded yet.');
      const lines = rows.map(
        (f, i) => `${i + 1}. ${sevBadge(f.severity)} <b>${escapeHtml(f.owasp)}</b> [${escapeHtml(f.status)}] <code>${escapeHtml(f.endpoint)}</code> — ${escapeHtml(f.title)}`,
      );
      // Use short hash suffix (<64 bytes callback_data)
      const shortKey = rows[0].id.slice(-12);
      return reply(`<b>Confidential OWASP API Top 10 Findings</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard([
          [{ text: '✅ Confirm #1', data: `asa:c:${shortKey}` }, { text: '🟡 Accept #1', data: `asa:a:${shortKey}` }],
          [{ text: '🚫 False Pos #1', data: `asa:f:${shortKey}` }, { text: '🗑 Delete #1', data: `asa:d:${shortKey}` }],
        ]),
      });
    },
  },
  diff: {
    description: 'Show spec drift between last 2 snapshots (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const name = normalizeSpecName(args.trim().split(/\s+/)[0] ?? 'inline-spec');
      const diff = await getDiffForSpec(userId, name);
      if (!diff) return reply(`At least 2 snapshots are needed to diff <b>${escapeHtml(name)}</b>.`);
      await recordAudit(userId, userId, 'diff', name, 'ok');
      return reply(formatDiffHtml(name, diff));
    },
  },
  report: {
    description: 'Generate sanitized Markdown pentest report (admin)',
    async run({ userId, args, reply }) {
      await requireAdmin(userId);
      const name = normalizeSpecName(args.trim().split(/\s+/)[0] ?? 'inline-spec');
      const rep = await buildReportForSpec(userId, name);
      if (!rep) return reply(`No audit snapshots found for <b>${escapeHtml(name)}</b>.`);
      const preview = rep.markdown.length > 3500 ? `${rep.markdown.slice(0, 3500)}\n...` : rep.markdown;
      return reply(`<pre>${escapeHtml(preview)}</pre>`);
    },
  },
  auditlog: {
    description: 'Show recent target-touching audit logs (admin)',
    async run({ userId, reply }) {
      await requireAdmin(userId);
      const logs = await listAuditLogs(userId, 12);
      if (!logs.length) return reply('No audit log entries yet.');
      const lines = logs.map((l) => `• <b>${escapeHtml(l.action)}</b> [<code>${escapeHtml(l.outcome)}</code>] ${escapeHtml(l.target)}${l.detail ? ` (${escapeHtml(l.detail)})` : ''}`);
      return reply(`<b>Recent Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
};

export const bot = createBot({
  title: 'API Spec Auditor (MYO062 · WPT-20)',
  commands,
  callbacks: {
    'asa:': async ({ userId, rest, reply }) => {
      if (!(await isAdmin(userId))) return reply('Admins only.');
      if (rest === 'list') {
        const rows = await listFindings(userId, null, 8);
        if (!rows.length) return reply('No findings recorded yet.');
        return reply(rows.map((f) => `${sevBadge(f.severity)} <b>${escapeHtml(f.owasp)}</b> [${escapeHtml(f.status)}] <code>${escapeHtml(f.endpoint)}</code>`).join('\n'));
      }
      if (rest.startsWith('rep:')) {
        const name = normalizeSpecName(rest.slice(4));
        const rep = await buildReportForSpec(userId, name);
        if (!rep) return reply(`No report found for <b>${escapeHtml(name)}</b>.`);
        return reply(`<pre>${escapeHtml(rep.markdown.slice(0, 3500))}</pre>`);
      }
      const [code, suffix] = rest.split(':');
      if (!suffix) return;
      const rows = await listFindings(userId, null, 60);
      const match = rows.find((r) => r.id.endsWith(suffix));
      if (!match) return reply('Finding not found.');
      if (code === 'd') {
        await deleteFinding(userId, match.id);
        return reply(`Deleted finding on <code>${escapeHtml(match.endpoint)}</code>.`);
      }
      const map = { c: 'confirmed', a: 'accepted', f: 'false_positive' };
      const status = map[code];
      if (status && VALID_STATUSES.has(status)) {
        await updateFindingStatus(userId, match.id, status);
        return reply(`Finding updated → <b>${escapeHtml(status)}</b> (<code>${escapeHtml(match.endpoint)}</code>)`);
      }
    },
  },
  privacyLines: [
    'Stores authorized engagement scope domains, registered spec URLs, SHA-256 snapshot summaries, OWASP API Top 10 findings, and audit logs.',
    'All findings are strictly admin-only and permanently removed by /forget and 30-day scheduled cleanup.',
  ],
  forgetHooks: [forgetAllOwnerData],
});
