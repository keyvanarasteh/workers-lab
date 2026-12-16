import {
  UserError,
  hex,
  hmacSha256,
  isPublicTarget,
  log,
  normalizeUrl,
  nowSec,
  rateLimit,
  sha256Hex,
  type Env,
} from '@workers-lab/engine';

export interface LedgerEnv extends Env {
  LAB_INGEST_SECRET?: string;
}

export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CHECK_KINDS = [
  'hsts',
  'csp',
  'xfo',
  'nosniff',
  'cors-strict',
  'cookie-flags',
  'security-txt',
] as const;
export type CheckKind = (typeof CHECK_KINDS)[number];

export interface FindingRow {
  id: number;
  title: string;
  severity: Severity;
  check_kind: CheckKind;
  target_url: string;
  status: 'open' | 'fixed' | 'regressed';
  baseline_hash: string;
  last_hash: string;
  last_detail: string;
  created_by: number;
  created_at: number;
  checked_at: number;
}

export async function recordAudit(
  db: D1Database,
  actorId: number,
  action: string,
  target: string,
  detail = '',
  now = nowSec(),
): Promise<void> {
  await db
    .prepare('INSERT INTO rl_audit_log (actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(actorId, action, target.slice(0, 200), detail.slice(0, 200), now)
    .run();
}

export function validateScopeDomain(raw: string): string {
  const domain = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!domain || domain.includes('/') || domain.includes(':') || domain.includes('@')) {
    throw new UserError('Provide a plain domain name (e.g. portal.example.com), without scheme or path.');
  }
  if (
    domain === 'localhost' ||
    /\.(localhost|local|internal|lan|home|corp)$/.test(domain) ||
    !/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(domain)
  ) {
    throw new UserError('Scope domain must be a valid public domain name.');
  }
  return domain;
}

export function hostMatchesScope(hostname: string, scopeDomains: readonly string[]): boolean {
  const host = hostname.toLowerCase();
  return scopeDomains.some((d) => host === d || host.endsWith(`.${d}`));
}

/**
 * MYO062 Rule #1 (Scope First, Fail Closed):
 * Verifies URL syntax, public SSRF safety (`isPublicTarget`), non-empty `rl_scope`, and domain membership.
 */
export async function assertTargetInScope(
  db: D1Database,
  rawUrl: string,
  actorId: number,
  now = nowSec(),
): Promise<{ url: string; host: string }> {
  const normalized = normalizeUrl(rawUrl);
  if (!normalized || !isPublicTarget(normalized)) {
    await recordAudit(db, actorId, 'scope_refused', rawUrl, 'invalid-or-private-url', now);
    throw new UserError('Target URL must be a valid public http(s) URL.');
  }
  const host = new URL(normalized).hostname.toLowerCase();
  const { results } = await db.prepare('SELECT domain FROM rl_scope').all<{ domain: string }>();
  if (!results.length) {
    await recordAudit(db, actorId, 'scope_refused', host, 'empty-scope', now);
    throw new UserError('Engagement scope is empty. Add an authorized domain with /scope_add first.');
  }
  const domains = results.map((r) => r.domain);
  if (!hostMatchesScope(host, domains)) {
    await recordAudit(db, actorId, 'scope_refused', host, 'out-of-scope', now);
    throw new UserError(`Target host "${host}" is outside the authorized engagement scope.`);
  }
  return { url: normalized, host };
}

export function parseCheckKind(raw: string): CheckKind {
  const kind = raw.trim().toLowerCase() as CheckKind;
  if (!CHECK_KINDS.includes(kind)) {
    throw new UserError(`Check kind must be one of: ${CHECK_KINDS.join(', ')}`);
  }
  return kind;
}

export function parseSeverity(raw: string): Severity {
  const sev = raw.trim().toLowerCase() as Severity;
  if (!SEVERITIES.includes(sev)) {
    throw new UserError(`Severity must be one of: ${SEVERITIES.join(', ')}`);
  }
  return sev;
}

export function evaluatePassiveResponse(
  kind: CheckKind,
  status: number,
  getHeader: (name: string) => string | null,
  bodySnippet = '',
): { fixed: boolean; detail: string; canonicalEvidence: string } {
  const h = (name: string) => (getHeader(name) ?? '').trim();

  switch (kind) {
    case 'hsts': {
      const val = h('strict-transport-security');
      const m = /max-age=(\d+)/i.exec(val);
      const maxAge = m ? Number(m[1]) : 0;
      const fixed = maxAge >= 10_886_400;
      return {
        fixed,
        detail: fixed ? `HSTS active (max-age=${maxAge})` : `Missing or weak HSTS (${val || 'none'})`,
        canonicalEvidence: `${kind}|${status}|${val}`,
      };
    }
    case 'csp': {
      const val = h('content-security-policy');
      const hasEval = /'unsafe-eval'/i.test(val);
      const fixed = val.length > 0 && !hasEval;
      return {
        fixed,
        detail: fixed ? 'CSP present without unsafe-eval' : val ? "CSP contains 'unsafe-eval'" : 'Missing CSP header',
        canonicalEvidence: `${kind}|${status}|${val}`,
      };
    }
    case 'xfo': {
      const xfo = h('x-frame-options');
      const csp = h('content-security-policy');
      const fixed = /^(deny|sameorigin)$/i.test(xfo) || /frame-ancestors\s+/i.test(csp);
      return {
        fixed,
        detail: fixed ? `Frame protection active (${xfo || 'CSP frame-ancestors'})` : 'Missing X-Frame-Options / frame-ancestors',
        canonicalEvidence: `${kind}|${status}|${xfo}|${csp}`,
      };
    }
    case 'nosniff': {
      const val = h('x-content-type-options');
      const fixed = val.toLowerCase() === 'nosniff';
      return {
        fixed,
        detail: fixed ? 'X-Content-Type-Options: nosniff' : `Missing nosniff (${val || 'none'})`,
        canonicalEvidence: `${kind}|${status}|${val}`,
      };
    }
    case 'cors-strict': {
      const val = h('access-control-allow-origin');
      const fixed = val !== '*' && val.toLowerCase() !== 'null';
      return {
        fixed,
        detail: fixed ? `CORS origin restricted (${val || 'absent'})` : `Permissive CORS (${val})`,
        canonicalEvidence: `${kind}|${status}|${val}`,
      };
    }
    case 'cookie-flags': {
      const val = h('set-cookie');
      const fixed = !val || (/;\s*secure/i.test(val) && /;\s*httponly/i.test(val));
      return {
        fixed,
        detail: fixed ? (val ? 'Cookie has Secure + HttpOnly' : 'No Set-Cookie issued') : 'Cookie missing Secure or HttpOnly',
        canonicalEvidence: `${kind}|${status}|${val ? 'cookie-checked' : 'no-cookie'}`,
      };
    }
    case 'security-txt': {
      const snippet = bodySnippet.slice(0, 1024);
      const fixed = status === 200 && /(?:^|\n)contact:\s*\S+/im.test(snippet);
      return {
        fixed,
        detail: fixed ? 'security.txt reachable with Contact:' : `Missing valid security.txt (HTTP ${status})`,
        canonicalEvidence: `${kind}|${status}|${fixed ? 'contact-ok' : 'missing'}`,
      };
    }
  }
}

export interface ProbeOutcome {
  previousStatus: FindingRow['status'];
  nextStatus: FindingRow['status'];
  evidenceHash: string;
  detail: string;
}

/**
 * Executes a single passive GET (`redirect: 'manual'`, 6s timeout) for an in-scope finding,
 * records a SHA-256 evidence hash, and updates finding + audit tables.
 */
export async function runPassiveProbe(
  db: D1Database,
  finding: FindingRow,
  actorId: number,
  now = nowSec(),
): Promise<ProbeOutcome> {
  const { url } = await assertTargetInScope(db, finding.target_url, actorId, now);

  if (!(await rateLimit(db, `rl:probe:${actorId}`, 10, 60))) {
    throw new UserError('Retest rate limit reached; please wait a minute.');
  }

  let status = 0;
  let resHeaders = new Headers();
  let snippet = '';
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'user-agent': 'workers-lab-retest-ledger/1.0 (passive-retest)' },
      signal: AbortSignal.timeout(6000),
    });
    status = res.status;
    resHeaders = res.headers;
    if (finding.check_kind === 'security-txt') {
      snippet = (await res.text()).slice(0, 4096);
    }
  } catch (err) {
    await recordAudit(db, actorId, 'retest_error', url, String(err), now);
    throw new UserError(`Passive GET failed for ${url}.`);
  }

  const verdict = evaluatePassiveResponse(finding.check_kind, status, (n) => resHeaders.get(n), snippet);
  const evidenceHash = await sha256Hex(`${url}|${verdict.canonicalEvidence}`);
  const nextStatus: FindingRow['status'] = verdict.fixed
    ? 'fixed'
    : finding.status === 'fixed'
      ? 'regressed'
      : 'open';

  await db.batch([
    db
      .prepare('UPDATE rl_findings SET status = ?, last_hash = ?, last_detail = ?, checked_at = ? WHERE id = ?')
      .bind(nextStatus, evidenceHash, verdict.detail, now, finding.id),
    db
      .prepare('INSERT INTO rl_runs (finding_id, verdict, evidence_hash, detail, actor_id, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .bind(finding.id, nextStatus, evidenceHash, verdict.detail, actorId, now),
  ]);
  await recordAudit(db, actorId, 'retest', url, `${finding.check_kind}:${nextStatus}`, now);

  return {
    previousStatus: finding.status,
    nextStatus,
    evidenceHash,
    detail: verdict.detail,
  };
}

export async function buildAttestation(
  db: D1Database,
  cache: KVNamespace,
  finding: FindingRow,
  actorId: number,
  signingKey: string,
  now = nowSec(),
): Promise<{ markdown: string; signature: string }> {
  const payload = [
    `finding=${finding.id}`,
    `severity=${finding.severity}`,
    `check=${finding.check_kind}`,
    `target=${finding.target_url}`,
    `status=${finding.status}`,
    `baseline=${finding.baseline_hash}`,
    `latest=${finding.last_hash || finding.baseline_hash}`,
    `issued=${now}`,
  ].join('|');

  const sig = signingKey ? hex(await hmacSha256(signingKey, payload)).slice(0, 32) : await sha256Hex(payload);
  const markdown =
    `# Remediation Attestation #${finding.id}\n` +
    `- Title: ${finding.title}\n` +
    `- Severity: ${finding.severity} · Check: ${finding.check_kind}\n` +
    `- Target: ${finding.target_url}\n` +
    `- Status: ${finding.status}\n` +
    `- Detail: ${finding.last_detail || 'awaiting first retest'}\n` +
    `- Baseline SHA-256: ${finding.baseline_hash}\n` +
    `- Latest SHA-256: ${finding.last_hash || finding.baseline_hash}\n` +
    `- Attestation Signature: ${sig}`;

  try {
    await cache.put(`rl:attest:${finding.id}`, JSON.stringify({ id: finding.id, status: finding.status, sig, issuedAt: now }), {
      expirationTtl: 7 * 86_400,
    });
  } catch (err) {
    log('warn', 'retest-ledger kv put refused', { findingId: finding.id, error: String(err) });
  }
  await recordAudit(db, actorId, 'attest', finding.target_url, `sig:${sig.slice(0, 12)}`, now);
  return { markdown, signature: sig };
}
