import { db, fetch } from 'sdk';
import { asc, desc, eq, inArray } from 'sdk/db';
import { audit, findings, runs, scope } from '../schema.js';
import { rateLimit } from './engine/ratelimit.js';
import { UserError } from './engine/validate.js';
import { sha256Hex } from './sha256.js';

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const CHECK_KINDS = ['hsts', 'csp', 'xfo', 'nosniff', 'cors-strict', 'cookie-flags', 'security-txt'];

let seq = 0;
export const nowSec = () => Math.floor(Date.now() / 1000);
const nextId = (prefix, now) => `${prefix}-${now}-${++seq}`;

export async function recordAudit(actorId, action, target, detail = '', now = nowSec()) {
  await db
    .insert(audit)
    .values({
      id: nextId('aud', now),
      actorId,
      action,
      target: String(target).slice(0, 200),
      detail: String(detail).slice(0, 200),
      createdAt: now,
    })
    .run();
}

export function validateScopeDomain(raw) {
  const domain = String(raw ?? '').trim().toLowerCase().replace(/\.$/, '');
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

function isPrivateIpv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4 || !parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) return false;
  const [a, b] = parts.map(Number);
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

/** Pure-JS public http(s) URL validator (tgcloud has no global URL class). */
export function parsePublicHttpUrl(raw) {
  const s = String(raw ?? '').trim();
  const m = /^(https?):\/\/([A-Za-z0-9.-]+)(?::(\d{1,5}))?([/?#]\S*)?$/.exec(s);
  if (!m) return null;
  const host = m[2].toLowerCase();
  if (host === 'localhost' || /\.(localhost|local|internal|lan|home|corp)$/.test(host)) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || isPrivateIpv4(host)) return null;
  if (!host.includes('.')) return null;
  const cleanUrl = `${m[1].toLowerCase()}://${host}${m[3] ? `:${m[3]}` : ''}${m[4] || '/'}`;
  return { url: cleanUrl.split('#')[0], host };
}

export async function assertInScope(rawUrl, actorId, now = nowSec()) {
  const parsed = parsePublicHttpUrl(rawUrl);
  if (!parsed) {
    await recordAudit(actorId, 'scope_refused', rawUrl, 'invalid-or-private-url', now);
    throw new UserError('Target URL must be a valid public http(s) domain URL.');
  }
  const rows = await db.select().from(scope).all();
  if (!rows.length) {
    await recordAudit(actorId, 'scope_refused', parsed.host, 'empty-scope', now);
    throw new UserError('Engagement scope is empty. Add an authorized domain with /scope_add first.');
  }
  const allowed = rows.some((r) => parsed.host === r.domain || parsed.host.endsWith(`.${r.domain}`));
  if (!allowed) {
    await recordAudit(actorId, 'scope_refused', parsed.host, 'out-of-scope', now);
    throw new UserError(`Target host "${parsed.host}" is outside the authorized engagement scope.`);
  }
  return parsed;
}

export function evaluatePassiveResponse(kind, status, headersObj, bodySnippet = '') {
  const get = (name) => {
    if (!headersObj) return '';
    if (typeof headersObj.get === 'function') return String(headersObj.get(name) ?? '').trim();
    const target = name.toLowerCase();
    for (const [k, v] of Object.entries(headersObj)) {
      if (k.toLowerCase() === target) return String(v ?? '').trim();
    }
    return '';
  };

  switch (kind) {
    case 'hsts': {
      const val = get('strict-transport-security');
      const m = /max-age=(\d+)/i.exec(val);
      const maxAge = m ? Number(m[1]) : 0;
      const fixed = maxAge >= 10_886_400;
      return {
        fixed,
        detail: fixed ? `HSTS active (max-age=${maxAge})` : `Missing or weak HSTS (${val || 'none'})`,
        canonical: `${kind}|${status}|${val}`,
      };
    }
    case 'csp': {
      const val = get('content-security-policy');
      const fixed = val.length > 0 && !/'unsafe-eval'/i.test(val);
      return {
        fixed,
        detail: fixed ? 'CSP present without unsafe-eval' : val ? "CSP contains 'unsafe-eval'" : 'Missing CSP header',
        canonical: `${kind}|${status}|${val}`,
      };
    }
    case 'xfo': {
      const xfo = get('x-frame-options');
      const csp = get('content-security-policy');
      const fixed = /^(deny|sameorigin)$/i.test(xfo) || /frame-ancestors\s+/i.test(csp);
      return {
        fixed,
        detail: fixed ? `Frame protection active (${xfo || 'CSP frame-ancestors'})` : 'Missing X-Frame-Options / frame-ancestors',
        canonical: `${kind}|${status}|${xfo}|${csp}`,
      };
    }
    case 'nosniff': {
      const val = get('x-content-type-options');
      const fixed = val.toLowerCase() === 'nosniff';
      return {
        fixed,
        detail: fixed ? 'X-Content-Type-Options: nosniff' : `Missing nosniff (${val || 'none'})`,
        canonical: `${kind}|${status}|${val}`,
      };
    }
    case 'cors-strict': {
      const val = get('access-control-allow-origin');
      const fixed = val !== '*' && val.toLowerCase() !== 'null';
      return {
        fixed,
        detail: fixed ? `CORS origin restricted (${val || 'absent'})` : `Permissive CORS (${val})`,
        canonical: `${kind}|${status}|${val}`,
      };
    }
    case 'cookie-flags': {
      const val = get('set-cookie');
      const fixed = !val || (/;\s*secure/i.test(val) && /;\s*httponly/i.test(val));
      return {
        fixed,
        detail: fixed ? (val ? 'Cookie has Secure + HttpOnly' : 'No Set-Cookie issued') : 'Cookie missing Secure or HttpOnly',
        canonical: `${kind}|${status}|${val ? 'cookie-checked' : 'no-cookie'}`,
      };
    }
    case 'security-txt': {
      const snippet = String(bodySnippet).slice(0, 1024);
      const fixed = status === 200 && /(?:^|\n)contact:\s*\S+/im.test(snippet);
      return {
        fixed,
        detail: fixed ? 'security.txt reachable with Contact:' : `Missing valid security.txt (HTTP ${status})`,
        canonical: `${kind}|${status}|${fixed ? 'contact-ok' : 'missing'}`,
      };
    }
    default:
      throw new UserError(`Unsupported check kind: ${kind}`);
  }
}

export async function createFinding({ severity, checkKind, url, title, actorId, now = nowSec() }) {
  const sev = String(severity ?? '').trim().toLowerCase();
  if (!SEVERITIES.includes(sev)) throw new UserError(`Severity must be one of: ${SEVERITIES.join(', ')}`);
  const kind = String(checkKind ?? '').trim().toLowerCase();
  if (!CHECK_KINDS.includes(kind)) throw new UserError(`Check kind must be one of: ${CHECK_KINDS.join(', ')}`);
  const cleanTitle = String(title ?? '').trim().slice(0, 120);
  if (!cleanTitle) throw new UserError('Finding title is required.');

  const scoped = await assertInScope(url, actorId, now);
  const id = nextId('f', now);
  const baselineHash = sha256Hex(`${kind}|${scoped.url}|open|${now}`);
  const row = {
    id,
    title: cleanTitle,
    severity: sev,
    checkKind: kind,
    targetUrl: scoped.url,
    status: 'open',
    baselineHash,
    lastHash: '',
    lastDetail: '',
    createdBy: actorId,
    createdAt: now,
    checkedAt: 0,
  };
  await db.insert(findings).values(row).run();
  await recordAudit(actorId, 'finding_add', scoped.url, `${sev}/${kind}`, now);
  return row;
}

export async function runPassiveProbe(finding, actorId, now = nowSec()) {
  const { url } = await assertInScope(finding.targetUrl, actorId, now);
  if (!(await rateLimit(`probe:${actorId}`, 10, 60))) {
    throw new UserError('Retest rate limit reached; please wait a minute.');
  }

  let status = 0;
  let headersObj = {};
  let snippet = '';
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'user-agent': 'workers-lab-retest-ledger-tgcloud/1.0' },
    });
    status = res.status;
    if (res.headers) {
      headersObj = res.headers;
      if (finding.checkKind === 'security-txt' && typeof res.text === 'function') {
        snippet = (await res.text()).slice(0, 4096);
      }
    } else if (typeof res.json === 'function') {
      const data = await res.json();
      if (data && typeof data === 'object') {
        status = typeof data.status === 'number' ? data.status : status;
        headersObj = data.headers ?? {};
        snippet = String(data.body ?? '').slice(0, 4096);
      }
    }
  } catch (err) {
    await recordAudit(actorId, 'retest_error', url, String(err), now);
    throw new UserError(`Passive GET failed for ${url}.`);
  }

  const verdict = evaluatePassiveResponse(finding.checkKind, status, headersObj, snippet);
  const evidenceHash = sha256Hex(`${url}|${verdict.canonical}`);
  const nextStatus = verdict.fixed ? 'fixed' : finding.status === 'fixed' ? 'regressed' : 'open';

  await db
    .insert(findings)
    .values({ ...finding, status: nextStatus, lastHash: evidenceHash, lastDetail: verdict.detail, checkedAt: now })
    .onConflictDoUpdate({
      target: findings.id,
      set: { status: nextStatus, lastHash: evidenceHash, lastDetail: verdict.detail, checkedAt: now },
    })
    .run();

  await db
    .insert(runs)
    .values({
      id: nextId('run', now),
      findingId: finding.id,
      verdict: nextStatus,
      evidenceHash,
      detail: verdict.detail,
      actorId,
      createdAt: now,
    })
    .run();

  await recordAudit(actorId, 'retest', url, `${finding.checkKind}:${nextStatus}`, now);
  return { previousStatus: finding.status, nextStatus, evidenceHash, detail: verdict.detail };
}

export async function buildAttestation(finding, actorId, now = nowSec()) {
  const sig = sha256Hex(
    `${finding.id}|${finding.severity}|${finding.checkKind}|${finding.targetUrl}|${finding.status}|${finding.baselineHash}|${finding.lastHash || finding.baselineHash}|${now}`,
  ).slice(0, 32);
  const markdown =
    `# Remediation Attestation ${finding.id}\n` +
    `- Title: ${finding.title}\n` +
    `- Severity: ${finding.severity} · Check: ${finding.checkKind}\n` +
    `- Target: ${finding.targetUrl}\n` +
    `- Status: ${finding.status}\n` +
    `- Detail: ${finding.lastDetail || 'awaiting first retest'}\n` +
    `- Baseline SHA-256: ${finding.baselineHash}\n` +
    `- Latest SHA-256: ${finding.lastHash || finding.baselineHash}\n` +
    `- Attestation Digest: ${sig}`;
  await recordAudit(actorId, 'attest', finding.targetUrl, sig.slice(0, 12), now);
  return { markdown, signature: sig };
}

export const listScope = () => db.select().from(scope).orderBy(asc(scope.domain)).all();
export const listFindings = () => db.select().from(findings).orderBy(desc(findings.createdAt)).all();

export async function forgetUser(userId) {
  const userFindings = await db.select().from(findings).where(eq(findings.createdBy, userId)).all();
  const findingIds = userFindings.map((f) => f.id);
  const findingUrls = userFindings.map((f) => f.targetUrl);
  if (findingIds.length) {
    await db.delete(runs).where(inArray(runs.findingId, findingIds)).run();
  }
  if (findingUrls.length) {
    await db.delete(audit).where(inArray(audit.target, findingUrls)).run();
  }
  await db.delete(runs).where(eq(runs.actorId, userId)).run();
  await db.delete(findings).where(eq(findings.createdBy, userId)).run();
  await db.delete(scope).where(eq(scope.addedBy, userId)).run();
  await db.delete(audit).where(eq(audit.actorId, userId)).run();
}
