import { db, fetch as sdkFetch } from 'sdk';
import { asc, desc, eq, lt } from 'sdk/db';
import { auditLogs, findings, scopes, targets } from '../schema.js';
import { escapeHtml } from './engine/format.js';
import { UserError } from './engine/validate.js';
import { analyzeBundle, MAX_FINDINGS_PER_SCAN, summarizeSourceMap } from './analyzer.js';
import { MAX_SCOPE_ENTRIES, normalizeUrl, validateTargetUrl } from './scope.js';
import { sha256Hex, utf8Truncate } from './sha256.js';

export const MAX_BUNDLE_BYTES = 256 * 1024;
export const MAX_REDIRECTS = 2;
export const MAX_TARGETS_PER_CHAT = 20;
export const RETENTION_DAYS = 30;

let seq = 0;
export const nowSec = () => Math.floor(Date.now() / 1000);
export const nextId = (prefix) => `${prefix}-${String(Date.now()).padStart(15, '0')}-${String(++seq % 10000).padStart(4, '0')}`;
export const targetIdFor = (chatId, url) => sha256Hex(`${chatId}:${url}`).slice(0, 12);

function readHeader(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return String(v);
  }
  return null;
}

async function decodeResponse(res, fallbackUrl) {
  if (typeof res.text === 'function') {
    return {
      status: res.status ?? 200,
      ok: res.ok !== undefined ? res.ok : true,
      url: res.url || fallbackUrl,
      headers: res.headers,
      rawText: await res.text(),
    };
  }
  if (typeof res.json === 'function') {
    const payload = await res.json();
    if (typeof payload === 'string') {
      return { status: res.status ?? 200, ok: res.ok !== false, url: res.url || fallbackUrl, headers: res.headers, rawText: payload };
    }
    if (payload && typeof payload === 'object' && typeof payload.body === 'string') {
      return {
        status: payload.status ?? res.status ?? 200,
        ok: (payload.status ?? res.status ?? 200) >= 200 && (payload.status ?? res.status ?? 200) < 300,
        url: payload.url || res.url || fallbackUrl,
        headers: payload.headers ?? res.headers,
        rawText: payload.body,
      };
    }
    return {
      status: res.status ?? 200,
      ok: res.ok !== false,
      url: res.url || fallbackUrl,
      headers: res.headers,
      rawText: JSON.stringify(payload ?? {}),
    };
  }
  return { status: res.status ?? 500, ok: false, url: fallbackUrl, headers: res.headers, rawText: '' };
}

/** Passive HTTP GET adapter compatible with real tgcloud `sdk.fetch`, local runner, and `fake-sdk.mjs`. */
export async function fetchScopedResource(rawUrl, scopeRules, fetchImpl = sdkFetch) {
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const { url, host } = validateTargetUrl(currentUrl, scopeRules);
    const res = await fetchImpl(url, {
      method: 'GET',
      redirect: 'manual',
      headers: { 'user-agent': 'BundleLens-tgcloud/1.0' },
    });

    if (!res) throw new UserError('Target request returned empty response.');

    const decoded = await decodeResponse(res, url);
    if (decoded.url && decoded.url !== url) {
      // Fail-closed if an upstream runtime auto-followed a redirect to an unauthorized host.
      validateTargetUrl(decoded.url, scopeRules);
    }

    if (decoded.status >= 300 && decoded.status < 400) {
      const location = readHeader(decoded.headers, 'location');
      if (!location) throw new UserError(`Target responded with HTTP ${decoded.status} without Location.`);
      if (hop >= MAX_REDIRECTS) throw new UserError(`Too many redirects (max ${MAX_REDIRECTS}).`);
      const next = normalizeUrl(location, url);
      if (!next) throw new UserError('Redirect Location is not a valid http(s) URL.');
      currentUrl = next;
      continue;
    }

    if (!decoded.ok || decoded.status < 200 || decoded.status >= 300) {
      throw new UserError(`Target returned HTTP ${decoded.status}.`);
    }

    const capped = utf8Truncate(decoded.rawText, MAX_BUNDLE_BYTES);
    const sourcemapHeader = readHeader(decoded.headers, 'sourcemap') ?? readHeader(decoded.headers, 'x-sourcemap');
    return {
      url: decoded.url || url,
      host,
      status: decoded.status,
      text: capped.text,
      bytes: capped.bytes,
      truncated: capped.truncated,
      sourcemapHeader,
    };
  }

  throw new UserError(`Too many redirects (max ${MAX_REDIRECTS}).`);
}

export async function scanBundleUrl(rawUrl, scopeRules, fetchImpl = sdkFetch) {
  const fetched = await fetchScopedResource(rawUrl, scopeRules, fetchImpl);
  const sha256 = sha256Hex(fetched.text);
  const analysis = analyzeBundle(fetched.text, fetched.url, fetched.sourcemapHeader);

  const outFindings = [...analysis.findings];
  let truncatedFindings = analysis.truncatedFindings;
  let sourcemapUrl = null;
  let sourcemapExposed = false;

  const pushExtra = (f) => {
    if (outFindings.length >= MAX_FINDINGS_PER_SCAN) {
      outFindings[outFindings.length - 1] = f;
      truncatedFindings = true;
    } else {
      outFindings.push(f);
    }
  };

  if (analysis.sourcemapRef) {
    if (analysis.sourcemapRef.isInlineDataUri) {
      sourcemapUrl = 'inline:data-uri';
      sourcemapExposed = true;
      pushExtra({
        category: 'sourcemap',
        ruleId: 'sourcemap_inline',
        severity: 'medium',
        lineNo: 0,
        maskedPreview: 'Inline data: sourceMappingURL embedded in bundle',
      });
    } else if (analysis.sourcemapRef.resolvedUrl) {
      const candidateUrl = analysis.sourcemapRef.resolvedUrl;
      sourcemapUrl = candidateUrl;
      try {
        validateTargetUrl(candidateUrl, scopeRules);
        const mapRes = await fetchScopedResource(candidateUrl, scopeRules, fetchImpl);
        const summary = summarizeSourceMap(mapRes.text);
        if (summary) {
          sourcemapExposed = true;
          sourcemapUrl = mapRes.url;
          const samples = summary.sampleSources.length ? ` [${summary.sampleSources.join(', ')}]` : '';
          pushExtra({
            category: 'sourcemap',
            ruleId: 'sourcemap_exposed',
            severity: summary.hasSourcesContent ? 'high' : 'medium',
            lineNo: 0,
            maskedPreview: escapeHtml(
              `v${summary.version}, ${summary.sourceCount} sources, sourcesContent=${summary.hasSourcesContent ? 'yes' : 'no'}${samples}`,
            ),
          });
        }
      } catch (err) {
        if (err instanceof UserError && /allow-list|SSRF|credentials|http\(s\)/i.test(err.message)) {
          pushExtra({
            category: 'sourcemap',
            ruleId: 'sourcemap_blocked',
            severity: 'info',
            lineNo: 0,
            maskedPreview: escapeHtml(`Blocked external sourcemap: ${candidateUrl.slice(0, 120)}`),
          });
        }
      }
    }
  }

  return {
    url: fetched.url,
    host: fetched.host,
    status: fetched.status,
    bytes: fetched.bytes,
    truncated: fetched.truncated,
    sha256,
    findings: outFindings,
    truncatedFindings,
    secretCount: analysis.secretCount,
    xssCount: analysis.xssCount,
    sourcemapUrl,
    sourcemapExposed,
    maxEntropySeen: analysis.maxEntropySeen,
  };
}

export async function listScope() {
  return db.select().from(scopes).orderBy(asc(scopes.domain)).all();
}

export async function listScopeDomains() {
  const rows = await listScope();
  return rows.map((r) => r.domain);
}

export async function addScope(domain, addedBy, now = nowSec()) {
  const existing = await db.select().from(scopes).where(eq(scopes.domain, domain)).get();
  if (!existing && (await db.$count(scopes)) >= MAX_SCOPE_ENTRIES) {
    throw new UserError(`Scope allow-list reached the max limit (${MAX_SCOPE_ENTRIES}).`);
  }
  await db
    .insert(scopes)
    .values({ domain, addedBy, createdAt: now })
    .onConflictDoUpdate({ target: scopes.domain, set: { addedBy } })
    .run();
}

export async function removeScope(domain) {
  const existing = await db.select().from(scopes).where(eq(scopes.domain, domain)).get();
  if (!existing) return false;
  await db.delete(scopes).where(eq(scopes.domain, domain)).run();
  return true;
}

export async function listTargets(chatId) {
  return db.select().from(targets).where(eq(targets.chatId, chatId)).orderBy(asc(targets.createdAt)).all();
}

export async function getTarget(chatId, id) {
  const row = await db.select().from(targets).where(eq(targets.id, id)).get();
  return row && row.chatId === chatId ? row : null;
}

export async function getTargetByUrl(chatId, url) {
  const rows = await listTargets(chatId);
  return rows.find((r) => r.url === url) ?? null;
}

export async function upsertWatchedTarget({ chatId, url, host, addedBy, scan, now = nowSec() }) {
  const existing = await getTargetByUrl(chatId, url);
  if (!existing) {
    const count = await db.$count(targets, eq(targets.chatId, chatId));
    if (count >= MAX_TARGETS_PER_CHAT) {
      throw new UserError(`Target limit (${MAX_TARGETS_PER_CHAT}) reached for this chat. Remove a target with /unwatch.`);
    }
  }
  const id = existing ? existing.id : targetIdFor(chatId, url);
  const row = {
    id,
    chatId,
    url,
    host,
    addedBy,
    lastSha256: scan.sha256,
    lastSize: scan.bytes,
    lastStatus: scan.status,
    sourcemapUrl: scan.sourcemapUrl,
    sourcemapExposed: scan.sourcemapExposed ? 1 : 0,
    driftCount: existing ? existing.driftCount : 0,
    lastScannedAt: now,
    createdAt: existing ? existing.createdAt : now,
  };
  await db
    .insert(targets)
    .values(row)
    .onConflictDoUpdate({
      target: targets.id,
      set: {
        lastSha256: scan.sha256,
        lastSize: scan.bytes,
        lastStatus: scan.status,
        sourcemapUrl: scan.sourcemapUrl,
        sourcemapExposed: scan.sourcemapExposed ? 1 : 0,
        lastScannedAt: now,
      },
    })
    .run();
  return row;
}

export async function updateTargetScanState(targetRow, scan, drifted, now = nowSec()) {
  const nextDrift = targetRow.driftCount + (drifted ? 1 : 0);
  await db
    .insert(targets)
    .values({
      ...targetRow,
      lastSha256: scan.sha256,
      lastSize: scan.bytes,
      lastStatus: scan.status,
      sourcemapUrl: scan.sourcemapUrl,
      sourcemapExposed: scan.sourcemapExposed ? 1 : 0,
      driftCount: nextDrift,
      lastScannedAt: now,
    })
    .onConflictDoUpdate({
      target: targets.id,
      set: {
        lastSha256: scan.sha256,
        lastSize: scan.bytes,
        lastStatus: scan.status,
        sourcemapUrl: scan.sourcemapUrl,
        sourcemapExposed: scan.sourcemapExposed ? 1 : 0,
        driftCount: nextDrift,
        lastScannedAt: now,
      },
    })
    .run();
}

export async function removeTarget(chatId, idOrUrl) {
  const trimmed = String(idOrUrl ?? '').trim();
  const list = await listTargets(chatId);
  const norm = normalizeUrl(trimmed);
  const hit = list.find((t) => t.id === trimmed || t.url === trimmed || (norm && t.url === norm));
  if (!hit) return null;

  await db.delete(findings).where(eq(findings.targetId, hit.id)).run();
  await db.delete(targets).where(eq(targets.id, hit.id)).run();
  return hit;
}

export async function saveFindings({ targetId = null, chatId, url, list, now = nowSec() }) {
  if (!list.length) return;
  const rows = list.slice(0, MAX_FINDINGS_PER_SCAN).map((f) => ({
    id: nextId('f'),
    targetId,
    chatId,
    url,
    category: f.category,
    ruleId: f.ruleId,
    severity: f.severity,
    lineNo: f.lineNo,
    maskedPreview: f.maskedPreview,
    createdAt: now,
  }));
  // Keep inserts in small chunks inside SQLite variable limits.
  for (let i = 0; i < rows.length; i += 8) {
    await db.insert(findings).values(rows.slice(i, i + 8)).run();
  }
}

export async function listFindings(chatId, targetIdFilter = null, page = 0, pageSize = 6) {
  const allRows = await db.select().from(findings).where(eq(findings.chatId, chatId)).orderBy(desc(findings.id)).all();
  const filtered = targetIdFilter ? allRows.filter((r) => r.targetId === targetIdFilter) : allRows;
  const p = Math.max(0, Math.floor(page));
  const offset = p * pageSize;
  const slice = filtered.slice(offset, offset + pageSize);
  return {
    page: p,
    hasMore: filtered.length > offset + pageSize,
    rows: slice,
    total: filtered.length,
  };
}

const HASHED_ACTOR_RE = /^u:[a-f0-9]{8}$/;

/** Deterministic anonymized actor reference (`u:<8-hex>`), idempotent for already-hashed rows. */
export function hashActorId(actorId) {
  const raw = String(actorId ?? '').trim();
  if (HASHED_ACTOR_RE.test(raw)) return raw;
  return `u:${sha256Hex(`bundle-lens:actor:${raw}`).slice(0, 8)}`;
}

export async function recordAudit({ actorId, chatId, action, target, outcome, now = nowSec() }) {
  await db
    .insert(auditLogs)
    .values({
      id: nextId('a'),
      actorId: hashActorId(actorId),
      chatId,
      action,
      target: String(target ?? '').slice(0, 256),
      outcome: String(outcome ?? '').slice(0, 128),
      createdAt: now,
    })
    .run();
}

export async function listAudit(chatId, limit = 15) {
  return db.select().from(auditLogs).where(eq(auditLogs.chatId, chatId)).orderBy(desc(auditLogs.id)).limit(limit).all();
}

export async function getSummaryStats(limit = 10) {
  const [scopeCount, targetCount, findingCount, recentFindings, watchedTargets] = await Promise.all([
    db.$count(scopes),
    db.$count(targets),
    db.$count(findings),
    db.select().from(findings).orderBy(desc(findings.id)).limit(limit).all(),
    db.select().from(targets).orderBy(desc(targets.createdAt)).limit(limit).all(),
  ]);
  return {
    scopeCount,
    targetCount,
    findingCount,
    recentFindings,
    targets: watchedTargets,
  };
}

export async function cleanupRetention(now = nowSec()) {
  const cutoff = now - RETENTION_DAYS * 86_400;
  await db.delete(findings).where(lt(findings.createdAt, cutoff)).run();
  await db.delete(auditLogs).where(lt(auditLogs.createdAt, cutoff)).run();
}

export async function forgetAllForUser(userId) {
  await db.delete(findings).where(eq(findings.chatId, userId)).run();
  await db.delete(targets).where(eq(targets.chatId, userId)).run();
  await db.delete(targets).where(eq(targets.addedBy, userId)).run();
  await db.delete(auditLogs).where(eq(auditLogs.chatId, userId)).run();
  await db.delete(auditLogs).where(eq(auditLogs.actorId, hashActorId(userId))).run();
  await db.delete(scopes).where(eq(scopes.addedBy, userId)).run();
}

export function formatScanSummary(res, opts = {}) {
  const lines = [
    '<b>BundleLens Passive Scan</b>',
    `URL: <code>${escapeHtml(res.url)}</code>`,
    `HTTP: ${res.status} | Size: ${res.bytes}B${res.truncated ? ' (capped 256KB)' : ''}`,
    `SHA-256: <code>${res.sha256.slice(0, 16)}</code>`,
    `Secrets (masked): ${res.secretCount} | DOM-XSS sinks: ${res.xssCount} | Sourcemap: ${res.sourcemapExposed ? 'exposed' : res.sourcemapUrl ? 'ref-only' : 'none'}`,
  ];
  if (opts.watchedId) {
    lines.push(`Target ID: #<code>${escapeHtml(opts.watchedId)}</code>`);
  }
  if (opts.prevSha && opts.prevSha !== res.sha256) {
    lines.push(`<b>SHA-256 Drift detected:</b> <code>${opts.prevSha.slice(0, 12)}</code> → <code>${res.sha256.slice(0, 12)}</code>`);
  }
  if (!res.findings.length) {
    lines.push('', 'No masked secret candidates, DOM-XSS sinks, or exposed sourcemaps detected.');
  } else {
    lines.push('');
    for (const f of res.findings.slice(0, 12)) {
      const loc = f.lineNo > 0 ? `L${f.lineNo}` : 'meta';
      lines.push(`• [${escapeHtml(f.severity)}] <b>${escapeHtml(f.ruleId)}</b> (${loc}): <code>${f.maskedPreview}</code>`);
    }
    if (res.findings.length > 12 || res.truncatedFindings) {
      lines.push(`<i>…${res.findings.length} finding(s) recorded (masked). Use /findings to browse all.</i>`);
    }
  }
  return lines;
}

export function formatDriftAlert(alert) {
  return [
    '<b>BundleLens SHA-256 Drift Alert</b>',
    `Target #<code>${escapeHtml(alert.targetId)}</code>: <code>${escapeHtml(alert.url)}</code>`,
    `SHA-256: <code>${escapeHtml(String(alert.prevSha ?? '').slice(0, 12))}</code> → <code>${escapeHtml(String(alert.nextSha).slice(0, 12))}</code>`,
    `Secrets (masked): ${alert.secretCount} | DOM-XSS sinks: ${alert.xssCount} | Sourcemap: ${alert.sourcemapExposed ? 'exposed' : 'none'}`,
  ].join('\n');
}
