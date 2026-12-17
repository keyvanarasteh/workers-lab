// Retest and remediation views. Pure functions over stored run cells and finding rows: no target is contacted,
// and nothing beyond what a run already stores (verdicts, templates, roles) is read.
import { escapeHtml } from '@workers-lab/engine';
import type { DiffCell, Verdict } from './diff';
import { cellsOf, cut, ICON } from './format';
import type { FindingRow, RunRow } from './store';

/** Verdicts that are a finding (red or amber). Everything else means "not exploitable here". */
const FINDING: ReadonlySet<Verdict> = new Set(['BOLA_CONFIRMED', 'BOLA_LIKELY', 'BFLA', 'FIELD_LEAK', 'VERB_BYPASS']);

export interface CompareItem { method: string; path_template: string; role: string; before: Verdict | null; after: Verdict | null }
export interface CompareResult { fixed: CompareItem[]; added: CompareItem[]; still: CompareItem[]; untested: CompareItem[] }

const keyOf = (c: DiffCell) => `${c.method} ${c.req} ${c.role}`;

/**
 * Compares two runs cell by cell (same method, request and role):
 * fixed = a finding before, not a finding after · added = the reverse · still = a finding in both ·
 * untested = a finding before whose cell is missing after (not retested, so not counted as fixed).
 */
export function compareCells(before: readonly DiffCell[], after: readonly DiffCell[]): CompareResult {
  const a = new Map(after.map((c) => [keyOf(c), c]));
  const b = new Map(before.map((c) => [keyOf(c), c]));
  const out: CompareResult = { fixed: [], added: [], still: [], untested: [] };
  const item = (c: DiffCell, x: DiffCell | undefined, y: DiffCell | undefined): CompareItem => ({
    method: c.method, path_template: c.path_template, role: c.role, before: x?.verdict ?? null, after: y?.verdict ?? null,
  });
  for (const [k, old] of b) {
    if (!FINDING.has(old.verdict)) continue;
    const now = a.get(k);
    if (!now) out.untested.push(item(old, old, undefined));
    else if (FINDING.has(now.verdict)) out.still.push(item(old, old, now));
    else out.fixed.push(item(old, old, now));
  }
  for (const [k, now] of a) {
    if (!FINDING.has(now.verdict)) continue;
    const old = b.get(k);
    if (!old || !FINDING.has(old.verdict)) out.added.push(item(now, old, now));
  }
  return out;
}

function lines(items: CompareItem[], show: (i: CompareItem) => string, max = 8): string {
  const shown = items.slice(0, max).map((i) => `  ${show(i)} · ${escapeHtml(i.role)} · <code>${escapeHtml(i.method)} ${escapeHtml(cut(i.path_template, 60))}</code>`);
  if (items.length > max) shown.push(`  … +${items.length - max}`);
  return shown.join('\n');
}

/** Telegram text for /compare. `before` is the older run. */
export function compareText(before: RunRow, after: RunRow): string {
  const r = compareCells(cellsOf(before), cellsOf(after));
  const v = (x: Verdict | null) => (x ? `${ICON[x] ?? '•'} ${escapeHtml(x)}` : '—');
  const parts = [
    `🔁 <b>Retest</b> <code>${escapeHtml(before.id)}</code> → <code>${escapeHtml(after.id)}</code>`,
    `✅ fixed ${r.fixed.length} · 🆕 new ${r.added.length} · ⚠️ still open ${r.still.length}` +
      (r.untested.length ? ` · ❔ not retested ${r.untested.length}` : ''),
  ];
  if (r.fixed.length) parts.push(`\n<b>✅ Fixed</b>\n${lines(r.fixed, (i) => `${v(i.before)} → ${v(i.after)}`)}`);
  if (r.added.length) parts.push(`\n<b>🆕 New</b>\n${lines(r.added, (i) => v(i.after))}`);
  if (r.still.length) parts.push(`\n<b>⚠️ Still open</b>\n${lines(r.still, (i) => v(i.after))}`);
  if (r.untested.length) parts.push(`\n<b>❔ Not retested</b>\n${lines(r.untested, (i) => v(i.before))}`);
  if (!r.fixed.length && !r.added.length && !r.still.length && !r.untested.length) parts.push('\nNo findings in either run.');
  return parts.join('\n');
}

// ── remediation ────────────────────────────────────────────────────────────────────────────────────────────

/** Fixed, reviewed advice per verdict: always shown, and the fallback when Workers AI is off or fails. */
export const FIX_ADVICE: Record<string, { en: string; tr: string; ref: string }> = {
  BOLA_CONFIRMED: {
    en: 'Check ownership on the server for every object id: load the object with WHERE id = ? AND owner_id = <session user>, and answer 404 when it does not match. Never trust an id from the URL or body alone.',
    tr: 'Her nesne kimliği için sahipliği sunucuda kontrol et: nesneyi WHERE id = ? AND owner_id = <oturumdaki kullanıcı> ile yükle, eşleşmezse 404 dön. URL veya gövdedeki kimliğe tek başına güvenme.',
    ref: 'OWASP API1:2023 Broken Object Level Authorization',
  },
  BOLA_LIKELY: {
    en: 'Compare the fields with the owner\'s answer first; if they belong to the owner, apply the same server-side ownership check (id AND owner_id = session user) and answer 404 otherwise.',
    tr: 'Önce alanları sahibin cevabıyla karşılaştır; sahibe aitse aynı sunucu tarafı sahiplik kontrolünü uygula (id VE owner_id = oturumdaki kullanıcı), değilse 404 dön.',
    ref: 'OWASP API1:2023 Broken Object Level Authorization',
  },
  BFLA: {
    en: 'Put a role check in front of the admin-only route on the server (deny by default, allow only the admin role), not only in the UI. Answer 403 for every other role.',
    tr: 'Yalnızca yöneticiye ait rotanın önüne sunucu tarafında rol kontrolü koy (varsayılan ret, sadece admin rolüne izin), sadece arayüzde gizlemek yetmez. Diğer roller 403 almalı.',
    ref: 'OWASP API5:2023 Broken Function Level Authorization',
  },
  FIELD_LEAK: {
    en: 'Return an explicit allow-list of fields (a response DTO / serializer) instead of the whole database object; never send password, passwordHash, totpSecret or tokens to any role.',
    tr: 'Veritabanı nesnesinin tamamı yerine açık bir alan izin listesi dön (yanıt DTO / serializer); password, passwordHash, totpSecret veya token alanlarını hiçbir role gönderme.',
    ref: 'OWASP API3:2023 Broken Object Property Level Authorization',
  },
  VERB_BYPASS: {
    en: 'Apply the same authorization to every HTTP method of the route (HEAD, OPTIONS, method-override headers), or reject the methods the route does not need with 405.',
    tr: 'Aynı yetki kontrolünü rotanın tüm HTTP yöntemlerine uygula (HEAD, OPTIONS, method-override başlıkları) ya da rotanın ihtiyaç duymadığı yöntemleri 405 ile reddet.',
    ref: 'OWASP API5:2023 Broken Function Level Authorization',
  },
};

/** The finding's facts for the model: verdict, OWASP id, method, path template and roles. Never a body or a value. */
export function fixFacts(f: Pick<FindingRow, 'verdict' | 'owasp' | 'method' | 'path_template' | 'role' | 'owner_role'>): string {
  return [
    `verdict: ${f.verdict} (${f.owasp})`,
    `request: ${f.method} ${cut(f.path_template, 120)}`,
    `caller role: ${f.role}`,
    f.owner_role ? `object owner role: ${f.owner_role}` : null,
  ].filter(Boolean).join('\n');
}

export function fixText(f: Pick<FindingRow, 'id' | 'verdict' | 'owasp' | 'method' | 'path_template'>, locale: string, ai: string | null): string {
  const a = FIX_ADVICE[f.verdict];
  const tr = locale === 'tr';
  const base = a ? (tr ? a.tr : a.en) : (tr ? 'Bu bulgu türü için hazır öneri yok.' : 'No advice for this verdict.');
  return (
    `🛠 <b>${tr ? 'Nasıl düzeltilir' : 'How to fix'} #${f.id}</b> · <code>${escapeHtml(f.method)} ${escapeHtml(cut(f.path_template, 80))}</code>\n` +
    `${escapeHtml(base)}\n` +
    (ai ? `\n🤖 <b>Workers AI</b>\n${escapeHtml(ai)}\n` : '') +
    (a ? `\n📚 ${escapeHtml(a.ref)}` : '')
  );
}
