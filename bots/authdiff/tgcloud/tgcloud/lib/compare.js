// Retest and remediation views for the Telegram Serverless bot; same behaviour as workers/compare.ts.
// Pure functions over stored run cells and finding rows: no target is contacted.
import { escapeHtml } from './engine/format.js';
import { cellsOf, cut, ICON } from './views.js';

const FINDING = new Set(['BOLA_CONFIRMED', 'BOLA_LIKELY', 'BFLA', 'FIELD_LEAK', 'VERB_BYPASS']);
const keyOf = (c) => `${c.method} ${c.req} ${c.role}`;

/** fixed / added / still / untested, cell by cell (same method, request and role). A missing cell is never "fixed". */
export function compareCells(before, after) {
  const a = new Map(after.map((c) => [keyOf(c), c]));
  const b = new Map(before.map((c) => [keyOf(c), c]));
  const out = { fixed: [], added: [], still: [], untested: [] };
  const item = (c, x, y) => ({ method: c.method, path_template: c.path_template, role: c.role, before: x?.verdict ?? null, after: y?.verdict ?? null });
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

function lines(items, show, max = 8) {
  const shown = items.slice(0, max).map((i) => `  ${show(i)} · ${escapeHtml(i.role)} · <code>${escapeHtml(i.method)} ${escapeHtml(cut(i.path_template, 60))}</code>`);
  if (items.length > max) shown.push(`  … +${items.length - max}`);
  return shown.join('\n');
}

export function compareText(before, after) {
  const r = compareCells(cellsOf(before), cellsOf(after));
  const v = (x) => (x ? `${ICON[x] ?? '•'} ${escapeHtml(x)}` : '—');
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

export const FIX_ADVICE = {
  BOLA_CONFIRMED: {
    en: 'Check ownership on the server for every object id: load the object with WHERE id = ? AND owner_id = <session user>, and answer 404 when it does not match. Never trust an id from the URL or body alone.',
    ref: 'OWASP API1:2023 Broken Object Level Authorization',
  },
  BOLA_LIKELY: {
    en: "Compare the fields with the owner's answer first; if they belong to the owner, apply the same server-side ownership check (id AND owner_id = session user) and answer 404 otherwise.",
    ref: 'OWASP API1:2023 Broken Object Level Authorization',
  },
  BFLA: {
    en: 'Put a role check in front of the admin-only route on the server (deny by default, allow only the admin role), not only in the UI. Answer 403 for every other role.',
    ref: 'OWASP API5:2023 Broken Function Level Authorization',
  },
  FIELD_LEAK: {
    en: 'Return an explicit allow-list of fields (a response DTO / serializer) instead of the whole database object; never send password, passwordHash, totpSecret or tokens to any role.',
    ref: 'OWASP API3:2023 Broken Object Property Level Authorization',
  },
  VERB_BYPASS: {
    en: 'Apply the same authorization to every HTTP method of the route (HEAD, OPTIONS, method-override headers), or reject the methods the route does not need with 405.',
    ref: 'OWASP API5:2023 Broken Function Level Authorization',
  },
};

/** Fixed, reviewed advice (this half has no Workers AI). */
export function fixText(f) {
  const a = FIX_ADVICE[f.verdict];
  return (
    `🛠 <b>How to fix #${escapeHtml(f.id)}</b> · <code>${escapeHtml(f.method)} ${escapeHtml(cut(f.pathTemplate, 80))}</code>\n` +
    `${escapeHtml(a ? a.en : 'No advice for this verdict.')}` +
    (a ? `\n\n📚 ${escapeHtml(a.ref)}` : '')
  );
}
